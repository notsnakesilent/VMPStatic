package main

import (
	"encoding/binary"
	"fmt"
	"runtime"
	"sort"
	"strings"
	"sync"

	unicorn "github.com/unicorn-engine/unicorn/bindings/go/unicorn"
	"golang.org/x/arch/x86/x86asm"
)

type siteKind int

const (
	siteCall siteKind = iota
	siteJmp
	siteMovReg
)

type iatSite struct {
	siteRVA   uint32
	siteLen   int
	kind      siteKind
	movRegIdx int // 0..15 (x86: 0..7)
	api       ResolvedAPI
}

type thunkCandidate struct {
	siteRVA   uint32
	targetRVA uint32
	opcode    byte // 0xE8 or 0xE9
}

type iatFixResult struct {
	mode            string
	apis            []ResolvedAPI
	directRestored  int
	thunksResolved  int
	trampolinesUsed int
	unresolvedSites int
	tlsRelocated    bool
	vmpStripped     bool
	stripReason     string
	dropSections    []int
	extraRelocs     []RelocEntry
	clearDynBase    bool
}

type iatFixOptions struct {
	skipIAT  bool
	keepVMP  bool
	stripVMP bool
	workers  int
	verbose  bool
}

func fixImportsAndOEP(unp *unpackResult, opts iatFixOptions) (*iatFixResult, error) {
	pe := unp.pe
	res := &iatFixResult{
		mode: "none",
	}

	pe.entryPointRVA = unp.oep

	if opts.skipIAT {
		return res, nil
	}

	var sites []iatSite
	candidates := collectThunkCandidates(pe, unp.layout)
	if len(candidates) > 0 && len(unp.stubToAPI) > 0 {
		resolved, unresolved := resolveThunksWithUnicorn(pe, unp.layout, unp.stubToAPI, candidates, opts.workers)
		sites = resolved
		res.thunksResolved = len(resolved)
		res.unresolvedSites = unresolved
	}

	extraDirectAPIs, restoredCount := reconcileDirectSlots(pe, unp.layout, unp.directSlots)
	res.directRestored = restoredCount

	needIATFix := len(sites) > 0 || len(extraDirectAPIs) > 0
	if !needIATFix && hasImportsInsideVMP(pe, unp.layout) && len(pe.imports) > 0 {
		needIATFix = true
	}

	tlsRelocNeeded := tlsInsideVMP(pe, unp.layout)

	if needIATFix || tlsRelocNeeded {
		tramps, relocs, err := buildIATFixSection(pe, unp.layout, sites, extraDirectAPIs, tlsRelocNeeded)
		if err != nil {
			return nil, fmt.Errorf("build .iatfix: %w", err)
		}
		res.trampolinesUsed = tramps
		res.extraRelocs = append(res.extraRelocs, relocs...)
		res.tlsRelocated = tlsRelocNeeded
	}

	seenAPI := make(map[string]bool)
	for _, s := range sites {
		key := apiKey(s.api)
		if !seenAPI[key] {
			seenAPI[key] = true
			res.apis = append(res.apis, s.api)
		}
	}
	for _, d := range extraDirectAPIs {
		key := apiKey(d.api)
		if !seenAPI[key] {
			seenAPI[key] = true
			res.apis = append(res.apis, d.api)
		}
	}
	sort.Slice(res.apis, func(i, j int) bool {
		return apiKey(res.apis[i]) < apiKey(res.apis[j])
	})

	switch {
	case len(sites) > 0 && res.directRestored > 0:
		res.mode = "mixed"
	case len(sites) > 0:
		res.mode = "thunks"
	case res.directRestored > 0 || len(extraDirectAPIs) > 0:
		res.mode = "direct-slots"
	}

	if needIATFix {
		pe.dataDirectories[dirBoundImp] = DataDirectory{}
		pe.dataDirectories[dirDelayImp] = DataDirectory{}
	}

	if len(unp.layout.VMPIndices) > 0 && !opts.keepVMP {
		canStrip, reason := canStripVMPSections(pe, unp.layout, unp.oep, res.unresolvedSites, opts.stripVMP)
		res.stripReason = reason
		if canStrip {
			res.vmpStripped = true
			res.dropSections = append(res.dropSections, unp.layout.VMPIndices...)
			if !pe.is64 && len(res.extraRelocs) == 0 && (pe.dllChars&dllCharDynamicBase) != 0 {
				rva := pe.dataDirectories[dirBaseReloc].VirtualAddress
				if sidx := pe.sectionIndexAtRVA(rva); sidx >= 0 && unp.layout.isVMP(sidx) {
					res.clearDynBase = true
				}
			}
		}
	}

	if opts.verbose {
		fmt.Printf("  [iat] mode=%s direct=%d thunks=%d tramps=%d unresolved=%d strip=%v (%s)\n",
			res.mode, res.directRestored, res.thunksResolved, res.trampolinesUsed,
			res.unresolvedSites, res.vmpStripped, res.stripReason)
	}

	return res, nil
}

type directSlotAPI struct {
	slotRVA uint32
	api     ResolvedAPI
}

func collectThunkCandidates(pe *PEFile, layout SectionLayout) []thunkCandidate {
	var cands []thunkCandidate
	for _, sidx := range layout.OrigIndices {
		s := pe.sections[sidx]
		if (s.Characteristics & sectionMemExecute) == 0 {
			continue
		}
		start := s.VirtualAddress
		end := start + pe.sectionMappedSpan(s)
		if end > uint32(len(pe.mem)) {
			end = uint32(len(pe.mem))
		}
		if end < start+5 {
			continue
		}
		for rva := start; rva+5 <= end; rva++ {
			op := pe.mem[rva]
			if op != 0xE8 && op != 0xE9 {
				continue
			}
			rel := int32(binary.LittleEndian.Uint32(pe.mem[rva+1 : rva+5]))
			tgt64 := int64(rva) + 5 + int64(rel)
			if tgt64 < 0 || tgt64 >= int64(pe.sizeOfImage) {
				continue
			}
			tgt := uint32(tgt64)
			tsec := pe.sectionIndexAtRVA(tgt)
			if tsec >= 0 && layout.isVMP(tsec) {
				cands = append(cands, thunkCandidate{
					siteRVA:   rva,
					targetRVA: tgt,
					opcode:    op,
				})
			}
		}
	}
	return cands
}

func resolveThunksWithUnicorn(
	pe *PEFile,
	layout SectionLayout,
	stubToAPI map[uint64]ResolvedAPI,
	candidates []thunkCandidate,
	requestedWorkers int,
) ([]iatSite, int) {
	if len(candidates) == 0 {
		return nil, 0
	}

	workers := requestedWorkers
	if workers <= 0 {
		workers = runtime.NumCPU()
	}
	if workers > 8 {
		workers = 8
	}
	if workers > len(candidates) {
		workers = len(candidates)
	}
	if len(candidates) < 16 && workers > 2 {
		workers = 2
	}
	if workers < 1 {
		workers = 1
	}

	ch := make(chan thunkCandidate, len(candidates))
	for _, c := range candidates {
		ch <- c
	}
	close(ch)

	type workerOut struct {
		sites      []iatSite
		unresolved int
	}

	outs := make([]workerOut, workers)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			sites, unres := runThunkWorker(pe, layout, stubToAPI, ch)
			outs[id] = workerOut{sites: sites, unresolved: unres}
		}(w)
	}
	wg.Wait()

	var all []iatSite
	totalUnres := 0
	for _, o := range outs {
		all = append(all, o.sites...)
		totalUnres += o.unresolved
	}

	// Drop overlapping false hits from sequential byte scanning.
	sort.Slice(all, func(i, j int) bool {
		return all[i].siteRVA < all[j].siteRVA
	})
	dedup := make([]iatSite, 0, len(all))
	var coveredEnd uint32
	for _, s := range all {
		if s.siteRVA < coveredEnd {
			continue
		}
		dedup = append(dedup, s)
		coveredEnd = s.siteRVA + uint32(s.siteLen)
	}
	return dedup, totalUnres
}

func runThunkWorker(
	pe *PEFile,
	layout SectionLayout,
	stubToAPI map[uint64]ResolvedAPI,
	ch <-chan thunkCandidate,
) ([]iatSite, int) {
	mode := unicorn.MODE_32
	ptrSz := uint64(4)
	if pe.is64 {
		mode = unicorn.MODE_64
		ptrSz = 8
	}

	uc, err := unicorn.NewUnicorn(unicorn.ARCH_X86, mode)
	if err != nil {
		return nil, len(ch)
	}
	ensureUnicornReady()
	defer uc.Close()

	imgAligned := uint64(alignUp(pe.sizeOfImage, 0x1000))
	if imgAligned < uint64(len(pe.mem)) {
		imgAligned = uint64(alignUp(uint32(len(pe.mem)), 0x1000))
	}
	if err := uc.MemMapProt(pe.imageBase, imgAligned, unicorn.PROT_ALL); err != nil {
		return nil, 0
	}
	if err := uc.MemWrite(pe.imageBase, pe.mem); err != nil {
		return nil, 0
	}

	var stackBase uint64 = 0x00180000
	if pe.is64 {
		stackBase = 0x0000001000000000
	} else if pe.imageBase <= stackBase+0x10000 && pe.imageBase+imgAligned >= stackBase {
		stackBase = 0x40000000
	}
	const stackSize = uint64(0x10000)
	if err := uc.MemMapProt(stackBase, stackSize, unicorn.PROT_READ|unicorn.PROT_WRITE); err != nil {
		return nil, 0
	}
	initSP := stackBase + stackSize - 0x2000

	retSentinel := uint64(0xDEAD0000)
	if pe.is64 {
		retSentinel = 0x00007FFFFFFF0000
	}

	type dirtyWrite struct {
		addr uint64
		orig []byte
	}
	var dirties []dirtyWrite
	imgEnd := pe.imageBase + imgAligned

	uc.HookAdd(unicorn.HOOK_MEM_WRITE, func(u unicorn.Unicorn, typ int, addr uint64, size int, val int64) {
		if addr < pe.imageBase || addr >= imgEnd || size <= 0 || size > 32 {
			return
		}
		off := int(addr - pe.imageBase)
		if off+size <= len(pe.mem) {
			orig := make([]byte, size)
			copy(orig, pe.mem[off:off+size])
			dirties = append(dirties, dirtyWrite{addr: addr, orig: orig})
		}
	}, pe.imageBase, imgEnd-1)

	var (
		curSiteVA   uint64
		hitAPI      ResolvedAPI
		hasHitAPI   bool
		returnedPC  uint64
		hasReturned bool
		faulted     bool
		stepCount   int
	)

	uc.HookAdd(unicorn.HOOK_CODE, func(u unicorn.Unicorn, addr uint64, size uint32) {
		stepCount++
		if stepCount == 1 {
			return
		}
		if api, ok := stubToAPI[addr]; ok {
			hitAPI = api
			hasHitAPI = true
			u.Stop()
			return
		}
		if addr == retSentinel {
			u.Stop()
			return
		}
		if addr >= curSiteVA && addr <= curSiteVA+12 {
			returnedPC = addr
			hasReturned = true
			u.Stop()
			return
		}
		// Execution returning into unrelated .text is normal code, not an import thunk.
		if addr >= pe.imageBase && addr < imgEnd {
			rva := uint32(addr - pe.imageBase)
			sec := pe.sectionIndexAtRVA(rva)
			if sec >= 0 && !layout.isVMP(sec) {
				u.Stop()
				return
			}
		}
	}, 1, 0)

	uc.HookAdd(unicorn.HOOK_MEM_UNMAPPED|unicorn.HOOK_MEM_PROT, func(u unicorn.Unicorn, typ int, addr uint64, size int, val int64) bool {
		if typ == unicorn.MEM_FETCH_UNMAPPED {
			if api, ok := stubToAPI[addr]; ok {
				hitAPI = api
				hasHitAPI = true
				u.Stop()
				return true
			}
			if addr >= curSiteVA && addr <= curSiteVA+12 {
				returnedPC = addr
				hasReturned = true
				u.Stop()
				return true
			}
		}
		faulted = true
		return false
	}, 1, 0)

	uc.HookAdd(unicorn.HOOK_INTR, func(u unicorn.Unicorn, intno uint32) {
		faulted = true
		u.Stop()
	}, 1, 0)

	clearGPRs := func() {
		regs := []int{
			unicorn.X86_REG_RAX, unicorn.X86_REG_RBX, unicorn.X86_REG_RCX, unicorn.X86_REG_RDX,
			unicorn.X86_REG_RSI, unicorn.X86_REG_RDI, unicorn.X86_REG_RBP,
			unicorn.X86_REG_R8, unicorn.X86_REG_R9, unicorn.X86_REG_R10, unicorn.X86_REG_R11,
			unicorn.X86_REG_R12, unicorn.X86_REG_R13, unicorn.X86_REG_R14, unicorn.X86_REG_R15,
		}
		if !pe.is64 {
			regs = []int{
				unicorn.X86_REG_EAX, unicorn.X86_REG_EBX, unicorn.X86_REG_ECX, unicorn.X86_REG_EDX,
				unicorn.X86_REG_ESI, unicorn.X86_REG_EDI, unicorn.X86_REG_EBP,
			}
		}
		for _, r := range regs {
			uc.RegWrite(r, 0)
		}
	}
	clearGPRs()
	baseCtx, err := uc.ContextSave(nil)
	if err != nil {
		return nil, 0
	}

	var zeroStack [512]byte
	var sentinelBuf [8]byte
	if pe.is64 {
		binary.LittleEndian.PutUint64(sentinelBuf[:], retSentinel)
	} else {
		binary.LittleEndian.PutUint32(sentinelBuf[:4], uint32(retSentinel))
	}

	var resolved []iatSite
	unresolved := 0

	for cand := range ch {
		for i := len(dirties) - 1; i >= 0; i-- {
			_ = uc.MemWrite(dirties[i].addr, dirties[i].orig)
		}
		dirties = dirties[:0]

		_ = uc.ContextRestore(baseCtx)
		_ = uc.MemWrite(initSP-256, zeroStack[:])
		_ = uc.MemWrite(initSP, sentinelBuf[:ptrSz])

		if pe.is64 {
			uc.RegWrite(unicorn.X86_REG_RSP, initSP)
		} else {
			uc.RegWrite(unicorn.X86_REG_ESP, uint64(uint32(initSP)))
		}

		curSiteVA = pe.imageBase + uint64(cand.siteRVA)
		hitAPI = ResolvedAPI{}
		hasHitAPI = false
		returnedPC = 0
		hasReturned = false
		faulted = false
		stepCount = 0

		_ = uc.StartWithOptions(curSiteVA, 0, &unicorn.UcOptions{Count: 800})

		if hasHitAPI {
			var sp uint64
			if pe.is64 {
				sp, _ = uc.RegRead(unicorn.X86_REG_RSP)
			} else {
				sp, _ = uc.RegRead(unicorn.X86_REG_ESP)
			}
			topBytes, err := uc.MemRead(sp, ptrSz)
			var topVal uint64
			if err == nil && len(topBytes) == int(ptrSz) {
				if pe.is64 {
					topVal = binary.LittleEndian.Uint64(topBytes)
				} else {
					topVal = uint64(binary.LittleEndian.Uint32(topBytes))
				}
			}

			if cand.opcode == 0xE8 && topVal >= curSiteVA+5 && topVal <= curSiteVA+8 {
				siteLen := int(topVal - curSiteVA)
				resolved = append(resolved, iatSite{
					siteRVA: cand.siteRVA,
					siteLen: siteLen,
					kind:    siteCall,
					api:     hitAPI,
				})
				continue
			}

			if cand.opcode == 0xE9 || topVal == retSentinel {
				resolved = append(resolved, iatSite{
					siteRVA: cand.siteRVA,
					siteLen: 5,
					kind:    siteJmp,
					api:     hitAPI,
				})
				continue
			}
		}

		if hasReturned && returnedPC >= curSiteVA+5 {
			if regIdx, api, ok := findStubInGPRs(uc, pe.is64, stubToAPI); ok {
				siteLen := int(returnedPC - curSiteVA)
				minLen := 6
				if pe.is64 {
					minLen = 7
				} else if regIdx == 0 {
					minLen = 5
				}
				if siteLen >= minLen {
					resolved = append(resolved, iatSite{
						siteRVA:   cand.siteRVA,
						siteLen:   siteLen,
						kind:      siteMovReg,
						movRegIdx: regIdx,
						api:       api,
					})
					continue
				}
				unresolved++
				continue
			}
		}

		if !faulted && stepCount > 2 && stepCount < 800 {
			pcReg := unicorn.X86_REG_EIP
			if pe.is64 {
				pcReg = unicorn.X86_REG_RIP
			}
			pc, _ := uc.RegRead(pcReg)
			if pc >= 0x50000000 && !hasHitAPI && !hasReturned {
				unresolved++
			}
		}
	}

	return resolved, unresolved
}

func findStubInGPRs(uc unicorn.Unicorn, is64 bool, stubToAPI map[uint64]ResolvedAPI) (int, ResolvedAPI, bool) {
	if is64 {
		regs := []int{
			unicorn.X86_REG_RAX, unicorn.X86_REG_RCX, unicorn.X86_REG_RDX, unicorn.X86_REG_RBX,
			unicorn.X86_REG_RSP, unicorn.X86_REG_RBP, unicorn.X86_REG_RSI, unicorn.X86_REG_RDI,
			unicorn.X86_REG_R8, unicorn.X86_REG_R9, unicorn.X86_REG_R10, unicorn.X86_REG_R11,
			unicorn.X86_REG_R12, unicorn.X86_REG_R13, unicorn.X86_REG_R14, unicorn.X86_REG_R15,
		}
		for idx, r := range regs {
			if idx == 4 { // RSP is stack pointer, skip
				continue
			}
			v, _ := uc.RegRead(r)
			if api, ok := stubToAPI[v]; ok {
				return idx, api, true
			}
		}
		return -1, ResolvedAPI{}, false
	}

	regs := []int{
		unicorn.X86_REG_EAX, unicorn.X86_REG_ECX, unicorn.X86_REG_EDX, unicorn.X86_REG_EBX,
		unicorn.X86_REG_ESP, unicorn.X86_REG_EBP, unicorn.X86_REG_ESI, unicorn.X86_REG_EDI,
	}
	for idx, r := range regs {
		if idx == 4 {
			continue
		}
		v, _ := uc.RegRead(r)
		v32 := uint64(uint32(v))
		if api, ok := stubToAPI[v32]; ok {
			return idx, api, true
		}
	}
	return -1, ResolvedAPI{}, false
}

func reconcileDirectSlots(pe *PEFile, layout SectionLayout, directSlots map[uint32]ResolvedAPI) ([]directSlotAPI, int) {
	if len(directSlots) == 0 {
		return nil, 0
	}

	byIATRVA := make(map[uint32]ImportEntry, len(pe.imports))
	for _, imp := range pe.imports {
		byIATRVA[imp.IATRVA] = imp
	}

	var extra []directSlotAPI
	restored := 0

	sortedRVAs := make([]uint32, 0, len(directSlots))
	for rva := range directSlots {
		sortedRVAs = append(sortedRVAs, rva)
	}
	sort.Slice(sortedRVAs, func(i, j int) bool { return sortedRVAs[i] < sortedRVAs[j] })

	for _, rva := range sortedRVAs {
		api := directSlots[rva]
		sec := pe.sectionIndexAtRVA(rva)
		if sec < 0 || layout.isVMP(sec) {
			continue
		}
		if imp, ok := byIATRVA[rva]; ok {
			// Restore overwritten FirstThunk back to its INT entry for OS loader binding.
			if imp.INTRVA != 0 {
				if pe.is64 {
					origVal, okRead := pe.readU64RVA(imp.INTRVA)
					if okRead {
						pe.writeU64RVA(rva, origVal)
						restored++
						continue
					}
				} else {
					origVal, okRead := pe.readU32RVA(imp.INTRVA)
					if okRead {
						pe.writeU32RVA(rva, origVal)
						restored++
						continue
					}
				}
			}
		}
		extra = append(extra, directSlotAPI{slotRVA: rva, api: api})
	}
	return extra, restored
}

func hasImportsInsideVMP(pe *PEFile, layout SectionLayout) bool {
	impRVA := pe.dataDirectories[dirImport].VirtualAddress
	if impRVA != 0 {
		if sec := pe.sectionIndexAtRVA(impRVA); sec >= 0 && layout.isVMP(sec) {
			return true
		}
	}
	for _, imp := range pe.imports {
		if sec := pe.sectionIndexAtRVA(imp.IATRVA); sec >= 0 && layout.isVMP(sec) {
			return true
		}
	}
	return false
}

func tlsInsideVMP(pe *PEFile, layout SectionLayout) bool {
	tls := pe.dataDirectories[dirTLS]
	if tls.VirtualAddress == 0 {
		return false
	}
	if s := pe.sectionIndexAtRVA(tls.VirtualAddress); s >= 0 && layout.isVMP(s) {
		return true
	}
	if pe.is64 {
		cbVA, ok := pe.readU64RVA(tls.VirtualAddress + 24)
		if ok && pe.inImage(cbVA) {
			if s := pe.sectionIndexAtVA(cbVA); s >= 0 && layout.isVMP(s) {
				return true
			}
		}
	} else {
		cbVA, ok := pe.readU32RVA(tls.VirtualAddress + 12)
		if ok && pe.inImage(uint64(cbVA)) {
			if s := pe.sectionIndexAtVA(uint64(cbVA)); s >= 0 && layout.isVMP(s) {
				return true
			}
		}
	}
	return false
}

func buildIATFixSection(
	pe *PEFile,
	layout SectionLayout,
	sites []iatSite,
	extraDirect []directSlotAPI,
	relocTLS bool,
) (int, []RelocEntry, error) {
	apiMap := make(map[string]ResolvedAPI)
	dllAPIs := make(map[string][]string)

	addAPI := func(api ResolvedAPI) string {
		if api.DLL == "" {
			return ""
		}
		api.DLL = strings.ToLower(api.DLL)
		k := apiKey(api)
		if _, exists := apiMap[k]; !exists {
			apiMap[k] = api
			dllAPIs[api.DLL] = append(dllAPIs[api.DLL], k)
		}
		return k
	}

	// Preserve existing non-VMP imports alongside newly recovered ones.
	for _, imp := range pe.imports {
		if sec := pe.sectionIndexAtRVA(imp.IATRVA); sec >= 0 && !layout.isVMP(sec) {
			addAPI(ResolvedAPI{
				DLL:       imp.LibraryName,
				Name:      imp.FuncName,
				Ordinal:   imp.Ordinal,
				ByOrdinal: imp.ByOrdinal,
			})
		}
	}
	for _, d := range extraDirect {
		addAPI(d.api)
	}
	for _, s := range sites {
		addAPI(s.api)
	}

	if len(apiMap) == 0 && !relocTLS {
		return 0, nil, nil
	}

	dlls := make([]string, 0, len(dllAPIs))
	for d := range dllAPIs {
		sort.Strings(dllAPIs[d])
		dlls = append(dlls, d)
	}
	sort.Strings(dlls)

	ptrSz := pe.ptrSize()

	var payload []byte
	pad2 := func() {
		if len(payload)%2 != 0 {
			payload = append(payload, 0)
		}
	}
	pad8 := func() {
		for len(payload)%8 != 0 {
			payload = append(payload, 0)
		}
	}

	appendZeroes := func(n int) int {
		off := len(payload)
		payload = append(payload, make([]byte, n)...)
		return off
	}

	secRVA := pe.nextSectionRVA()
	apiSlotOff := make(map[string]int, len(apiMap))
	dllIATOff := make(map[string]int, len(dlls))
	dllINTOff := make(map[string]int, len(dlls))

	for _, dll := range dlls {
		keys := dllAPIs[dll]
		dllIATOff[dll] = len(payload)
		for _, k := range keys {
			apiSlotOff[k] = len(payload)
			appendZeroes(ptrSz)
		}
		appendZeroes(ptrSz)
	}
	iatTotalSize := uint32(len(payload))

	for _, dll := range dlls {
		keys := dllAPIs[dll]
		dllINTOff[dll] = len(payload)
		appendZeroes((len(keys) + 1) * ptrSz)
	}

	idtOff := appendZeroes((len(dlls) + 1) * 20)

	for _, dll := range dlls {
		keys := dllAPIs[dll]
		for idx, k := range keys {
			api := apiMap[k]
			var thunkVal uint64
			if api.ByOrdinal || api.Name == "" {
				ord := uint64(api.Ordinal)
				if pe.is64 {
					thunkVal = 0x8000000000000000 | ord
				} else {
					thunkVal = 0x80000000 | ord
				}
			} else {
				pad2()
				hnRVA := secRVA + uint32(len(payload))
				payload = append(payload, 0, 0)
				payload = append(payload, []byte(api.Name)...)
				payload = append(payload, 0)
				thunkVal = uint64(hnRVA)
			}

			iatPos := dllIATOff[dll] + idx*ptrSz
			intPos := dllINTOff[dll] + idx*ptrSz
			if pe.is64 {
				binary.LittleEndian.PutUint64(payload[iatPos:], thunkVal)
				binary.LittleEndian.PutUint64(payload[intPos:], thunkVal)
			} else {
				binary.LittleEndian.PutUint32(payload[iatPos:], uint32(thunkVal))
				binary.LittleEndian.PutUint32(payload[intPos:], uint32(thunkVal))
			}
		}
	}

	for i, dll := range dlls {
		nameRVA := secRVA + uint32(len(payload))
		payload = append(payload, []byte(dll)...)
		payload = append(payload, 0)

		desc := payload[idtOff+i*20 : idtOff+(i+1)*20]
		binary.LittleEndian.PutUint32(desc[0:], secRVA+uint32(dllINTOff[dll]))
		binary.LittleEndian.PutUint32(desc[12:], nameRVA)
		binary.LittleEndian.PutUint32(desc[16:], secRVA+uint32(dllIATOff[dll]))
	}

	// 5-byte call/jmp sites can't hold 6-byte FF 15/FF 25 inline, so emit trampolines.
	var relocs []RelocEntry
	tramps := 0
	trampRVA := make([]uint32, len(sites))
	for i, s := range sites {
		if s.kind == siteMovReg || s.siteLen >= 6 {
			continue
		}
		k := apiKey(s.api)
		slotRVA := secRVA + uint32(apiSlotOff[k])
		pad2()
		curTrampOff := len(payload)
		curTrampRVA := secRVA + uint32(curTrampOff)
		trampRVA[i] = curTrampRVA
		tramps++

		if pe.is64 {
			disp := int32(int64(slotRVA) - int64(curTrampRVA+6))
			payload = append(payload, 0xFF, 0x25, 0, 0, 0, 0)
			binary.LittleEndian.PutUint32(payload[curTrampOff+2:], uint32(disp))
		} else {
			slotVA := uint32(pe.imageBase) + slotRVA
			payload = append(payload, 0xFF, 0x25, 0, 0, 0, 0)
			binary.LittleEndian.PutUint32(payload[curTrampOff+2:], slotVA)
			relocs = append(relocs, RelocEntry{RVA: curTrampRVA + 2, Type: relocTypeHighLow})
		}
	}

	var newTLSRVA, newTLSSize uint32
	if relocTLS {
		pad8()
		tlsRelocs, tRVA, tSz := copyTLSToPayload(pe, &payload, secRVA)
		relocs = append(relocs, tlsRelocs...)
		newTLSRVA = tRVA
		newTLSSize = tSz
	}

	for i, s := range sites {
		slotRVA := secRVA + uint32(apiSlotOff[apiKey(s.api)])
		siteRelocs := patchIATSite(pe, s, slotRVA, trampRVA[i])
		relocs = append(relocs, siteRelocs...)
	}

	if len(extraDirect) > 0 {
		oldToNew := make(map[uint32]uint32, len(extraDirect))
		for _, d := range extraDirect {
			oldToNew[d.slotRVA] = secRVA + uint32(apiSlotOff[apiKey(d.api)])
		}
		moreRelocs := redirectDirectSlotRefs(pe, layout, oldToNew)
		relocs = append(relocs, moreRelocs...)
	}

	_, _ = pe.appendSection(".iatfix", payload, sectionCntCode|sectionCntInitData|sectionMemRead|sectionMemWrite|sectionMemExecute)

	if len(dlls) > 0 {
		pe.dataDirectories[dirImport] = DataDirectory{
			VirtualAddress: secRVA + uint32(idtOff),
			Size:           uint32((len(dlls) + 1) * 20),
		}
		pe.dataDirectories[dirIAT] = DataDirectory{
			VirtualAddress: secRVA,
			Size:           iatTotalSize,
		}
	}
	if relocTLS && newTLSRVA != 0 {
		pe.dataDirectories[dirTLS] = DataDirectory{
			VirtualAddress: newTLSRVA,
			Size:           newTLSSize,
		}
	}

	return tramps, relocs, nil
}

func patchIATSite(pe *PEFile, s iatSite, slotRVA, trampRVA uint32) []RelocEntry {
	var relocs []RelocEntry
	rva := s.siteRVA

	switch s.kind {
	case siteCall:
		if trampRVA != 0 && s.siteLen < 6 {
			disp := int32(int64(trampRVA) - int64(rva+5))
			buf := make([]byte, 5)
			buf[0] = 0xE8
			binary.LittleEndian.PutUint32(buf[1:], uint32(disp))
			pe.writeMemBytes(rva, buf)
			return nil
		}
		buf := make([]byte, s.siteLen)
		buf[0] = 0xFF
		buf[1] = 0x15
		if pe.is64 {
			disp := int32(int64(slotRVA) - int64(rva+6))
			binary.LittleEndian.PutUint32(buf[2:], uint32(disp))
		} else {
			slotVA := uint32(pe.imageBase) + slotRVA
			binary.LittleEndian.PutUint32(buf[2:], slotVA)
			relocs = append(relocs, RelocEntry{RVA: rva + 2, Type: relocTypeHighLow})
		}
		for i := 6; i < len(buf); i++ {
			buf[i] = 0x90
		}
		pe.writeMemBytes(rva, buf)

	case siteJmp:
		if trampRVA != 0 && s.siteLen < 6 {
			disp := int32(int64(trampRVA) - int64(rva+5))
			buf := make([]byte, 5)
			buf[0] = 0xE9
			binary.LittleEndian.PutUint32(buf[1:], uint32(disp))
			pe.writeMemBytes(rva, buf)
			return nil
		}
		buf := make([]byte, s.siteLen)
		buf[0] = 0xFF
		buf[1] = 0x25
		if pe.is64 {
			disp := int32(int64(slotRVA) - int64(rva+6))
			binary.LittleEndian.PutUint32(buf[2:], uint32(disp))
		} else {
			slotVA := uint32(pe.imageBase) + slotRVA
			binary.LittleEndian.PutUint32(buf[2:], slotVA)
			relocs = append(relocs, RelocEntry{RVA: rva + 2, Type: relocTypeHighLow})
		}
		for i := 6; i < len(buf); i++ {
			buf[i] = 0x90
		}
		pe.writeMemBytes(rva, buf)

	case siteMovReg:
		buf := make([]byte, s.siteLen)
		if pe.is64 {
			if s.siteLen < 7 {
				return nil
			}
			rex := byte(0x48)
			if s.movRegIdx >= 8 {
				rex = 0x4C
			}
			modrm := byte(0x05 | ((s.movRegIdx & 7) << 3))
			disp := int32(int64(slotRVA) - int64(rva+7))
			buf[0] = rex
			buf[1] = 0x8B
			buf[2] = modrm
			binary.LittleEndian.PutUint32(buf[3:], uint32(disp))
			for i := 7; i < len(buf); i++ {
				buf[i] = 0x90
			}
		} else {
			slotVA := uint32(pe.imageBase) + slotRVA
			if s.movRegIdx == 0 && s.siteLen == 5 {
				buf[0] = 0xA1
				binary.LittleEndian.PutUint32(buf[1:], slotVA)
				relocs = append(relocs, RelocEntry{RVA: rva + 1, Type: relocTypeHighLow})
			} else if s.siteLen >= 6 {
				buf[0] = 0x8B
				buf[1] = byte(0x05 | ((s.movRegIdx & 7) << 3))
				binary.LittleEndian.PutUint32(buf[2:], slotVA)
				relocs = append(relocs, RelocEntry{RVA: rva + 2, Type: relocTypeHighLow})
				for i := 6; i < len(buf); i++ {
					buf[i] = 0x90
				}
			}
		}
		pe.writeMemBytes(rva, buf)
	}
	return relocs
}

func redirectDirectSlotRefs(pe *PEFile, layout SectionLayout, oldToNew map[uint32]uint32) []RelocEntry {
	var relocs []RelocEntry
	for _, sidx := range layout.OrigIndices {
		s := pe.sections[sidx]
		if (s.Characteristics & sectionMemExecute) == 0 {
			continue
		}
		start := s.VirtualAddress
		end := start + pe.sectionMappedSpan(s)
		if end > uint32(len(pe.mem)) {
			end = uint32(len(pe.mem))
		}
		mode := 32
		if pe.is64 {
			mode = 64
		}
		rva := start
		for rva < end {
			ins, err := x86asm.Decode(pe.mem[rva:end], mode)
			if err != nil || ins.Len == 0 {
				rva++
				continue
			}
			for _, arg := range ins.Args {
				mem, ok := arg.(x86asm.Mem)
				if !ok {
					continue
				}
				if pe.is64 && mem.Base == x86asm.RIP && ins.Len >= 6 {
					target := uint32(int64(rva) + int64(ins.Len) + mem.Disp)
					if newSlot, found := oldToNew[target]; found {
						newDisp := int32(int64(newSlot) - int64(rva) - int64(ins.Len))
						pe.writeU32RVA(rva+uint32(ins.Len)-4, uint32(newDisp))
					}
				} else if !pe.is64 && mem.Base == 0 && mem.Index == 0 && mem.Disp != 0 && ins.Len >= 5 {
					va := uint32(mem.Disp)
					if uint64(va) >= pe.imageBase {
						target := va - uint32(pe.imageBase)
						if newSlot, found := oldToNew[target]; found {
							dispOff := rva + uint32(ins.Len) - 4
							pe.writeU32RVA(dispOff, uint32(pe.imageBase)+newSlot)
							relocs = append(relocs, RelocEntry{RVA: dispOff, Type: relocTypeHighLow})
						}
					}
				}
			}
			rva += uint32(ins.Len)
		}
	}
	return relocs
}

func copyTLSToPayload(pe *PEFile, payload *[]byte, secRVA uint32) ([]RelocEntry, uint32, uint32) {
	oldTLS := pe.dataDirectories[dirTLS]
	if oldTLS.VirtualAddress == 0 {
		return nil, 0, 0
	}
	var relocs []RelocEntry

	if pe.is64 {
		origBytes, okOrig := pe.readMemBytes(oldTLS.VirtualAddress, 40)
		if !okOrig || len(origBytes) < 40 {
			return nil, 0, 0
		}
		dirOff := len(*payload)
		dirRVA := secRVA + uint32(dirOff)
		*payload = append(*payload, origBytes...)

		cbVA := binary.LittleEndian.Uint64(origBytes[24:32])
		if cbVA != 0 && pe.inImage(cbVA) {
			cbRVA := uint32(cbVA - pe.imageBase)
			var cbs []uint64
			for cur := cbRVA; cur+8 <= uint32(len(pe.mem)); cur += 8 {
				fn, ok := pe.readU64RVA(cur)
				if !ok || fn == 0 {
					break
				}
				cbs = append(cbs, fn)
				if len(cbs) > 64 {
					break
				}
			}
			for len(*payload)%8 != 0 {
				*payload = append(*payload, 0)
			}
			newCBOff := len(*payload)
			newCBRVA := secRVA + uint32(newCBOff)
			for i, fn := range cbs {
				var b [8]byte
				binary.LittleEndian.PutUint64(b[:], fn)
				*payload = append(*payload, b[:]...)
				relocs = append(relocs, RelocEntry{RVA: newCBRVA + uint32(i)*8, Type: relocTypeDir64})
			}
			*payload = append(*payload, make([]byte, 8)...)
			binary.LittleEndian.PutUint64((*payload)[dirOff+24:], pe.imageBase+uint64(newCBRVA))
			relocs = append(relocs, RelocEntry{RVA: dirRVA + 24, Type: relocTypeDir64})
		}

		for len(*payload)%8 != 0 {
			*payload = append(*payload, 0)
		}
		idxRVA := secRVA + uint32(len(*payload))
		*payload = append(*payload, 0, 0, 0, 0)
		binary.LittleEndian.PutUint64((*payload)[dirOff+16:], pe.imageBase+uint64(idxRVA))
		relocs = append(relocs, RelocEntry{RVA: dirRVA + 16, Type: relocTypeDir64})

		return relocs, dirRVA, 40
	}

	origBytes, okOrig := pe.readMemBytes(oldTLS.VirtualAddress, 24)
	if !okOrig || len(origBytes) < 24 {
		return nil, 0, 0
	}
	dirOff := len(*payload)
	dirRVA := secRVA + uint32(dirOff)
	*payload = append(*payload, origBytes...)

	cbVA := binary.LittleEndian.Uint32(origBytes[12:16])
	if cbVA != 0 && pe.inImage(uint64(cbVA)) {
		cbRVA := uint32(uint64(cbVA) - pe.imageBase)
		var cbs []uint32
		for cur := cbRVA; cur+4 <= uint32(len(pe.mem)); cur += 4 {
			fn, ok := pe.readU32RVA(cur)
			if !ok || fn == 0 {
				break
			}
			cbs = append(cbs, fn)
			if len(cbs) > 64 {
				break
			}
		}
		for len(*payload)%4 != 0 {
			*payload = append(*payload, 0)
		}
		newCBRVA := secRVA + uint32(len(*payload))
		for i, fn := range cbs {
			var b [4]byte
			binary.LittleEndian.PutUint32(b[:], fn)
			*payload = append(*payload, b[:]...)
			relocs = append(relocs, RelocEntry{RVA: newCBRVA + uint32(i)*4, Type: relocTypeHighLow})
		}
		*payload = append(*payload, 0, 0, 0, 0)
		binary.LittleEndian.PutUint32((*payload)[dirOff+12:], uint32(pe.imageBase)+newCBRVA)
		relocs = append(relocs, RelocEntry{RVA: dirRVA + 12, Type: relocTypeHighLow})
	}

	for len(*payload)%4 != 0 {
		*payload = append(*payload, 0)
	}
	idxRVA := secRVA + uint32(len(*payload))
	*payload = append(*payload, 0, 0, 0, 0)
	binary.LittleEndian.PutUint32((*payload)[dirOff+8:], uint32(pe.imageBase)+idxRVA)
	relocs = append(relocs, RelocEntry{RVA: dirRVA + 8, Type: relocTypeHighLow})

	return relocs, dirRVA, 24
}

func canStripVMPSections(pe *PEFile, layout SectionLayout, oep uint32, unresolved int, forceRequested bool) (bool, string) {
	if oep == 0 {
		return false, "OEP not recovered"
	}
	if oepSec := pe.sectionIndexAtRVA(oep); oepSec < 0 || layout.isVMP(oepSec) {
		return false, "OEP still points into VMP section"
	}
	if unresolved > 0 && !forceRequested {
		return false, fmt.Sprintf("%d unresolved import thunk(s) remain", unresolved)
	}

	essentialDirs := []struct {
		idx  int
		name string
	}{
		{dirExport, "Export"},
		{dirResource, "Resource"},
		{dirException, "Exception"},
		{dirSecurity, "Security"},
		{dirTLS, "TLS"},
		{dirLoadConfig, "LoadConfig"},
		{dirCLR, "CLR"},
	}
	for _, d := range essentialDirs {
		va := pe.dataDirectories[d.idx].VirtualAddress
		if va == 0 || pe.dataDirectories[d.idx].Size == 0 {
			continue
		}
		if sec := pe.sectionIndexAtRVA(va); sec >= 0 && layout.isVMP(sec) {
			return false, fmt.Sprintf("%s directory inside VMP section", d.name)
		}
	}

	mode := 32
	if pe.is64 {
		mode = 64
	}

	// Walk reachable code from OEP to ensure no branches still enter VMP sections.
	visited := make(map[uint32]bool)
	queue := []uint32{oep}

	for len(queue) > 0 && len(visited) < 250000 {
		cur := queue[len(queue)-1]
		queue = queue[:len(queue)-1]
		if visited[cur] {
			continue
		}
		sec := pe.sectionIndexAtRVA(cur)
		if sec < 0 {
			continue
		}
		if layout.isVMP(sec) {
			return false, fmt.Sprintf("CFG reaches VMP section at RVA 0x%x", cur)
		}
		s := pe.sections[sec]
		if (s.Characteristics & sectionMemExecute) == 0 {
			continue
		}
		secEnd := s.VirtualAddress + pe.sectionMappedSpan(s)
		if secEnd > uint32(len(pe.mem)) {
			secEnd = uint32(len(pe.mem))
		}

		for cur < secEnd {
			if visited[cur] {
				break
			}
			visited[cur] = true
			ins, err := x86asm.Decode(pe.mem[cur:secEnd], mode)
			if err != nil || ins.Len == 0 {
				break
			}
			next := cur + uint32(ins.Len)

			if rel, ok := branchRelTarget(ins, cur); ok {
				tsec := pe.sectionIndexAtRVA(rel)
				if tsec >= 0 && layout.isVMP(tsec) {
					return false, fmt.Sprintf("instruction at 0x%x targets VMP RVA 0x%x", cur, rel)
				}
				if tsec >= 0 && !visited[rel] && len(queue) < 50000 {
					queue = append(queue, rel)
				}
				if ins.Op == x86asm.JMP {
					break
				}
			}
			if ins.Op == x86asm.RET || ins.Op == x86asm.IRET || ins.Op == x86asm.INT {
				break
			}
			cur = next
		}
	}

	// Check 16-byte aligned functions not directly reachable from OEP (e.g. callbacks).
	for _, sidx := range layout.OrigIndices {
		s := pe.sections[sidx]
		if (s.Characteristics & sectionMemExecute) == 0 {
			continue
		}
		start := alignUp(s.VirtualAddress, 16)
		end := s.VirtualAddress + pe.sectionMappedSpan(s)
		if end > uint32(len(pe.mem)) {
			end = uint32(len(pe.mem))
		}
		for fn := start; fn+16 <= end; fn += 16 {
			if visited[fn] {
				continue
			}
			cur := fn
			for steps := 0; steps < 64 && cur < end; steps++ {
				ins, err := x86asm.Decode(pe.mem[cur:end], mode)
				if err != nil || ins.Len == 0 {
					break
				}
				if rel, ok := branchRelTarget(ins, cur); ok {
					if tsec := pe.sectionIndexAtRVA(rel); tsec >= 0 && layout.isVMP(tsec) {
						return false, fmt.Sprintf("function at 0x%x targets VMP RVA 0x%x", fn, rel)
					}
				}
				if ins.Op == x86asm.RET || ins.Op == x86asm.JMP {
					break
				}
				cur += uint32(ins.Len)
			}
		}
	}

	return true, "no remaining VMP references detected"
}

func branchRelTarget(ins x86asm.Inst, rva uint32) (uint32, bool) {
	switch ins.Op {
	case x86asm.CALL, x86asm.JMP,
		x86asm.JA, x86asm.JAE, x86asm.JB, x86asm.JBE,
		x86asm.JE, x86asm.JG, x86asm.JGE, x86asm.JL,
		x86asm.JLE, x86asm.JNE, x86asm.JNO, x86asm.JNP,
		x86asm.JNS, x86asm.JO, x86asm.JP, x86asm.JS,
		x86asm.JECXZ, x86asm.JRCXZ, x86asm.LOOP, x86asm.LOOPE, x86asm.LOOPNE:
		if rel, ok := ins.Args[0].(x86asm.Rel); ok {
			t := int64(rva) + int64(ins.Len) + int64(rel)
			if t >= 0 {
				return uint32(t), true
			}
		}
	}
	return 0, false
}

func apiKey(a ResolvedAPI) string {
	dll := strings.ToLower(a.DLL)
	if a.ByOrdinal || a.Name == "" {
		return fmt.Sprintf("%s!#%d", dll, a.Ordinal)
	}
	return fmt.Sprintf("%s!%s", dll, a.Name)
}
