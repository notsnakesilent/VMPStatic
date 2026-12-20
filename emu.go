package main

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"encoding/binary"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"unicode/utf16"

	"github.com/unicorn-engine/unicorn/bindings/go/unicorn"
	"golang.org/x/arch/x86/x86asm"
)

//go:embed sysexports.gz
var embeddedSysExports []byte

type sysExportEntry struct {
	ordinal uint16
	name    string
}

var (
	sysExpOnce sync.Once
	sysExpDB   map[string][]sysExportEntry
)

func loadSysExportsDB() map[string][]sysExportEntry {
	sysExpOnce.Do(func() {
		sysExpDB = make(map[string][]sysExportEntry, 280)
		zr, err := gzip.NewReader(bytes.NewReader(embeddedSysExports))
		if err != nil {
			return
		}
		defer zr.Close()
		raw, err := io.ReadAll(zr)
		if err != nil {
			return
		}
		var curDLL string
		for _, line := range strings.Split(string(raw), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
				curDLL = strings.ToLower(line[1 : len(line)-1])
				continue
			}
			if curDLL == "" {
				continue
			}
			colon := strings.IndexByte(line, ':')
			if colon <= 0 {
				continue
			}
			var ord uint16
			fmt.Sscanf(line[:colon], "%d", &ord)
			sysExpDB[curDLL] = append(sysExpDB[curDLL], sysExportEntry{
				ordinal: ord,
				name:    line[colon+1:],
			})
		}
	})
	return sysExpDB
}

type ResolvedAPI struct {
	DLL       string
	Name      string
	Ordinal   uint16
	ByOrdinal bool
	StubVA    uint64
}

type synthModule struct {
	lowName   string
	base      uint64
	size      uint64
	stubBase  uint32
	nextDynID uint32
	maxDyn    uint32
	mem       []byte
	byName    map[string]uint64
	byOrdinal map[uint16]uint64
}

// WinLoader emulates VMP's entry-point loader inside Unicorn Engine without
// executing the target on the host OS.
type WinLoader struct {
	uc           unicorn.Unicorn
	pe           *PEFile
	layout       SectionLayout
	is64         bool
	ptrSz        uint64
	imgEnd       uint64
	stackBase    uint64
	stackSize    uint64
	heapBase     uint64
	heapSize     uint64
	heapCursor   uint64
	tebBase      uint64
	pebBase      uint64
	ldrBase      uint64
	ldrCount     int
	ldrStrCursor uint32
	kuserBase    uint64
	rawFileBase  uint64
	rawFileSize  uint64
	cleanImgBase uint64
	cleanImgSize uint64
	gdtBase      uint64

	dllAreaBase uint64
	dllAreaEnd  uint64
	nextDLLBase uint64
	dllStep     uint64
	modules     map[string]*synthModule
	modByBase   map[uint64]*synthModule
	modOrder    []*synthModule
	zwNames     []string

	stubToAPI    map[uint64]ResolvedAPI
	apiToStub    map[string]uint64
	writtenSlots map[uint32]uint64
	unpackedSecs map[int]bool

	origExecSecs []bool
	vmpSecs      []bool
	secBounds    []secBound

	handles      map[uint64]string
	nextHandle   uint64
	tlsSlots     map[uint32]uint64
	nextTLS      uint32
	lastErr      uint32
	threadHidden bool
	sehCtxVA     uint64

	oep        uint32
	reachedOEP bool
	stopNow    bool
	resumePC   uint64
	abortErr    error
	stepsDone   uint64
	verbose     bool
	recentCalls [64]string
	recentIdx   int
}

type secBound struct {
	start uint32
	end   uint32
	idx   int
}

const (
	sehRetSentinel  = uint64(0x7FFF5E40)
	epRetSentinel64 = uint64(0xDEADBEEF00000000)
	epRetSentinel32 = uint64(0xDEADBEEF)
)

func newWinLoader(pe *PEFile, layout SectionLayout, verbose bool) (*WinLoader, error) {
	mode := unicorn.MODE_32
	if pe.is64 {
		mode = unicorn.MODE_64
	}
	uc, err := unicorn.NewUnicorn(unicorn.ARCH_X86, mode)
	if err != nil {
		return nil, fmt.Errorf("init unicorn: %w", err)
	}
	ensureUnicornReady()

	w := &WinLoader{
		uc:           uc,
		pe:           pe,
		layout:       layout,
		is64:         pe.is64,
		ptrSz:        uint64(pe.ptrSize()),
		imgEnd:       pe.imageBase + uint64(len(pe.mem)),
		modules:      make(map[string]*synthModule, 32),
		modByBase:    make(map[uint64]*synthModule, 32),
		stubToAPI:    make(map[uint64]ResolvedAPI, 4096),
		apiToStub:    make(map[string]uint64, 4096),
		writtenSlots: make(map[uint32]uint64, 512),
		unpackedSecs: make(map[int]bool, 16),
		handles:      make(map[uint64]string, 16),
		nextHandle:   0x1000,
		tlsSlots:     make(map[uint32]uint64, 16),
		nextTLS:      1,
		verbose:      verbose,
	}

	if err := w.setupMemoryAndState(); err != nil {
		uc.Close()
		return nil, err
	}
	if err := w.setupHooks(); err != nil {
		uc.Close()
		return nil, err
	}
	return w, nil
}

func (w *WinLoader) close() {
	if w.uc != nil {
		w.uc.Close()
		w.uc = nil
	}
}

func (w *WinLoader) overlapsImage(base, size uint64) bool {
	return base < w.imgEnd && base+size > w.pe.imageBase
}

func alignPageUp(v uint64) uint64 {
	return (v + 0xFFF) &^ 0xFFF
}

func alignPageDown(v uint64) uint64 {
	return v &^ 0xFFF
}

func (w *WinLoader) setupMemoryAndState() error {
	pe := w.pe

	// Classify sections for fast OEP & write checks.
	nSecs := len(pe.sections)
	w.vmpSecs = make([]bool, nSecs)
	for _, idx := range w.layout.VMPIndices {
		if idx >= 0 && idx < nSecs {
			w.vmpSecs[idx] = true
		}
	}
	w.origExecSecs = make([]bool, nSecs)
	hasOrigExec := false
	for i, s := range pe.sections {
		span := pe.sectionMappedSpan(s)
		if span == 0 {
			span = pe.sectionAlign
			if span == 0 {
				span = 0x1000
			}
		}
		w.secBounds = append(w.secBounds, secBound{
			start: s.VirtualAddress,
			end:   s.VirtualAddress + span,
			idx:   i,
		})
		if !w.vmpSecs[i] {
			low := strings.ToLower(s.Name)
			if s.Characteristics&(sectionMemExecute|sectionCntCode) != 0 ||
				low == ".text" || low == "code" || low == ".code" {
				w.origExecSecs[i] = true
				hasOrigExec = true
			}
		}
	}
	if !hasOrigExec && nSecs > 0 && !w.vmpSecs[0] {
		w.origExecSecs[0] = true
	}

	// Map PE image into Unicorn.
	imgMapBase := alignPageDown(pe.imageBase)
	imgMapEnd := alignPageUp(w.imgEnd)
	if err := w.uc.MemMapProt(imgMapBase, imgMapEnd-imgMapBase, unicorn.PROT_ALL); err != nil {
		return fmt.Errorf("map PE image: %w", err)
	}
	if err := w.uc.MemWrite(pe.imageBase, pe.mem); err != nil {
		return fmt.Errorf("write PE image: %w", err)
	}

	// Pick non-overlapping addresses for stack, heap, TEB/PEB, raw file view, and synthetic DLLs.
	if w.is64 {
		w.stackBase = 0x00000000_70000000
		w.heapBase = 0x00000000_50000000
		w.tebBase = 0x00000000_60000000
		w.rawFileBase = 0x00000000_30000000
		w.cleanImgBase = 0x00000000_40000000
		w.kuserBase = 0x00000000_7FFE0000
		w.dllAreaBase = 0x00007FF0_00000000
		w.nextDLLBase = w.dllAreaBase
		w.dllStep = 0x00000000_01000000
		w.dllAreaEnd = 0x00007FF8_00000000

		if w.overlapsImage(w.stackBase, 0x100000) {
			w.stackBase = 0x00000100_70000000
		}
		if w.overlapsImage(w.heapBase, 0x02000000) {
			w.heapBase = 0x00000100_50000000
		}
		if w.overlapsImage(w.tebBase, 0x40000) {
			w.tebBase = 0x00000100_60000000
		}
		if w.overlapsImage(w.rawFileBase, alignPageUp(uint64(len(pe.data))+0x1000)) {
			w.rawFileBase = 0x00000100_30000000
		}
		if w.overlapsImage(w.cleanImgBase, alignPageUp(uint64(len(pe.mem))+0x1000)) {
			w.cleanImgBase = 0x00000100_40000000
		}
	} else {
		w.stackBase = 0x10000000
		w.heapBase = 0x20000000
		w.rawFileBase = 0x30000000
		w.cleanImgBase = 0x40000000
		w.tebBase = 0x60000000
		w.gdtBase = 0x61000000
		w.kuserBase = 0x7FFE0000
		w.dllAreaBase = 0x70000000
		w.nextDLLBase = w.dllAreaBase
		w.dllStep = 0x00400000
		w.dllAreaEnd = 0x7F000000

		if w.overlapsImage(w.stackBase, 0x100000) {
			w.stackBase = 0x28000000
		}
	}

	// Stack
	w.stackSize = 0x100000
	if err := w.uc.MemMapProt(w.stackBase, w.stackSize, unicorn.PROT_READ|unicorn.PROT_WRITE); err != nil {
		return fmt.Errorf("map stack: %w", err)
	}
	initSP := w.stackBase + w.stackSize - 0x20000
	if w.is64 {
		w.uc.RegWrite(unicorn.X86_REG_RSP, initSP)
		w.uc.RegWrite(unicorn.X86_REG_RFLAGS, 0x202)
	} else {
		w.uc.RegWrite(unicorn.X86_REG_ESP, initSP)
		w.uc.RegWrite(unicorn.X86_REG_EFLAGS, 0x202)
	}

	// Minimal _HEAP header so ProcessHeap flag checks pass.
	w.heapSize = 0x01000000
	if err := w.uc.MemMapProt(w.heapBase, w.heapSize, unicorn.PROT_ALL); err != nil {
		return fmt.Errorf("map heap: %w", err)
	}
	heapHdr := make([]byte, 0x100)
	if w.is64 {
		binary.LittleEndian.PutUint32(heapHdr[0x14:], 2)
		binary.LittleEndian.PutUint32(heapHdr[0x70:], 2)
		binary.LittleEndian.PutUint32(heapHdr[0x74:], 0)
	} else {
		binary.LittleEndian.PutUint32(heapHdr[0x0C:], 2)
		binary.LittleEndian.PutUint32(heapHdr[0x40:], 2)
		binary.LittleEndian.PutUint32(heapHdr[0x44:], 0)
	}
	w.uc.MemWrite(w.heapBase, heapHdr)
	w.heapCursor = w.heapBase + 0x1000

	if !w.overlapsImage(w.kuserBase, 0x2000) {
		if err := w.uc.MemMapProt(w.kuserBase, 0x2000, unicorn.PROT_READ|unicorn.PROT_WRITE); err == nil {
			kuser := make([]byte, 0x2000)
			binary.LittleEndian.PutUint32(kuser[0x004:], 0x0FA00000)
			binary.LittleEndian.PutUint32(kuser[0x260:], 19045)
			binary.LittleEndian.PutUint32(kuser[0x26C:], 10)
			binary.LittleEndian.PutUint32(kuser[0x270:], 0)
			w.uc.MemWrite(w.kuserBase, kuser)
		}
	}

	// Untouched file view for VMP self-check / CRC routines (both raw disk and SEC_IMAGE views).
	w.rawFileSize = uint64(len(pe.data))
	rawMapSz := alignPageUp(w.rawFileSize)
	if rawMapSz == 0 {
		rawMapSz = 0x1000
	}
	if err := w.uc.MemMapProt(w.rawFileBase, rawMapSz, unicorn.PROT_READ); err != nil {
		return fmt.Errorf("map raw file view: %w", err)
	}
	if len(pe.data) > 0 {
		w.uc.MemWrite(w.rawFileBase, pe.data)
	}
	w.cleanImgSize = uint64(len(pe.mem))
	cleanMapSz := alignPageUp(w.cleanImgSize)
	if cleanMapSz == 0 {
		cleanMapSz = 0x1000
	}
	if !w.overlapsImage(w.cleanImgBase, cleanMapSz) {
		if err := w.uc.MemMapProt(w.cleanImgBase, cleanMapSz, unicorn.PROT_READ); err == nil && len(pe.mem) > 0 {
			w.uc.MemWrite(w.cleanImgBase, pe.mem)
		}
	}

	if err := w.uc.MemMapProt(w.tebBase, 0x40000, unicorn.PROT_READ|unicorn.PROT_WRITE); err != nil {
		return fmt.Errorf("map TEB/PEB: %w", err)
	}
	w.pebBase = w.tebBase + 0x2000
	w.ldrBase = w.tebBase + 0x3000
	w.ldrStrCursor = 0x10000

	if w.is64 {
		if err := w.uc.RegWrite(unicorn.X86_REG_GS_BASE, w.tebBase); err != nil {
			return fmt.Errorf("set GS_BASE: %w", err)
		}
	} else {
		if err := w.setupX86GDT(); err != nil {
			return fmt.Errorf("setup x86 GDT/FS: %w", err)
		}
		if err := w.uc.MemMapProt(alignPageDown(sehRetSentinel), 0x1000, unicorn.PROT_ALL); err == nil {
			w.uc.MemWrite(sehRetSentinel, []byte{0x90, 0xC3})
		}
	}

	// Collect outer PE imports so every referenced DLL + symbol exists before EP runs.
	extraByDLL := make(map[string][]string)
	var dllInitOrder []string
	seenDLL := make(map[string]bool)
	addDLL := func(name string) {
		low := canonicalDLLName(name)
		if low != "" && !seenDLL[low] {
			seenDLL[low] = true
			dllInitOrder = append(dllInitOrder, low)
		}
	}
	addDLL("ntdll.dll")
	addDLL("kernel32.dll")
	addDLL("kernelbase.dll")
	for _, imp := range pe.imports {
		low := canonicalDLLName(imp.LibraryName)
		addDLL(imp.LibraryName)
		if !imp.ByOrdinal && imp.FuncName != "" {
			extraByDLL[low] = append(extraByDLL[low], imp.FuncName)
		}
	}

	for _, low := range dllInitOrder {
		if _, err := w.ensureModule(low, extraByDLL[low]); err != nil {
			return err
		}
	}
	w.initTEBPEBLDR()

	// Pre-fill outer PE IAT with synthetic stub VAs.
	for _, imp := range pe.imports {
		if imp.IATRVA == 0 {
			continue
		}
		var stubVA uint64
		if imp.ByOrdinal {
			stubVA = w.resolveOrdinal(imp.LibraryName, imp.Ordinal)
		} else {
			stubVA = w.resolveAPI(imp.LibraryName, imp.FuncName)
		}
		if stubVA == 0 {
			continue
		}
		va := pe.imageBase + uint64(imp.IATRVA)
		w.writePtr(va, stubVA)
	}

	return nil
}

func makeGDTEntry(base, limit uint32, access, flags byte) uint64 {
	var desc uint64
	desc |= uint64(limit & 0xFFFF)
	desc |= uint64(base&0xFFFFFF) << 16
	desc |= uint64(access) << 40
	desc |= uint64((limit>>16)&0xF) << 48
	desc |= uint64(flags&0xF) << 52
	desc |= uint64((base>>24)&0xFF) << 56
	return desc
}

func (w *WinLoader) setupX86GDT() error {
	if err := w.uc.MemMapProt(w.gdtBase, 0x1000, unicorn.PROT_READ|unicorn.PROT_WRITE); err != nil {
		return err
	}
	gdt := make([]byte, 64)
	// Entry 1 (0x08): 32-bit flat code
	binary.LittleEndian.PutUint64(gdt[8:], makeGDTEntry(0, 0xFFFFF, 0x9A, 0xC))
	// Entry 2 (0x10): 32-bit flat data/stack
	binary.LittleEndian.PutUint64(gdt[16:], makeGDTEntry(0, 0xFFFFF, 0x92, 0xC))
	// Entry 3 (0x18): 32-bit FS pointing to TEB
	binary.LittleEndian.PutUint64(gdt[24:], makeGDTEntry(uint32(w.tebBase), 0xFFF, 0x92, 0x4))
	if err := w.uc.MemWrite(w.gdtBase, gdt); err != nil {
		return err
	}
	if err := w.uc.RegWriteMmr(unicorn.X86_REG_GDTR, &unicorn.X86Mmr{
		Base:  w.gdtBase,
		Limit: 63,
	}); err != nil {
		return err
	}
	w.uc.RegWrite(unicorn.X86_REG_CS, 0x08)
	w.uc.RegWrite(unicorn.X86_REG_DS, 0x10)
	w.uc.RegWrite(unicorn.X86_REG_ES, 0x10)
	w.uc.RegWrite(unicorn.X86_REG_SS, 0x10)
	w.uc.RegWrite(unicorn.X86_REG_FS, 0x18)
	return nil
}

func canonicalDLLName(name string) string {
	s := strings.TrimSpace(name)
	if idx := strings.LastIndexAny(s, `\/`); idx >= 0 {
		s = s[idx+1:]
	}
	low := strings.ToLower(s)
	if low != "" && !strings.Contains(low, ".") {
		low += ".dll"
	}
	return low
}

func (w *WinLoader) ensureModule(name string, extraNames []string) (*synthModule, error) {
	low := canonicalDLLName(name)
	if low == "" {
		return nil, nil
	}
	if m, ok := w.modules[low]; ok {
		return m, nil
	}

	db := loadSysExportsDB()
	var baseList []sysExportEntry
	if low == "ntdll.dll" {
		for _, e := range db["ntdll.dll"] {
			if !strings.HasPrefix(e.name, "Zw") {
				baseList = append(baseList, e)
			}
		}
		for _, extra := range []string{"NtProtectVirtualMemory", "LdrAccessResource", "LdrFindResourceDirectory_U", "LdrFindResourceEx_U", "LdrFindResource_U"} {
			baseList = append(baseList, sysExportEntry{name: extra})
		}
		for _, zw := range coreZwList {
			baseList = append(baseList, sysExportEntry{name: zw})
		}
	} else {
		baseList = db[low]
		if strings.HasPrefix(low, "api-ms-win-crt-") {
			baseList = append(append([]sysExportEntry(nil), baseList...), db["ucrtbase.dll"]...)
		} else if len(baseList) == 0 && strings.HasPrefix(low, "api-ms-win-core-") {
			baseList = append(append([]sysExportEntry(nil), db["kernelbase.dll"]...), db["kernel32.dll"]...)
		} else if len(baseList) == 0 && strings.HasPrefix(low, "api-ms-win-security-") {
			baseList = db["advapi32.dll"]
		}
	}

	byName := make(map[string]uint16, len(baseList)+len(extraNames)+16)
	var nextFallbackOrd uint16 = 1
	for _, e := range baseList {
		if e.ordinal >= nextFallbackOrd {
			nextFallbackOrd = e.ordinal + 1
		}
	}
	for _, e := range baseList {
		if e.name == "" {
			continue
		}
		ord := e.ordinal
		if ord == 0 {
			ord = nextFallbackOrd
			nextFallbackOrd++
		}
		if _, exists := byName[e.name]; !exists {
			byName[e.name] = ord
		}
	}
	for _, ename := range extraNames {
		if ename == "" {
			continue
		}
		if _, exists := byName[ename]; !exists {
			byName[ename] = nextFallbackOrd
			nextFallbackOrd++
		}
	}
	if low == "kernel32.dll" || low == "kernelbase.dll" {
		for _, req := range requiredKernel32Exports {
			if _, exists := byName[req]; !exists {
				byName[req] = nextFallbackOrd
				nextFallbackOrd++
			}
		}
	}

	type namedExp struct {
		name string
		ord  uint16
	}
	sorted := make([]namedExp, 0, len(byName))
	maxOrd := uint16(0)
	if nextFallbackOrd > 1 {
		maxOrd = nextFallbackOrd - 1
	}
	for _, imp := range w.pe.imports {
		if imp.ByOrdinal && canonicalDLLName(imp.LibraryName) == low && imp.Ordinal > maxOrd {
			maxOrd = imp.Ordinal
		}
	}
	for name, ord := range byName {
		sorted = append(sorted, namedExp{name: name, ord: ord})
		if ord > maxOrd {
			maxOrd = ord
		}
	}
	// AddressOfNames must be strictly ASCII-sorted for binary search.
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].name < sorted[j].name
	})

	if low == "ntdll.dll" {
		w.zwNames = w.zwNames[:0]
		for _, e := range sorted {
			if strings.HasPrefix(e.name, "Zw") {
				w.zwNames = append(w.zwNames, e.name)
			}
		}
	}

	base := w.nextDLLBase
	for !w.is64 && (base+0x200000 >= 0x7FF00000 || w.overlapsImage(base, 0x200000)) {
		if base+0x200000 >= 0x7FF00000 {
			base = 0x50000000
		} else {
			base += w.dllStep
		}
	}
	w.nextDLLBase = base + w.dllStep
	if base+w.dllStep > w.dllAreaEnd {
		w.dllAreaEnd = base + w.dllStep
	}

	numFuncs := int(maxOrd)
	if low != "ntdll.dll" && numFuncs < 1024 {
		numFuncs = 1024
	}
	if strings.HasPrefix(low, "mfc") && numFuncs < 8192 {
		numFuncs = 8192
	}
	if numFuncs < len(sorted) {
		numFuncs = len(sorted)
	}

	n := len(sorted)
	const expDirRVA = uint32(0x2000)
	const funcOff = uint32(0x2100)
	namePtrOff := alignUp(funcOff+uint32(numFuncs+16)*4, 0x100)
	ordOff := alignUp(namePtrOff+uint32(n+16)*4, 0x100)
	strOff := alignUp(ordOff+uint32(n+16)*2, 0x100)

	strBytes := uint32(len(low) + 1)
	for _, e := range sorted {
		strBytes += uint32(len(e.name) + 1)
	}
	expEnd := alignUp(strOff+strBytes, 0x1000)

	stubBase := expEnd
	const stubStride = 8
	const dynReserve = 2048
	totalSize := alignUp(stubBase+uint32(numFuncs+dynReserve)*stubStride, 0x1000)

	buf := make([]byte, totalSize)
	buf[0] = 'M'
	buf[1] = 'Z'
	binary.LittleEndian.PutUint32(buf[0x3C:], 0x80)
	copy(buf[0x80:], "PE\x00\x00")

	if w.is64 {
		binary.LittleEndian.PutUint16(buf[0x84:], 0x8664)
		binary.LittleEndian.PutUint16(buf[0x86:], 1)
		binary.LittleEndian.PutUint16(buf[0x94:], 0xF0)
		binary.LittleEndian.PutUint16(buf[0x96:], 0x2022)

		oh := 0x98
		binary.LittleEndian.PutUint16(buf[oh:], 0x020B)
		binary.LittleEndian.PutUint32(buf[oh+16:], stubBase)
		binary.LittleEndian.PutUint64(buf[oh+24:], base)
		binary.LittleEndian.PutUint32(buf[oh+32:], 0x1000)
		binary.LittleEndian.PutUint32(buf[oh+36:], 0x200)
		binary.LittleEndian.PutUint32(buf[oh+56:], totalSize)
		binary.LittleEndian.PutUint32(buf[oh+60:], 0x200)
		binary.LittleEndian.PutUint32(buf[oh+108:], 16)
		binary.LittleEndian.PutUint32(buf[oh+112:], expDirRVA)
		binary.LittleEndian.PutUint32(buf[oh+116:], expEnd-expDirRVA)

		sh := oh + 0xF0
		copy(buf[sh:], ".text\x00\x00\x00")
		binary.LittleEndian.PutUint32(buf[sh+8:], totalSize-0x1000)
		binary.LittleEndian.PutUint32(buf[sh+12:], 0x1000)
		binary.LittleEndian.PutUint32(buf[sh+16:], totalSize-0x1000)
		binary.LittleEndian.PutUint32(buf[sh+20:], 0x1000)
		binary.LittleEndian.PutUint32(buf[sh+36:], 0x60000020)
	} else {
		binary.LittleEndian.PutUint16(buf[0x84:], 0x014C)
		binary.LittleEndian.PutUint16(buf[0x86:], 1)
		binary.LittleEndian.PutUint16(buf[0x94:], 0xE0)
		binary.LittleEndian.PutUint16(buf[0x96:], 0x2102)

		oh := 0x98
		binary.LittleEndian.PutUint16(buf[oh:], 0x010B)
		binary.LittleEndian.PutUint32(buf[oh+16:], stubBase)
		binary.LittleEndian.PutUint32(buf[oh+28:], uint32(base))
		binary.LittleEndian.PutUint32(buf[oh+32:], 0x1000)
		binary.LittleEndian.PutUint32(buf[oh+36:], 0x200)
		binary.LittleEndian.PutUint32(buf[oh+56:], totalSize)
		binary.LittleEndian.PutUint32(buf[oh+60:], 0x200)
		binary.LittleEndian.PutUint32(buf[oh+92:], 16)
		binary.LittleEndian.PutUint32(buf[oh+96:], expDirRVA)
		binary.LittleEndian.PutUint32(buf[oh+100:], expEnd-expDirRVA)

		sh := oh + 0xE0
		copy(buf[sh:], ".text\x00\x00\x00")
		binary.LittleEndian.PutUint32(buf[sh+8:], totalSize-0x1000)
		binary.LittleEndian.PutUint32(buf[sh+12:], 0x1000)
		binary.LittleEndian.PutUint32(buf[sh+16:], totalSize-0x1000)
		binary.LittleEndian.PutUint32(buf[sh+20:], 0x1000)
		binary.LittleEndian.PutUint32(buf[sh+36:], 0x60000020)
	}

	strCur := strOff
	dllNameRVA := strCur
	copy(buf[strCur:], low)
	strCur += uint32(len(low)) + 1

	binary.LittleEndian.PutUint32(buf[expDirRVA+12:], dllNameRVA)
	binary.LittleEndian.PutUint32(buf[expDirRVA+16:], 1)
	binary.LittleEndian.PutUint32(buf[expDirRVA+20:], uint32(numFuncs))
	binary.LittleEndian.PutUint32(buf[expDirRVA+24:], uint32(n))
	binary.LittleEndian.PutUint32(buf[expDirRVA+28:], funcOff)
	binary.LittleEndian.PutUint32(buf[expDirRVA+32:], namePtrOff)
	binary.LittleEndian.PutUint32(buf[expDirRVA+36:], ordOff)

	writeStubBytes := func(rva uint32) {
		if w.is64 {
			// Clean 5-byte non-RIP-relative prologue + ret (friendly to inline hook disassemblers).
			copy(buf[rva:], []byte{0x48, 0x89, 0x5C, 0x24, 0x08, 0x90, 0x90, 0xC3})
		} else {
			copy(buf[rva:], []byte{0x8B, 0xFF, 0x55, 0x8B, 0xEC, 0x5D, 0xC3, 0x90})
		}
	}

	// Pre-populate all AddressOfFunctions slots by true 1-based ordinal index.
	modByName := make(map[string]uint64, n+16)
	modByOrd := make(map[uint16]uint64, numFuncs)
	for ordIdx := 0; ordIdx < numFuncs; ordIdx++ {
		ord := uint16(ordIdx + 1)
		stubRVA := stubBase + uint32(ordIdx)*stubStride
		stubVA := base + uint64(stubRVA)
		writeStubBytes(stubRVA)
		binary.LittleEndian.PutUint32(buf[funcOff+uint32(ordIdx)*4:], stubRVA)
		modByOrd[ord] = stubVA
		w.stubToAPI[stubVA] = ResolvedAPI{
			DLL:       low,
			Ordinal:   ord,
			ByOrdinal: true,
			StubVA:    stubVA,
		}
		w.apiToStub[fmt.Sprintf("%s!#%d", low, ord)] = stubVA
	}

	// Link named exports to their real ordinal slots in AddressOfFunctions.
	for i, exp := range sorted {
		ordIdx := uint16(exp.ord - 1)
		stubRVA := stubBase + uint32(ordIdx)*stubStride
		stubVA := base + uint64(stubRVA)

		binary.LittleEndian.PutUint32(buf[namePtrOff+uint32(i)*4:], strCur)
		binary.LittleEndian.PutUint16(buf[ordOff+uint32(i)*2:], ordIdx)
		copy(buf[strCur:], exp.name)
		strCur += uint32(len(exp.name)) + 1

		modByName[exp.name] = stubVA
		api := ResolvedAPI{
			DLL:     low,
			Name:    exp.name,
			Ordinal: exp.ord,
			StubVA:  stubVA,
		}
		w.stubToAPI[stubVA] = api
		w.apiToStub[low+"!"+exp.name] = stubVA
	}

	if err := w.uc.MemMapProt(base, uint64(totalSize), unicorn.PROT_ALL); err != nil {
		return nil, fmt.Errorf("map synth module %s at 0x%x: %w", low, base, err)
	}
	if err := w.uc.MemWrite(base, buf); err != nil {
		return nil, fmt.Errorf("write synth module %s: %w", low, err)
	}

	mod := &synthModule{
		lowName:   low,
		base:      base,
		size:      uint64(totalSize),
		stubBase:  stubBase,
		nextDynID: uint32(numFuncs),
		maxDyn:    uint32(numFuncs + dynReserve),
		mem:       buf,
		byName:    modByName,
		byOrdinal: modByOrd,
	}
	w.modules[low] = mod
	w.modByBase[base] = mod
	w.modOrder = append(w.modOrder, mod)

	if w.ldrCount > 0 {
		w.appendLDREntry(mod.base, mod.size, mod.lowName)
	}
	return mod, nil
}

func (w *WinLoader) resolveAPI(dllName, funcName string) uint64 {
	m, err := w.ensureModule(dllName, nil)
	if err != nil || m == nil || funcName == "" {
		return 0
	}
	if va, ok := m.byName[funcName]; ok {
		return va
	}
	if m.nextDynID >= m.maxDyn {
		return 0
	}
	stubRVA := m.stubBase + m.nextDynID*8
	m.nextDynID++
	stubVA := m.base + uint64(stubRVA)
	w.uc.MemWrite(stubVA, []byte{0xC3})
	m.byName[funcName] = stubVA
	w.stubToAPI[stubVA] = ResolvedAPI{
		DLL:    m.lowName,
		Name:   funcName,
		StubVA: stubVA,
	}
	w.apiToStub[m.lowName+"!"+funcName] = stubVA
	return stubVA
}

func (w *WinLoader) resolveOrdinal(dllName string, ord uint16) uint64 {
	m, err := w.ensureModule(dllName, nil)
	if err != nil || m == nil {
		return 0
	}
	if va, ok := m.byOrdinal[ord]; ok {
		return va
	}
	if m.nextDynID >= m.maxDyn {
		return 0
	}
	stubRVA := m.stubBase + m.nextDynID*8
	m.nextDynID++
	stubVA := m.base + uint64(stubRVA)
	w.uc.MemWrite(stubVA, []byte{0xC3})
	m.byOrdinal[ord] = stubVA
	w.stubToAPI[stubVA] = ResolvedAPI{
		DLL:       m.lowName,
		Ordinal:   ord,
		ByOrdinal: true,
		StubVA:    stubVA,
	}
	w.apiToStub[fmt.Sprintf("%s!#%d", m.lowName, ord)] = stubVA
	return stubVA
}

func (w *WinLoader) initTEBPEBLDR() {
	mem := make([]byte, 0x40000)
	if w.is64 {
		binary.LittleEndian.PutUint64(mem[0x08:], w.stackBase+w.stackSize)
		binary.LittleEndian.PutUint64(mem[0x10:], w.stackBase)
		binary.LittleEndian.PutUint64(mem[0x30:], w.tebBase)
		binary.LittleEndian.PutUint64(mem[0x40:], 2468)
		binary.LittleEndian.PutUint64(mem[0x48:], 2469)
		binary.LittleEndian.PutUint64(mem[0x60:], w.pebBase)

		binary.LittleEndian.PutUint64(mem[0x2010:], w.pe.imageBase)
		binary.LittleEndian.PutUint64(mem[0x2018:], w.ldrBase)
		binary.LittleEndian.PutUint64(mem[0x2030:], w.heapBase)
		binary.LittleEndian.PutUint32(mem[0x2118:], 10)
		binary.LittleEndian.PutUint32(mem[0x211C:], 0)
		binary.LittleEndian.PutUint16(mem[0x2120:], 19045)

		for _, off := range []uint64{0x10, 0x20, 0x30} {
			head := w.ldrBase + off
			binary.LittleEndian.PutUint64(mem[0x3000+off:], head)
			binary.LittleEndian.PutUint64(mem[0x3000+off+8:], head)
		}
	} else {
		binary.LittleEndian.PutUint32(mem[0x00:], 0xFFFFFFFF)
		binary.LittleEndian.PutUint32(mem[0x04:], uint32(w.stackBase+w.stackSize))
		binary.LittleEndian.PutUint32(mem[0x08:], uint32(w.stackBase))
		binary.LittleEndian.PutUint32(mem[0x18:], uint32(w.tebBase))
		binary.LittleEndian.PutUint32(mem[0x20:], 2468)
		binary.LittleEndian.PutUint32(mem[0x24:], 2469)
		binary.LittleEndian.PutUint32(mem[0x30:], uint32(w.pebBase))

		binary.LittleEndian.PutUint32(mem[0x2008:], uint32(w.pe.imageBase))
		binary.LittleEndian.PutUint32(mem[0x200C:], uint32(w.ldrBase))
		binary.LittleEndian.PutUint32(mem[0x2018:], uint32(w.heapBase))
		binary.LittleEndian.PutUint32(mem[0x20A4:], 10)
		binary.LittleEndian.PutUint32(mem[0x20A8:], 0)
		binary.LittleEndian.PutUint16(mem[0x20AC:], 19045)

		for _, off := range []uint64{0x0C, 0x14, 0x1C} {
			head := uint32(w.ldrBase + off)
			binary.LittleEndian.PutUint32(mem[0x3000+off:], head)
			binary.LittleEndian.PutUint32(mem[0x3000+off+4:], head)
		}
	}
	w.uc.MemWrite(w.tebBase, mem)

	w.appendLDREntry(w.pe.imageBase, uint64(len(w.pe.mem)), "target.exe")
	for _, m := range w.modOrder {
		w.appendLDREntry(m.base, m.size, m.lowName)
	}
}

func (w *WinLoader) writeUTF16ToTEB(s string) (uint64, uint16) {
	u16 := utf16.Encode([]rune(s))
	byteLen := uint32(len(u16) * 2)
	need := byteLen + 2
	if w.ldrStrCursor+need > 0x40000 {
		return 0, 0
	}
	raw := make([]byte, need)
	for i, ch := range u16 {
		binary.LittleEndian.PutUint16(raw[i*2:], ch)
	}
	addr := w.tebBase + uint64(w.ldrStrCursor)
	w.uc.MemWrite(addr, raw)
	w.ldrStrCursor = (w.ldrStrCursor + need + 3) &^ 3
	return addr, uint16(byteLen)
}

func (w *WinLoader) appendLDREntry(modBase, modSize uint64, baseName string) {
	const entryBaseOff = 0x4000
	const entryStride = 0x100
	eo := entryBaseOff + w.ldrCount*entryStride
	if eo+entryStride > 0x10000 {
		return
	}
	w.ldrCount++
	eaddr := w.tebBase + uint64(eo)

	fullPath := `C:\Windows\System32\` + baseName
	if strings.HasSuffix(strings.ToLower(baseName), ".exe") {
		fullPath = `C:\` + baseName
	}
	fullAddr, fullLen := w.writeUTF16ToTEB(fullPath)
	baseAddr, baseLen := w.writeUTF16ToTEB(baseName)

	if w.is64 {
		listHeads := [3]uint64{0x10, 0x20, 0x30}
		linkOffs := [3]uint64{0x00, 0x10, 0x20}
		for k := 0; k < 3; k++ {
			headVA := w.ldrBase + listHeads[k]
			oldTailVA := w.readU64(headVA + 8)
			nodeVA := eaddr + linkOffs[k]
			w.writeU64(nodeVA, headVA)
			w.writeU64(nodeVA+8, oldTailVA)
			w.writeU64(oldTailVA, nodeVA)
			w.writeU64(headVA+8, nodeVA)
		}
		w.writeU64(eaddr+0x30, modBase)
		w.writeU64(eaddr+0x38, modBase+0x1000)
		w.writeU32(eaddr+0x40, uint32(modSize))
		w.writeU16(eaddr+0x48, fullLen)
		w.writeU16(eaddr+0x4A, fullLen+2)
		w.writeU64(eaddr+0x50, fullAddr)
		w.writeU16(eaddr+0x58, baseLen)
		w.writeU16(eaddr+0x5A, baseLen+2)
		w.writeU64(eaddr+0x60, baseAddr)
	} else {
		listHeads := [3]uint64{0x0C, 0x14, 0x1C}
		linkOffs := [3]uint64{0x00, 0x08, 0x10}
		for k := 0; k < 3; k++ {
			headVA := w.ldrBase + listHeads[k]
			oldTailVA := uint64(w.readU32(headVA + 4))
			nodeVA := eaddr + linkOffs[k]
			w.writeU32(nodeVA, uint32(headVA))
			w.writeU32(nodeVA+4, uint32(oldTailVA))
			w.writeU32(oldTailVA, uint32(nodeVA))
			w.writeU32(headVA+4, uint32(nodeVA))
		}
		w.writeU32(eaddr+0x18, uint32(modBase))
		w.writeU32(eaddr+0x1C, uint32(modBase+0x1000))
		w.writeU32(eaddr+0x20, uint32(modSize))
		w.writeU16(eaddr+0x24, fullLen)
		w.writeU16(eaddr+0x26, fullLen+2)
		w.writeU32(eaddr+0x28, uint32(fullAddr))
		w.writeU16(eaddr+0x2C, baseLen)
		w.writeU16(eaddr+0x2E, baseLen+2)
		w.writeU32(eaddr+0x30, uint32(baseAddr))
	}
}

func (w *WinLoader) setupHooks() error {
	stubLo := w.dllAreaBase
	stubHi := ^uint64(0)
	if !w.is64 {
		stubLo = 0x50000000
		stubHi = 0x7FF00000
	}
	if _, err := w.uc.HookAdd(unicorn.HOOK_CODE, func(u unicorn.Unicorn, addr uint64, size uint32) {
		if w.stopNow {
			u.Stop()
			return
		}
		if api, ok := w.stubToAPI[addr]; ok {
			w.handleAPICall(api)
			u.Stop()
			return
		}
		if addr == sehRetSentinel && w.sehCtxVA != 0 {
			w.restoreSEHContext32()
			u.Stop()
			return
		}
	}, stubLo, stubHi); err != nil {
		return err
	}

	if !w.is64 {
		if _, err := w.uc.HookAdd(unicorn.HOOK_CODE, func(u unicorn.Unicorn, addr uint64, size uint32) {
			if addr == sehRetSentinel && w.sehCtxVA != 0 {
				w.restoreSEHContext32()
				u.Stop()
			}
		}, sehRetSentinel, sehRetSentinel+4); err != nil {
			return err
		}
	}

	for i, isOrig := range w.origExecSecs {
		if !isOrig {
			continue
		}
		b := w.secBounds[i]
		lo := w.pe.imageBase + uint64(b.start)
		hi := w.pe.imageBase + uint64(b.end) - 1
		if hi < lo {
			continue
		}
		if _, err := w.uc.HookAdd(unicorn.HOOK_CODE, func(u unicorn.Unicorn, addr uint64, size uint32) {
			if w.stopNow {
				u.Stop()
				return
			}
			rva := uint32(addr - w.pe.imageBase)
			if w.isBorrowedRetOrJmp(rva) {
				return
			}
			w.oep = rva
			w.reachedOEP = true
			w.stopNow = true
			u.Stop()
		}, lo, hi); err != nil {
			return err
		}
	}

	if w.is64 {
		w.uc.HookAdd(unicorn.HOOK_INSN, func(u unicorn.Unicorn) {
			w.handleSyscall64()
		}, 1, 0, unicorn.X86_INS_SYSCALL)
	} else {
		w.uc.HookAdd(unicorn.HOOK_INSN, func(u unicorn.Unicorn) {
			w.handleSysenter32()
			u.Stop()
		}, 1, 0, unicorn.X86_INS_SYSENTER)
	}

	// Spoof bare-metal Intel CPUID so VMP's Anti-VM doesn't see QEMU's hypervisor bit / TCG signature.
	w.uc.HookAdd(unicorn.HOOK_INSN, func(u unicorn.Unicorn) bool {
		w.handleCPUID()
		return true
	}, 1, 0, unicorn.X86_INS_CPUID)

	w.uc.HookAdd(unicorn.HOOK_INTR, func(u unicorn.Unicorn, intno uint32) {
		if !w.is64 && intno == 0x2E {
			w.handleInt2E32()
			return
		}
		if !w.is64 && (intno == 1 || intno == 3) {
			// Clear Trap Flag and deliver SEH if registered.
			ef, _ := u.RegRead(unicorn.X86_REG_EFLAGS)
			u.RegWrite(unicorn.X86_REG_EFLAGS, ef&^0x100)
			excCode := uint32(0x80000004)
			excPC := w.readPC()
			if intno == 3 {
				excCode = 0x80000003
				// Unicorn advances EIP past 1-byte INT3 before invoking HOOK_INTR;
				// Windows SEH handlers expect CONTEXT.Eip to point at the INT3 itself.
				if b, err := u.MemRead(excPC-1, 1); err == nil && len(b) == 1 && b[0] == 0xCC {
					excPC--
				}
			}
			if w.dispatchSEH32(excCode, excPC) {
				u.Stop()
				return
			}
		}
		w.abortErr = fmt.Errorf("unhandled interrupt 0x%x", intno)
		w.stopNow = true
		u.Stop()
	}, 1, 0)

	w.uc.HookAdd(unicorn.HOOK_MEM_UNMAPPED|unicorn.HOOK_MEM_PROT, func(u unicorn.Unicorn, typ int, addr uint64, size int, val int64) bool {
		if addr == sehRetSentinel && w.sehCtxVA != 0 {
			w.restoreSEHContext32()
			u.RegWrite(unicorn.X86_REG_EIP, w.resumePC)
			u.Stop()
			return true
		}
		if typ == unicorn.MEM_FETCH_UNMAPPED {
			if api, ok := w.stubToAPI[addr]; ok {
				w.handleAPICall(api)
				if w.is64 {
					u.RegWrite(unicorn.X86_REG_RIP, w.resumePC)
				} else {
					u.RegWrite(unicorn.X86_REG_EIP, w.resumePC)
				}
				u.Stop()
				return true
			}
		}
		// Auto-map single zero page if VMP probes near heap/stack bounds.
		if (typ == unicorn.MEM_READ_UNMAPPED || typ == unicorn.MEM_WRITE_UNMAPPED) &&
			addr >= 0x10000 && addr < w.dllAreaBase {
			page := alignPageDown(addr)
			if err := u.MemMapProt(page, 0x1000, unicorn.PROT_READ|unicorn.PROT_WRITE); err == nil {
				return true
			}
		}
		return false
	}, 1, 0)

	return nil
}

func (w *WinLoader) isBorrowedRetOrJmp(rva uint32) bool {
	code, err := w.uc.MemRead(w.pe.imageBase+uint64(rva), 15)
	if err != nil || len(code) == 0 {
		return false
	}
	if code[0] == 0xC3 || code[0] == 0xC2 {
		sp := w.readSP()
		retVA := w.readPtr(sp)
		if retVA >= w.pe.imageBase && retVA < w.imgEnd {
			sec := w.secAtRVA(uint32(retVA - w.pe.imageBase))
			return sec >= 0 && w.vmpSecs[sec]
		}
		return false
	}
	mode := 32
	if w.is64 {
		mode = 64
	}
	ins, err := x86asm.Decode(code, mode)
	if err == nil && ins.Op == x86asm.JMP {
		if reg, ok := ins.Args[0].(x86asm.Reg); ok {
			if target, okReg := w.readX86AsmReg(reg); okReg && target >= w.pe.imageBase && target < w.imgEnd {
				sec := w.secAtRVA(uint32(target - w.pe.imageBase))
				return sec >= 0 && w.vmpSecs[sec]
			}
		}
	}
	return false
}

func (w *WinLoader) runToOEP(maxSteps uint64) error {
	if maxSteps == 0 {
		maxSteps = 2_500_000_000
	}

	epRVA := w.pe.entryPointRVA
	if sidx := w.secAtRVA(epRVA); sidx >= 0 && w.origExecSecs[sidx] {
		w.oep = epRVA
		w.reachedOEP = true
		return nil
	}

	sp := w.readSP() - w.ptrSz
	w.writeSP(sp)
	if w.is64 {
		w.writePtr(sp, epRetSentinel64)
	} else {
		w.writePtr(sp, epRetSentinel32)
	}

	w.resumePC = w.pe.imageBase + uint64(epRVA)
	w.stopNow = false
	w.abortErr = nil

	// Snapshot initial PE memory so we can diff unpacked sections without HOOK_MEM_WRITE overhead.
	origMem := make([]byte, len(w.pe.mem))
	copy(origMem, w.pe.mem)

	const chunk = uint64(25_000_000)
	for w.stepsDone < maxSteps && !w.stopNow {
		left := maxSteps - w.stepsDone
		if left > chunk {
			left = chunk
		}
		cur := w.resumePC
		w.resumePC = 0
		err := w.uc.StartWithOptions(cur, 0, &unicorn.UcOptions{Count: left})
		if w.resumePC != 0 {
			// Stopped early on an API stub or SEH return, not because the chunk expired.
			w.stepsDone += 10_000
		} else {
			w.stepsDone += left
		}

		if w.stopNow {
			break
		}
		if w.resumePC == 0 {
			w.resumePC = w.readPC()
		}
		if err != nil {
			// Check if we stopped because PC landed on a sentinel or unmapped stub.
			if w.resumePC == sehRetSentinel && w.sehCtxVA != 0 {
				w.restoreSEHContext32()
				continue
			}
			_ = w.uc.MemReadInto(w.pe.mem, w.pe.imageBase)
			w.collectPostEmulationWrites(origMem)
			return fmt.Errorf("unicorn error at 0x%x: %w", w.resumePC, err)
		}
	}

	// Copy updated image memory back into w.pe.mem.
	if err := w.uc.MemReadInto(w.pe.mem, w.pe.imageBase); err != nil {
		return fmt.Errorf("read back PE image: %w", err)
	}
	w.collectPostEmulationWrites(origMem)

	if w.abortErr != nil {
		return w.abortErr
	}
	if !w.reachedOEP {
		return fmt.Errorf("did not reach OEP within step budget (RIP=0x%x)", w.readPC())
	}
	return nil
}

func (w *WinLoader) collectPostEmulationWrites(origMem []byte) {
	for i, b := range w.secBounds {
		start := b.start
		end := b.end
		if int(end) > len(w.pe.mem) {
			end = uint32(len(w.pe.mem))
		}
		if start >= end {
			continue
		}
		if !bytes.Equal(origMem[start:end], w.pe.mem[start:end]) {
			w.unpackedSecs[i] = true
		}
		if w.vmpSecs[i] {
			continue
		}
		step := uint32(w.ptrSz)
		for rva := start; rva+step <= end; rva += step {
			var val uint64
			if w.is64 {
				val = binary.LittleEndian.Uint64(w.pe.mem[rva:])
			} else {
				val = uint64(binary.LittleEndian.Uint32(w.pe.mem[rva:]))
			}
			if _, ok := w.stubToAPI[val]; ok {
				w.writtenSlots[rva] = val
			}
		}
	}
}

func (w *WinLoader) secAtRVA(rva uint32) int {
	for _, b := range w.secBounds {
		if rva >= b.start && rva < b.end {
			return b.idx
		}
	}
	return -1
}

// --- Low-level Unicorn memory and register helpers ---

func (w *WinLoader) readPC() uint64 {
	if w.is64 {
		v, _ := w.uc.RegRead(unicorn.X86_REG_RIP)
		return v
	}
	v, _ := w.uc.RegRead(unicorn.X86_REG_EIP)
	return uint64(uint32(v))
}

func (w *WinLoader) readSP() uint64 {
	if w.is64 {
		v, _ := w.uc.RegRead(unicorn.X86_REG_RSP)
		return v
	}
	v, _ := w.uc.RegRead(unicorn.X86_REG_ESP)
	return uint64(uint32(v))
}

func (w *WinLoader) writeSP(v uint64) {
	if w.is64 {
		w.uc.RegWrite(unicorn.X86_REG_RSP, v)
	} else {
		w.uc.RegWrite(unicorn.X86_REG_ESP, uint64(uint32(v)))
	}
}

func (w *WinLoader) readU16(addr uint64) uint16 {
	b, err := w.uc.MemRead(addr, 2)
	if err != nil || len(b) < 2 {
		return 0
	}
	return binary.LittleEndian.Uint16(b)
}

func (w *WinLoader) readU32(addr uint64) uint32 {
	b, err := w.uc.MemRead(addr, 4)
	if err != nil || len(b) < 4 {
		return 0
	}
	return binary.LittleEndian.Uint32(b)
}

func (w *WinLoader) readU64(addr uint64) uint64 {
	b, err := w.uc.MemRead(addr, 8)
	if err != nil || len(b) < 8 {
		return 0
	}
	return binary.LittleEndian.Uint64(b)
}

func (w *WinLoader) readPtr(addr uint64) uint64 {
	if w.is64 {
		return w.readU64(addr)
	}
	return uint64(w.readU32(addr))
}

func (w *WinLoader) writeU8(addr uint64, v uint8) {
	w.uc.MemWrite(addr, []byte{v})
}

func (w *WinLoader) writeU16(addr uint64, v uint16) {
	var b [2]byte
	binary.LittleEndian.PutUint16(b[:], v)
	w.uc.MemWrite(addr, b[:])
}

func (w *WinLoader) writeU32(addr uint64, v uint32) {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	w.uc.MemWrite(addr, b[:])
}

func (w *WinLoader) writeU64(addr uint64, v uint64) {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], v)
	w.uc.MemWrite(addr, b[:])
}

func (w *WinLoader) writePtr(addr, v uint64) {
	if w.is64 {
		w.writeU64(addr, v)
	} else {
		w.writeU32(addr, uint32(v))
	}
}

func (w *WinLoader) readCString(addr uint64, maxLen int) string {
	if addr == 0 {
		return ""
	}
	buf, err := w.uc.MemRead(addr, uint64(maxLen))
	if err != nil {
		var out []byte
		for i := 0; i < maxLen; i++ {
			b, err := w.uc.MemRead(addr+uint64(i), 1)
			if err != nil || b[0] == 0 {
				break
			}
			out = append(out, b[0])
		}
		return string(out)
	}
	if idx := bytes.IndexByte(buf, 0); idx >= 0 {
		buf = buf[:idx]
	}
	return string(buf)
}

func (w *WinLoader) readUTF16(addr uint64, maxChars int) string {
	if addr == 0 {
		return ""
	}
	var u16 []uint16
	for i := 0; i < maxChars; i++ {
		c := w.readU16(addr + uint64(i*2))
		if c == 0 {
			break
		}
		u16 = append(u16, c)
	}
	return string(utf16.Decode(u16))
}

func (w *WinLoader) readUnicodeString(ustrPtr uint64) string {
	if ustrPtr == 0 {
		return ""
	}
	uLen := w.readU16(ustrPtr)
	if uLen == 0 {
		return ""
	}
	var bufPtr uint64
	if w.is64 {
		bufPtr = w.readU64(ustrPtr + 8)
	} else {
		bufPtr = uint64(w.readU32(ustrPtr + 4))
	}
	if bufPtr == 0 {
		return ""
	}
	n := int(uLen / 2)
	if n > 512 {
		n = 512
	}
	u16 := make([]uint16, 0, n)
	for i := 0; i < n; i++ {
		u16 = append(u16, w.readU16(bufPtr+uint64(i*2)))
	}
	return string(utf16.Decode(u16))
}

func (w *WinLoader) readX86AsmReg(r x86asm.Reg) (uint64, bool) {
	id, mask := mapAsmRegToUc(r)
	if id == 0 {
		return 0, false
	}
	v, err := w.uc.RegRead(id)
	if err != nil {
		return 0, false
	}
	return v & mask, true
}

func mapAsmRegToUc(r x86asm.Reg) (int, uint64) {
	switch r {
	case x86asm.RAX:
		return unicorn.X86_REG_RAX, ^uint64(0)
	case x86asm.RCX:
		return unicorn.X86_REG_RCX, ^uint64(0)
	case x86asm.RDX:
		return unicorn.X86_REG_RDX, ^uint64(0)
	case x86asm.RBX:
		return unicorn.X86_REG_RBX, ^uint64(0)
	case x86asm.RSP:
		return unicorn.X86_REG_RSP, ^uint64(0)
	case x86asm.RBP:
		return unicorn.X86_REG_RBP, ^uint64(0)
	case x86asm.RSI:
		return unicorn.X86_REG_RSI, ^uint64(0)
	case x86asm.RDI:
		return unicorn.X86_REG_RDI, ^uint64(0)
	case x86asm.R8:
		return unicorn.X86_REG_R8, ^uint64(0)
	case x86asm.R9:
		return unicorn.X86_REG_R9, ^uint64(0)
	case x86asm.R10:
		return unicorn.X86_REG_R10, ^uint64(0)
	case x86asm.R11:
		return unicorn.X86_REG_R11, ^uint64(0)
	case x86asm.R12:
		return unicorn.X86_REG_R12, ^uint64(0)
	case x86asm.R13:
		return unicorn.X86_REG_R13, ^uint64(0)
	case x86asm.R14:
		return unicorn.X86_REG_R14, ^uint64(0)
	case x86asm.R15:
		return unicorn.X86_REG_R15, ^uint64(0)
	case x86asm.EAX:
		return unicorn.X86_REG_EAX, 0xFFFFFFFF
	case x86asm.ECX:
		return unicorn.X86_REG_ECX, 0xFFFFFFFF
	case x86asm.EDX:
		return unicorn.X86_REG_EDX, 0xFFFFFFFF
	case x86asm.EBX:
		return unicorn.X86_REG_EBX, 0xFFFFFFFF
	case x86asm.ESP:
		return unicorn.X86_REG_ESP, 0xFFFFFFFF
	case x86asm.EBP:
		return unicorn.X86_REG_EBP, 0xFFFFFFFF
	case x86asm.ESI:
		return unicorn.X86_REG_ESI, 0xFFFFFFFF
	case x86asm.EDI:
		return unicorn.X86_REG_EDI, 0xFFFFFFFF
	default:
		return 0, 0
	}
}

func (w *WinLoader) heapAlloc(size uint64) uint64 {
	if size == 0 {
		size = 16
	}
	aligned := (size + 0xF) &^ 0xF
	if w.heapCursor+aligned > w.heapBase+w.heapSize {
		return 0
	}
	p := w.heapCursor
	w.heapCursor += aligned
	return p
}

func (w *WinLoader) virtualAllocAt(req, size uint64) uint64 {
	aligned := alignPageUp(size)
	if aligned == 0 {
		aligned = 0x1000
	}
	if req >= 0x10000 && aligned <= 0x400000 {
		page := req &^ 0xFFFF
		if err := w.uc.MemMapProt(page, aligned, unicorn.PROT_ALL); err == nil {
			return page
		}
	}
	p := alignPageUp(w.heapCursor)
	if p+aligned > w.heapBase+w.heapSize {
		return 0
	}
	w.heapCursor = p + aligned
	return p
}

// --- Windows API & Syscall Dispatch ---

func (w *WinLoader) handleAPICall(api ResolvedAPI) {
	sp := w.readSP()
	retAddr := w.readPtr(sp)

	if w.is64 {
		a0, _ := w.uc.RegRead(unicorn.X86_REG_RCX)
		a1, _ := w.uc.RegRead(unicorn.X86_REG_RDX)
		a2, _ := w.uc.RegRead(unicorn.X86_REG_R8)
		a3, _ := w.uc.RegRead(unicorn.X86_REG_R9)

		var ret uint64
		if api.DLL == "ntdll.dll" && (strings.HasPrefix(api.Name, "Zw") || strings.HasPrefix(api.Name, "Nt")) {
			ret = w.dispatchNt64(api.Name, a0, a1, a2, a3, false)
		} else {
			ret = w.dispatchWin64(api.Name, a0, a1, a2, a3)
		}
		if w.verbose {
			w.recentCalls[w.recentIdx&63] = fmt.Sprintf("api %s!%s(0x%x,0x%x,0x%x,0x%x)->0x%x", api.DLL, api.Name, a0, a1, a2, a3, ret)
			w.recentIdx++
		}
		w.uc.RegWrite(unicorn.X86_REG_RAX, ret)
		w.writeSP(sp + 8)
		w.resumePC = retAddr
		return
	}

	argc, ok := stdcallArgCount[api.Name]
	if !ok {
		argc = 0
	}
	args := make([]uint32, 12)
	for i := 0; i < 12; i++ {
		args[i] = w.readU32(sp + 4 + uint64(i*4))
	}

	var ret uint32
	if api.DLL == "ntdll.dll" && (strings.HasPrefix(api.Name, "Zw") || strings.HasPrefix(api.Name, "Nt")) {
		ret = w.dispatchNt32(api.Name, args)
	} else {
		ret = w.dispatchWin32(api.Name, args)
	}
	w.uc.RegWrite(unicorn.X86_REG_EAX, uint64(ret))
	w.writeSP(sp + 4 + uint64(argc)*4)
	w.resumePC = retAddr
}

func (w *WinLoader) handleCPUID() {
	var leaf, subleaf uint64
	if w.is64 {
		leaf, _ = w.uc.RegRead(unicorn.X86_REG_RAX)
		subleaf, _ = w.uc.RegRead(unicorn.X86_REG_RCX)
	} else {
		leaf, _ = w.uc.RegRead(unicorn.X86_REG_EAX)
		subleaf, _ = w.uc.RegRead(unicorn.X86_REG_ECX)
	}
	var eax, ebx, ecx, edx uint32
	switch uint32(leaf) {
	case 0:
		// GenuineIntel, max basic leaf 0x0D
		eax = 0x0000000D
		ebx = 0x756E6547 // "Genu"
		edx = 0x49656E69 // "ineI"
		ecx = 0x6C65746E // "ntel"
	case 1:
		eax = 0x000906E9
		ebx = 0x00100800
		ecx = 0x7FFAFBBF // bit 31 (hypervisor present) = 0
		edx = 0xBFEBFBFF
	case 7:
		if uint32(subleaf) == 0 {
			eax = 0
			ebx = 0x029C67AF
			ecx = 0
			edx = 0
		}
	case 0x80000000:
		eax = 0x80000008
	case 0x80000001:
		ecx = 0x00000121
		edx = 0x2C100800
	case 0x80000002:
		eax, ebx, ecx, edx = 0x65746E49, 0x2952286C, 0x726F4320, 0x4D542865
	case 0x80000003:
		eax, ebx, ecx, edx = 0x37692029, 0x3737372D, 0x43203030, 0x40205550
	case 0x80000004:
		eax, ebx, ecx, edx = 0x362E3320, 0x7A484730, 0x00000000, 0x00000000
	case 0x80000008:
		eax = 0x00003027
	default:
		// Leave hypervisor leaves (0x40000000+) zeroed.
	}
	if w.is64 {
		w.uc.RegWrite(unicorn.X86_REG_RAX, uint64(eax))
		w.uc.RegWrite(unicorn.X86_REG_RBX, uint64(ebx))
		w.uc.RegWrite(unicorn.X86_REG_RCX, uint64(ecx))
		w.uc.RegWrite(unicorn.X86_REG_RDX, uint64(edx))
	} else {
		w.uc.RegWrite(unicorn.X86_REG_EAX, uint64(eax))
		w.uc.RegWrite(unicorn.X86_REG_EBX, uint64(ebx))
		w.uc.RegWrite(unicorn.X86_REG_ECX, uint64(ecx))
		w.uc.RegWrite(unicorn.X86_REG_EDX, uint64(edx))
	}
}

func (w *WinLoader) handleSyscall64() {
	rax, _ := w.uc.RegRead(unicorn.X86_REG_RAX)
	r10, _ := w.uc.RegRead(unicorn.X86_REG_R10)
	rdx, _ := w.uc.RegRead(unicorn.X86_REG_RDX)
	r8, _ := w.uc.RegRead(unicorn.X86_REG_R8)
	r9, _ := w.uc.RegRead(unicorn.X86_REG_R9)

	ssn := uint32(rax)
	var fname string
	if int(ssn) < len(w.zwNames) {
		fname = w.zwNames[ssn]
	} else if name, ok := win10x64SSNs[ssn]; ok {
		fname = name
	}
	rv := w.dispatchNt64(fname, r10, rdx, r8, r9, true)
	if w.verbose {
		w.recentCalls[w.recentIdx&63] = fmt.Sprintf("sys ssn=0x%x %s(0x%x,0x%x,0x%x,0x%x)->0x%x", ssn, fname, r10, rdx, r8, r9, rv)
		w.recentIdx++
	}
	w.uc.RegWrite(unicorn.X86_REG_RAX, rv)
}

func (w *WinLoader) handleSysenter32() {
	eax, _ := w.uc.RegRead(unicorn.X86_REG_EAX)
	edx, _ := w.uc.RegRead(unicorn.X86_REG_EDX)
	ssn := uint32(eax)
	var fname string
	if int(ssn) < len(w.zwNames) {
		fname = w.zwNames[ssn]
	}
	frame := uint64(uint32(edx))
	innerRet := uint64(w.readU32(frame))
	argBase := frame + 8
	// Handle direct inline sysenter where [EDX] holds the caller's return address directly.
	if w.readU32(frame+4) < 0x10000 {
		argBase = frame + 4
	}
	args := make([]uint32, 12)
	for i := 0; i < 12; i++ {
		args[i] = w.readU32(argBase + uint64(i*4))
	}
	rv := w.dispatchNt32(fname, args)
	w.uc.RegWrite(unicorn.X86_REG_EAX, uint64(rv))
	w.writeSP(frame + 4)
	w.resumePC = innerRet
}

func (w *WinLoader) handleInt2E32() {
	eax, _ := w.uc.RegRead(unicorn.X86_REG_EAX)
	edx, _ := w.uc.RegRead(unicorn.X86_REG_EDX)
	ssn := uint32(eax)
	var fname string
	if int(ssn) < len(w.zwNames) {
		fname = w.zwNames[ssn]
	}
	argBase := uint64(uint32(edx))
	args := make([]uint32, 12)
	for i := 0; i < 12; i++ {
		args[i] = w.readU32(argBase + uint64(i*4))
	}
	rv := w.dispatchNt32(fname, args)
	w.uc.RegWrite(unicorn.X86_REG_EAX, uint64(rv))
}

func (w *WinLoader) dispatchSEH32(excCode uint32, pc uint64) bool {
	sehPtr := uint64(w.readU32(w.tebBase))
	if sehPtr == 0 || sehPtr == 0xFFFFFFFF {
		return false
	}
	handler := uint64(w.readU32(sehPtr + 4))
	if handler < w.pe.imageBase || handler >= w.imgEnd {
		return false
	}
	origESP := w.readSP()
	excVA := (origESP - 0x400) &^ 0xF
	ctxVA := excVA + 0x60
	dispVA := excVA + 0x360

	zeros := make([]byte, 0x380)
	w.uc.MemWrite(excVA, zeros)
	w.writeU32(excVA+0x00, excCode)
	w.writeU32(excVA+0x0C, uint32(pc))

	w.writeU32(ctxVA+0x00, 0x1003F)
	edi, _ := w.uc.RegRead(unicorn.X86_REG_EDI)
	esi, _ := w.uc.RegRead(unicorn.X86_REG_ESI)
	ebx, _ := w.uc.RegRead(unicorn.X86_REG_EBX)
	edx, _ := w.uc.RegRead(unicorn.X86_REG_EDX)
	ecx, _ := w.uc.RegRead(unicorn.X86_REG_ECX)
	eax, _ := w.uc.RegRead(unicorn.X86_REG_EAX)
	ebp, _ := w.uc.RegRead(unicorn.X86_REG_EBP)
	efl, _ := w.uc.RegRead(unicorn.X86_REG_EFLAGS)

	w.writeU32(ctxVA+0x9C, uint32(edi))
	w.writeU32(ctxVA+0xA0, uint32(esi))
	w.writeU32(ctxVA+0xA4, uint32(ebx))
	w.writeU32(ctxVA+0xA8, uint32(edx))
	w.writeU32(ctxVA+0xAC, uint32(ecx))
	w.writeU32(ctxVA+0xB0, uint32(eax))
	w.writeU32(ctxVA+0xB4, uint32(ebp))
	w.writeU32(ctxVA+0xB8, uint32(pc))
	w.writeU32(ctxVA+0xC0, uint32(efl&^0x100))
	w.writeU32(ctxVA+0xC4, uint32(origESP))

	sp := excVA - 0x20
	w.writeU32(sp+0, uint32(sehRetSentinel))
	w.writeU32(sp+4, uint32(excVA))
	w.writeU32(sp+8, uint32(sehPtr))
	w.writeU32(sp+12, uint32(ctxVA))
	w.writeU32(sp+16, uint32(dispVA))
	w.writeSP(sp)
	w.sehCtxVA = ctxVA
	w.resumePC = handler
	return true
}

func (w *WinLoader) restoreSEHContext32() {
	ctxVA := w.sehCtxVA
	w.sehCtxVA = 0
	w.uc.RegWrite(unicorn.X86_REG_EDI, uint64(w.readU32(ctxVA+0x9C)))
	w.uc.RegWrite(unicorn.X86_REG_ESI, uint64(w.readU32(ctxVA+0xA0)))
	w.uc.RegWrite(unicorn.X86_REG_EBX, uint64(w.readU32(ctxVA+0xA4)))
	w.uc.RegWrite(unicorn.X86_REG_EDX, uint64(w.readU32(ctxVA+0xA8)))
	w.uc.RegWrite(unicorn.X86_REG_ECX, uint64(w.readU32(ctxVA+0xAC)))
	w.uc.RegWrite(unicorn.X86_REG_EAX, uint64(w.readU32(ctxVA+0xB0)))
	w.uc.RegWrite(unicorn.X86_REG_EBP, uint64(w.readU32(ctxVA+0xB4)))
	w.resumePC = uint64(w.readU32(ctxVA + 0xB8))
	f := uint64(w.readU32(ctxVA + 0xC0))
	w.uc.RegWrite(unicorn.X86_REG_EFLAGS, (f&^0x100)|0x202)
	w.writeSP(uint64(w.readU32(ctxVA + 0xC4)))
}

func isAntiVMDriverPath(low string) bool {
	for _, pat := range []string{"sice", "ntice", "syser", "iceext", "vmmouse", "vbox", "vmci", "hgfs"} {
		if strings.Contains(low, pat) {
			return true
		}
	}
	return false
}

func isAntiVMModuleName(name string) bool {
	low := canonicalDLLName(name)
	return low == "sbiedll.dll" || low == "api_log.dll" || low == "dir_watch.dll" ||
		low == "dbghelp.dll" || low == "pstorec.dll" || low == "vmcheck.dll" || low == "wpespy.dll"
}

func (w *WinLoader) stackArg64(idx int, isSyscall bool) uint64 {
	// On Windows x64, both normal calls and syscall stubs are entered via CALL,
	// so [RSP] holds the return address and stack args start at RSP + 0x28 (idx=4).
	sp := w.readSP()
	return w.readU64(sp + uint64(idx)*8 + 8)
}

func (w *WinLoader) dispatchWin64(fname string, a0, a1, a2, a3 uint64) uint64 {
	switch fname {
	case "GetProcessHeap", "HeapCreate":
		return w.heapBase
	case "HeapDestroy":
		return 1
	case "GetLastError":
		return uint64(w.lastErr)
	case "SetLastError":
		w.lastErr = uint32(a0)
		return 0
	case "TlsAlloc":
		id := w.nextTLS
		w.nextTLS++
		w.tlsSlots[id] = 0
		return uint64(id)
	case "TlsFree":
		delete(w.tlsSlots, uint32(a0))
		return 1
	case "TlsGetValue":
		return w.tlsSlots[uint32(a0)]
	case "TlsSetValue":
		w.tlsSlots[uint32(a0)] = a1
		return 1
	case "FlsAlloc":
		id := w.nextTLS
		w.nextTLS++
		w.tlsSlots[id] = 0
		return uint64(id)
	case "FlsGetValue":
		return w.tlsSlots[uint32(a0)]
	case "FlsSetValue":
		w.tlsSlots[uint32(a0)] = a1
		return 1
	case "FlsFree":
		return 1
	case "InitializeCriticalSection", "InitializeCriticalSectionAndSpinCount",
		"InitializeCriticalSectionEx", "EnterCriticalSection", "LeaveCriticalSection", "DeleteCriticalSection":
		return 1
	case "EncodePointer", "DecodePointer":
		return a0
	case "HeapAlloc", "RtlAllocateHeap":
		return w.heapAlloc(a2)
	case "HeapReAlloc", "RtlReAllocateHeap":
		return w.heapAlloc(a3)
	case "HeapFree", "RtlFreeHeap":
		return 1
	case "HeapSize":
		return 0x100
	case "VirtualAlloc":
		return w.virtualAllocAt(a0, a1)
	case "VirtualFree":
		return 1
	case "VirtualProtect":
		if a3 != 0 {
			w.writeU32(a3, 0x20)
		}
		return 1
	case "VirtualQuery":
		if a1 != 0 && a2 >= 48 {
			buf := make([]byte, 48)
			binary.LittleEndian.PutUint64(buf[0:], a0&^0xFFF)
			binary.LittleEndian.PutUint64(buf[8:], w.pe.imageBase)
			binary.LittleEndian.PutUint32(buf[16:], 0x40)
			binary.LittleEndian.PutUint64(buf[24:], 0x10000)
			binary.LittleEndian.PutUint32(buf[32:], 0x1000)
			binary.LittleEndian.PutUint32(buf[36:], 0x40)
			binary.LittleEndian.PutUint32(buf[40:], 0x1000000)
			w.uc.MemWrite(a1, buf)
			return 48
		}
		return 0
	case "LoadLibraryA", "LoadLibraryExA":
		if a0 == 0 {
			return w.pe.imageBase
		}
		dn := w.readCString(a0, 260)
		if dn == "" {
			return w.pe.imageBase
		}
		if isAntiVMModuleName(dn) {
			return 0
		}
		m, _ := w.ensureModule(dn, nil)
		if m == nil {
			return 0
		}
		return m.base
	case "LoadLibraryW", "LoadLibraryExW":
		if a0 == 0 {
			return w.pe.imageBase
		}
		dn := w.readUTF16(a0, 260)
		if dn == "" {
			return w.pe.imageBase
		}
		if isAntiVMModuleName(dn) {
			return 0
		}
		m, _ := w.ensureModule(dn, nil)
		if m == nil {
			return 0
		}
		return m.base
	case "GetModuleHandleA":
		if a0 == 0 {
			return w.pe.imageBase
		}
		dn := w.readCString(a0, 260)
		if m, ok := w.modules[canonicalDLLName(dn)]; ok {
			return m.base
		}
		return 0
	case "GetModuleHandleW":
		if a0 == 0 {
			return w.pe.imageBase
		}
		dn := w.readUTF16(a0, 260)
		if m, ok := w.modules[canonicalDLLName(dn)]; ok {
			return m.base
		}
		return 0
	case "LdrLoadDll", "LdrGetDllHandle":
		dn := w.readUnicodeString(a2)
		m, _ := w.ensureModule(dn, nil)
		if m != nil && a3 != 0 {
			w.writeU64(a3, m.base)
			return 0
		}
		return 0xC0000135
	case "GetProcAddress":
		m := w.modByBase[a0]
		if m == nil {
			return 0
		}
		if a1 <= 0xFFFF {
			return w.resolveOrdinal(m.lowName, uint16(a1))
		}
		return w.resolveAPI(m.lowName, w.readCString(a1, 256))
	case "LdrGetProcedureAddress":
		m := w.modByBase[a0]
		if m == nil {
			return 0xC0000139
		}
		var va uint64
		if a1 != 0 {
			fn := w.readCString(w.readU64(a1+8), 256)
			va = w.resolveAPI(m.lowName, fn)
		} else {
			va = w.resolveOrdinal(m.lowName, uint16(a2))
		}
		if a3 != 0 {
			w.writeU64(a3, va)
		}
		return 0
	case "IsDebuggerPresent":
		return 0
	case "CheckRemoteDebuggerPresent", "IsWow64Process":
		if a1 != 0 {
			w.writeU32(a1, 0)
		}
		return 1
	case "GetCurrentProcess":
		return ^uint64(0)
	case "GetCurrentThread":
		return ^uint64(1)
	case "GetCurrentProcessId":
		return 2468
	case "GetCurrentThreadId":
		return 2469
	case "GetTickCount", "GetTickCount64":
		return 987654
	case "QueryPerformanceCounter":
		if a0 != 0 {
			w.writeU64(a0, 1000000)
		}
		return 1
	case "QueryPerformanceFrequency":
		if a0 != 0 {
			w.writeU64(a0, 10000000)
		}
		return 1
	case "GetSystemInfo", "GetNativeSystemInfo":
		if a0 != 0 {
			buf := make([]byte, 48)
			binary.LittleEndian.PutUint16(buf[0:], 9) // AMD64
			binary.LittleEndian.PutUint32(buf[4:], 0x1000)
			binary.LittleEndian.PutUint64(buf[8:], 0x10000)
			binary.LittleEndian.PutUint64(buf[16:], 0x7FFFFFFEFFFF)
			binary.LittleEndian.PutUint64(buf[24:], 0xF)
			binary.LittleEndian.PutUint32(buf[32:], 4)
			binary.LittleEndian.PutUint32(buf[36:], 8664)
			binary.LittleEndian.PutUint32(buf[40:], 0x10000)
			w.uc.MemWrite(a0, buf)
		}
		return 0
	case "GetVersion":
		return 0x4A65000A
	case "GetVersionExA", "GetVersionExW", "RtlGetVersion":
		if a0 != 0 {
			w.writeU32(a0+4, 10)
			w.writeU32(a0+8, 0)
			w.writeU32(a0+12, 19045)
			w.writeU32(a0+16, 2)
		}
		if fname == "RtlGetVersion" {
			return 0
		}
		return 1
	case "GetModuleFileNameA":
		s := `C:\target.exe`
		if a0 != 0 && a0 != w.pe.imageBase {
			if m, ok := w.modByBase[a0]; ok {
				s = `C:\Windows\System32\` + m.lowName
			}
		}
		if uint64(len(s)+1) <= a2 && a1 != 0 {
			w.uc.MemWrite(a1, append([]byte(s), 0))
		}
		return uint64(len(s))
	case "GetModuleFileNameW":
		s := `C:\target.exe`
		if a0 != 0 && a0 != w.pe.imageBase {
			if m, ok := w.modByBase[a0]; ok {
				s = `C:\Windows\System32\` + m.lowName
			}
		}
		u16 := utf16.Encode([]rune(s))
		if uint64(len(u16)+1) <= a2 && a1 != 0 {
			raw := make([]byte, (len(u16)+1)*2)
			for i, ch := range u16 {
				binary.LittleEndian.PutUint16(raw[i*2:], ch)
			}
			w.uc.MemWrite(a1, raw)
		}
		return uint64(len(u16))
	case "GetCommandLineA":
		p := w.heapAlloc(32)
		w.uc.MemWrite(p, []byte("target.exe\x00"))
		return p
	case "GetCommandLineW":
		p := w.heapAlloc(64)
		for i, ch := range utf16.Encode([]rune("target.exe")) {
			w.writeU16(p+uint64(i*2), ch)
		}
		return p
	case "WideCharToMultiByte":
		src := a2
		srcLen := int32(a3)
		dst := w.stackArg64(4, false)
		dstCap := int32(w.stackArg64(5, false))
		return uint64(w.convWideToMulti(src, srcLen, dst, dstCap))
	case "MultiByteToWideChar":
		src := a2
		srcLen := int32(a3)
		dst := w.stackArg64(4, false)
		dstCap := int32(w.stackArg64(5, false))
		return uint64(w.convMultiToWide(src, srcLen, dst, dstCap))
	case "GetACP", "GetOEMCP":
		return 1252
	case "GetCPInfo":
		if a1 != 0 {
			w.writeU32(a1, 1)
		}
		return 1
	case "FreeLibrary", "CloseHandle", "FlushInstructionCache", "Sleep", "SwitchToThread":
		return 1
	case "TerminateProcess":
		return 0
	case "ExitProcess":
		if w.verbose {
			fmt.Println("  [recent calls before ExitProcess]")
			start := 0
			if w.recentIdx > 64 {
				start = w.recentIdx - 64
			}
			for i := start; i < w.recentIdx; i++ {
				fmt.Println("   ", w.recentCalls[i&63])
			}
		}
		w.abortErr = fmt.Errorf("loader called ExitProcess(0x%X)", uint32(a0))
		w.stopNow = true
		return 0
	case "MessageBoxA":
		w.abortErr = fmt.Errorf("loader called MessageBoxA(%q)", w.readCString(a1, 256))
		w.stopNow = true
		return 1
	case "MessageBoxW":
		w.abortErr = fmt.Errorf("loader called MessageBoxW(%q)", w.readUTF16(a1, 256))
		w.stopNow = true
		return 1
	}
	return 0
}

func (w *WinLoader) dispatchNt64(fname string, a0, a1, a2, a3 uint64, isSyscall bool) uint64 {
	norm := fname
	if strings.HasPrefix(norm, "Nt") {
		norm = "Zw" + norm[2:]
	}
	switch norm {
	case "ZwOpenSection":
		return 0xC0000034
	case "ZwOpenFile":
		var pathStr string
		if a2 != 0 {
			if ustr := w.readU64(a2 + 0x10); ustr != 0 {
				pathStr = w.readUnicodeString(ustr)
			}
		}
		low := strings.ToLower(pathStr)
		if isAntiVMDriverPath(low) {
			return 0xC0000034
		}
		h := w.nextHandle
		w.nextHandle++
		if strings.Contains(low, "ntdll") {
			w.handles[h] = "ntdll"
		} else {
			w.handles[h] = "exe"
		}
		if a0 != 0 {
			w.writeU64(a0, h)
		}
		return 0
	case "ZwCreateSection":
		allocAttr := w.stackArg64(5, isSyscall)
		fileH := w.stackArg64(6, isSyscall)
		if isSyscall && allocAttr != 0x01000000 && allocAttr != 0x08000000 {
			// VMP often invokes syscall inside a CALL wrapper where [RSP] is retaddr.
			altAlloc := w.stackArg64(5, false)
			altFile := w.stackArg64(6, false)
			if _, okAlt := w.handles[altFile]; okAlt || altAlloc == 0x01000000 || altAlloc == 0x08000000 {
				allocAttr = altAlloc
				fileH = altFile
			}
		}
		kind, ok := w.handles[fileH]
		if !ok {
			kind = "exe"
		}
		if kind == "exe" && (allocAttr&0x01000000) != 0 {
			kind = "exe_image"
		}
		secH := w.nextHandle
		w.nextHandle++
		w.handles[secH] = kind
		if a0 != 0 {
			w.writeU64(a0, secH)
		}
		return 0
	case "ZwMapViewOfSection":
		kind := w.handles[a0]
		if kind == "" {
			kind = "ntdll"
		}
		var base, vsz uint64
		switch kind {
		case "ntdll":
			ntd := w.modules["ntdll.dll"]
			base = ntd.base
			vsz = ntd.size
		case "exe_image":
			base = w.cleanImgBase
			vsz = w.cleanImgSize
		default:
			base = w.rawFileBase
			vsz = w.rawFileSize
		}
		if a2 != 0 {
			w.writeU64(a2, base)
		}
		viewSzPtr := w.stackArg64(6, isSyscall)
		if viewSzPtr != 0 {
			w.writeU64(viewSzPtr, vsz)
		}
		return 0
	case "ZwRaiseHardError":
		if w.verbose && a3 != 0 {
			for i := uint64(0); i < 3; i++ {
				if p := w.readU64(a3 + i*8); p != 0 {
					if s := w.readUnicodeString(p); s != "" {
						fmt.Printf("  [harderror %d] %q\n", i, s)
					}
				}
			}
		}
		return 0
	case "ZwClose":
		if _, ok := w.handles[a0]; ok {
			delete(w.handles, a0)
			return 0
		}
		return 0xC0000008
	case "ZwAllocateVirtualMemory":
		reqPtr := a3
		var reqSize uint64
		if reqPtr != 0 {
			reqSize = w.readU64(reqPtr)
		}
		var reqBase uint64
		if a1 != 0 {
			reqBase = w.readU64(a1)
		}
		p := w.virtualAllocAt(reqBase, reqSize)
		if a1 != 0 {
			w.writeU64(a1, p)
		}
		if reqPtr != 0 {
			aligned := alignPageUp(reqSize)
			if aligned == 0 {
				aligned = 0x1000
			}
			w.writeU64(reqPtr, aligned)
		}
		return 0
	case "ZwProtectVirtualMemory":
		oldPtr := w.stackArg64(4, isSyscall)
		if oldPtr != 0 {
			w.writeU32(oldPtr, 0x20)
		}
		return 0
	case "ZwFreeVirtualMemory", "ZwUnmapViewOfSection", "ZwFlushInstructionCache", "ZwSetInformationProcess":
		return 0
	case "ZwSetInformationThread":
		if uint32(a1) == 0x11 {
			if uint32(a3) != 0 {
				return 0xC0000004
			}
			w.threadHidden = true
		}
		return 0
	case "ZwQueryInformationThread":
		pRet := w.stackArg64(4, isSyscall)
		if uint32(a1) == 0x11 {
			if uint32(a3) < 1 {
				return 0xC0000004
			}
			if a2 != 0 {
				if w.threadHidden {
					w.writeU8(a2, 1)
				} else {
					w.writeU8(a2, 0)
				}
			}
			if pRet != 0 {
				w.writeU32(pRet, 1)
			}
			return 0
		}
		return 0
	case "ZwCreateDebugObject":
		h := w.nextHandle
		w.nextHandle++
		w.handles[h] = "debug"
		if a0 != 0 {
			w.writeU64(a0, h)
		}
		return 0
	case "ZwQueryObject":
		pRet := w.stackArg64(4, isSyscall)
		if uint32(a1) == 2 {
			const need = 0x68
			if pRet != 0 {
				w.writeU32(pRet, need)
			}
			if a2 == 0 || uint32(a3) < need {
				return 0xC0000004
			}
			buf := make([]byte, need)
			binary.LittleEndian.PutUint32(buf[0x10:], 1)
			binary.LittleEndian.PutUint32(buf[0x14:], 1)
			w.uc.MemWrite(a2, buf)
			return 0
		}
		return 0
	case "ZwQueryInformationProcess":
		pRet := w.stackArg64(4, isSyscall)
		switch uint32(a1) {
		case 7, 30: // ProcessDebugPort, ProcessDebugObjectHandle
			if a2 != 0 && a3 >= 8 {
				w.writeU64(a2, 0)
			}
			if pRet != 0 {
				w.writeU32(pRet, 8)
			}
			if uint32(a1) == 30 {
				return 0xC0000353
			}
			return 0
		case 31: // ProcessDebugFlags
			if a2 != 0 && a3 >= 4 {
				w.writeU32(a2, 1)
			}
			if pRet != 0 {
				w.writeU32(pRet, 4)
			}
			return 0
		case 0: // ProcessBasicInformation
			if a2 != 0 && a3 >= 48 {
				buf := make([]byte, 48)
				binary.LittleEndian.PutUint64(buf[8:], w.pebBase)
				binary.LittleEndian.PutUint64(buf[32:], 2468)
				binary.LittleEndian.PutUint64(buf[40:], 1200)
				w.uc.MemWrite(a2, buf)
			}
			if pRet != 0 {
				w.writeU32(pRet, 48)
			}
			return 0
		}
		return 0
	case "ZwQuerySystemInformation":
		pRet := a3
		switch uint32(a0) {
		case 0: // SystemBasicInformation (64 bytes on x64)
			const need = 0x40
			if pRet != 0 {
				w.writeU32(pRet, need)
			}
			if a1 == 0 || a2 < need {
				return 0xC0000004
			}
			buf := make([]byte, need)
			binary.LittleEndian.PutUint32(buf[0x08:], 0x1000)       // PageSize
			binary.LittleEndian.PutUint32(buf[0x0C:], 0x100000)     // NumberOfPhysicalPages (4 GB)
			binary.LittleEndian.PutUint32(buf[0x10:], 1)            // LowestPhysicalPageNumber
			binary.LittleEndian.PutUint32(buf[0x14:], 0x100000)     // HighestPhysicalPageNumber
			binary.LittleEndian.PutUint32(buf[0x18:], 0x10000)      // AllocationGranularity
			binary.LittleEndian.PutUint64(buf[0x20:], 0x10000)      // MinimumUserModeAddress
			binary.LittleEndian.PutUint64(buf[0x28:], 0x7FFFFFFEFFFF) // MaximumUserModeAddress
			binary.LittleEndian.PutUint64(buf[0x30:], 0x0F)         // ActiveProcessorsAffinityMask
			buf[0x38] = 4                                           // NumberOfProcessors
			w.uc.MemWrite(a1, buf)
			return 0
		case 0x23: // SystemKernelDebuggerInformation
			if a1 != 0 && a2 >= 2 {
				w.writeU8(a1, 0)
				w.writeU8(a1+1, 1)
			}
			if pRet != 0 {
				w.writeU32(pRet, 2)
			}
			return 0
		case 5: // SystemProcessInformation
			if pRet != 0 {
				w.writeU32(pRet, 0x200)
			}
			if a1 == 0 || a2 < 0x200 {
				return 0xC0000004
			}
			w.uc.MemWrite(a1, make([]byte, 0x200))
			return 0
		}
		return 0xC0000002
	case "ZwQueryVirtualMemory":
		if uint32(a2) == 0 && a3 != 0 {
			buf := make([]byte, 48)
			binary.LittleEndian.PutUint64(buf[0:], a1&^0xFFF)
			binary.LittleEndian.PutUint64(buf[8:], w.pe.imageBase)
			binary.LittleEndian.PutUint32(buf[16:], 0x40)
			binary.LittleEndian.PutUint64(buf[24:], 0x10000)
			binary.LittleEndian.PutUint32(buf[32:], 0x1000)
			binary.LittleEndian.PutUint32(buf[36:], 0x40)
			binary.LittleEndian.PutUint32(buf[40:], 0x1000000)
			w.uc.MemWrite(a3, buf)
			pRet := w.stackArg64(5, isSyscall)
			if pRet != 0 {
				w.writeU64(pRet, 48)
			}
			return 0
		}
		return 0xC0000002
	case "ZwTerminateProcess":
		return 0
	}
	return 0
}

func (w *WinLoader) dispatchWin32(fname string, args []uint32) uint32 {
	switch fname {
	case "GetProcessHeap", "HeapCreate":
		return uint32(w.heapBase)
	case "HeapDestroy":
		return 1
	case "GetLastError":
		return w.lastErr
	case "SetLastError":
		w.lastErr = args[0]
		return 0
	case "TlsAlloc":
		id := w.nextTLS
		w.nextTLS++
		w.tlsSlots[id] = 0
		return id
	case "TlsFree":
		delete(w.tlsSlots, args[0])
		return 1
	case "TlsGetValue":
		return uint32(w.tlsSlots[args[0]])
	case "TlsSetValue":
		w.tlsSlots[args[0]] = uint64(args[1])
		return 1
	case "FlsAlloc":
		id := w.nextTLS
		w.nextTLS++
		w.tlsSlots[id] = 0
		return id
	case "FlsGetValue":
		return uint32(w.tlsSlots[args[0]])
	case "FlsSetValue":
		w.tlsSlots[args[0]] = uint64(args[1])
		return 1
	case "FlsFree":
		return 1
	case "InitializeCriticalSection", "InitializeCriticalSectionAndSpinCount",
		"InitializeCriticalSectionEx", "EnterCriticalSection", "LeaveCriticalSection", "DeleteCriticalSection":
		return 1
	case "EncodePointer", "DecodePointer":
		return args[0]
	case "HeapAlloc", "RtlAllocateHeap":
		return uint32(w.heapAlloc(uint64(args[2])))
	case "HeapReAlloc", "RtlReAllocateHeap":
		return uint32(w.heapAlloc(uint64(args[3])))
	case "HeapFree", "RtlFreeHeap":
		return 1
	case "HeapSize":
		return 0x100
	case "VirtualAlloc":
		return uint32(w.virtualAllocAt(uint64(args[0]), uint64(args[1])))
	case "VirtualFree":
		return 1
	case "VirtualProtect":
		if args[3] != 0 {
			w.writeU32(uint64(args[3]), 0x20)
		}
		return 1
	case "VirtualQuery":
		if args[1] != 0 && args[2] >= 28 {
			buf := make([]byte, 28)
			binary.LittleEndian.PutUint32(buf[0:], args[0]&^0xFFF)
			binary.LittleEndian.PutUint32(buf[4:], uint32(w.pe.imageBase))
			binary.LittleEndian.PutUint32(buf[8:], 0x40)
			binary.LittleEndian.PutUint32(buf[12:], 0x10000)
			binary.LittleEndian.PutUint32(buf[16:], 0x1000)
			binary.LittleEndian.PutUint32(buf[20:], 0x40)
			binary.LittleEndian.PutUint32(buf[24:], 0x1000000)
			w.uc.MemWrite(uint64(args[1]), buf)
			return 28
		}
		return 0
	case "LoadLibraryA", "LoadLibraryExA":
		if args[0] == 0 {
			return uint32(w.pe.imageBase)
		}
		dn := w.readCString(uint64(args[0]), 260)
		if dn == "" {
			return uint32(w.pe.imageBase)
		}
		if isAntiVMModuleName(dn) {
			return 0
		}
		m, _ := w.ensureModule(dn, nil)
		if m == nil {
			return 0
		}
		return uint32(m.base)
	case "LoadLibraryW", "LoadLibraryExW":
		if args[0] == 0 {
			return uint32(w.pe.imageBase)
		}
		dn := w.readUTF16(uint64(args[0]), 260)
		if dn == "" {
			return uint32(w.pe.imageBase)
		}
		if isAntiVMModuleName(dn) {
			return 0
		}
		m, _ := w.ensureModule(dn, nil)
		if m == nil {
			return 0
		}
		return uint32(m.base)
	case "GetModuleHandleA":
		if args[0] == 0 {
			return uint32(w.pe.imageBase)
		}
		dn := w.readCString(uint64(args[0]), 260)
		if m, ok := w.modules[canonicalDLLName(dn)]; ok {
			return uint32(m.base)
		}
		return 0
	case "GetModuleHandleW":
		if args[0] == 0 {
			return uint32(w.pe.imageBase)
		}
		dn := w.readUTF16(uint64(args[0]), 260)
		if m, ok := w.modules[canonicalDLLName(dn)]; ok {
			return uint32(m.base)
		}
		return 0
	case "LdrLoadDll", "LdrGetDllHandle":
		dn := w.readUnicodeString(uint64(args[2]))
		m, _ := w.ensureModule(dn, nil)
		if m != nil && args[3] != 0 {
			w.writeU32(uint64(args[3]), uint32(m.base))
			return 0
		}
		return 0xC0000135
	case "GetProcAddress":
		m := w.modByBase[uint64(args[0])]
		if m == nil {
			return 0
		}
		if args[1] <= 0xFFFF {
			return uint32(w.resolveOrdinal(m.lowName, uint16(args[1])))
		}
		return uint32(w.resolveAPI(m.lowName, w.readCString(uint64(args[1]), 256)))
	case "LdrGetProcedureAddress":
		m := w.modByBase[uint64(args[0])]
		if m == nil {
			return 0xC0000139
		}
		var va uint64
		if args[1] != 0 {
			fn := w.readCString(uint64(w.readU32(uint64(args[1])+4)), 256)
			va = w.resolveAPI(m.lowName, fn)
		} else {
			va = w.resolveOrdinal(m.lowName, uint16(args[2]))
		}
		if args[3] != 0 {
			w.writeU32(uint64(args[3]), uint32(va))
		}
		return 0
	case "IsDebuggerPresent":
		return 0
	case "CheckRemoteDebuggerPresent", "IsWow64Process":
		if args[1] != 0 {
			w.writeU32(uint64(args[1]), 0)
		}
		return 1
	case "GetCurrentProcess":
		return 0xFFFFFFFF
	case "GetCurrentThread":
		return 0xFFFFFFFE
	case "GetCurrentProcessId":
		return 2468
	case "GetCurrentThreadId":
		return 2469
	case "GetTickCount":
		return 987654
	case "QueryPerformanceCounter":
		if args[0] != 0 {
			w.writeU64(uint64(args[0]), 1000000)
		}
		return 1
	case "QueryPerformanceFrequency":
		if args[0] != 0 {
			w.writeU64(uint64(args[0]), 10000000)
		}
		return 1
	case "GetSystemInfo", "GetNativeSystemInfo":
		if args[0] != 0 {
			buf := make([]byte, 36)
			binary.LittleEndian.PutUint32(buf[4:], 0x1000)
			binary.LittleEndian.PutUint32(buf[8:], 0x10000)
			binary.LittleEndian.PutUint32(buf[12:], 0x7FFEFFFF)
			binary.LittleEndian.PutUint32(buf[16:], 0xF)
			binary.LittleEndian.PutUint32(buf[20:], 4)
			binary.LittleEndian.PutUint32(buf[24:], 586)
			binary.LittleEndian.PutUint32(buf[28:], 0x10000)
			w.uc.MemWrite(uint64(args[0]), buf)
		}
		return 0
	case "GetVersion":
		return 0x4A65000A
	case "GetVersionExA", "GetVersionExW", "RtlGetVersion":
		if args[0] != 0 {
			w.writeU32(uint64(args[0])+4, 10)
			w.writeU32(uint64(args[0])+8, 0)
			w.writeU32(uint64(args[0])+12, 19045)
			w.writeU32(uint64(args[0])+16, 2)
		}
		if fname == "RtlGetVersion" {
			return 0
		}
		return 1
	case "GetModuleFileNameA":
		s := `C:\target.exe`
		if args[0] != 0 && uint64(args[0]) != w.pe.imageBase {
			if m, ok := w.modByBase[uint64(args[0])]; ok {
				s = `C:\Windows\System32\` + m.lowName
			}
		}
		if uint32(len(s)+1) <= args[2] && args[1] != 0 {
			w.uc.MemWrite(uint64(args[1]), append([]byte(s), 0))
		}
		return uint32(len(s))
	case "GetModuleFileNameW":
		s := `C:\target.exe`
		if args[0] != 0 && uint64(args[0]) != w.pe.imageBase {
			if m, ok := w.modByBase[uint64(args[0])]; ok {
				s = `C:\Windows\System32\` + m.lowName
			}
		}
		u16 := utf16.Encode([]rune(s))
		if uint32(len(u16)+1) <= args[2] && args[1] != 0 {
			raw := make([]byte, (len(u16)+1)*2)
			for i, ch := range u16 {
				binary.LittleEndian.PutUint16(raw[i*2:], ch)
			}
			w.uc.MemWrite(uint64(args[1]), raw)
		}
		return uint32(len(u16))
	case "GetCommandLineA":
		p := w.heapAlloc(32)
		w.uc.MemWrite(p, []byte("target.exe\x00"))
		return uint32(p)
	case "GetCommandLineW":
		p := w.heapAlloc(64)
		for i, ch := range utf16.Encode([]rune("target.exe")) {
			w.writeU16(p+uint64(i*2), ch)
		}
		return uint32(p)
	case "WideCharToMultiByte":
		return w.convWideToMulti(uint64(args[2]), int32(args[3]), uint64(args[4]), int32(args[5]))
	case "MultiByteToWideChar":
		return w.convMultiToWide(uint64(args[2]), int32(args[3]), uint64(args[4]), int32(args[5]))
	case "GetACP", "GetOEMCP":
		return 1252
	case "GetCPInfo":
		if args[1] != 0 {
			w.writeU32(uint64(args[1]), 1)
		}
		return 1
	case "FreeLibrary", "CloseHandle", "FlushInstructionCache", "Sleep", "SwitchToThread":
		return 1
	case "TerminateProcess":
		return 0
	case "ExitProcess":
		w.abortErr = fmt.Errorf("loader called ExitProcess(%d)", args[0])
		w.stopNow = true
		return 0
	case "MessageBoxA":
		w.abortErr = fmt.Errorf("loader called MessageBoxA(%q)", w.readCString(uint64(args[1]), 256))
		w.stopNow = true
		return 1
	case "MessageBoxW":
		w.abortErr = fmt.Errorf("loader called MessageBoxW(%q)", w.readUTF16(uint64(args[1]), 256))
		w.stopNow = true
		return 1
	}
	return 0
}

func (w *WinLoader) dispatchNt32(fname string, args []uint32) uint32 {
	norm := fname
	if strings.HasPrefix(norm, "Nt") {
		norm = "Zw" + norm[2:]
	}
	switch norm {
	case "ZwOpenSection":
		return 0xC0000034
	case "ZwOpenFile":
		var pathStr string
		if args[2] != 0 {
			if ustr := w.readU32(uint64(args[2]) + 0x08); ustr != 0 {
				pathStr = w.readUnicodeString(uint64(ustr))
			}
		}
		low := strings.ToLower(pathStr)
		if isAntiVMDriverPath(low) {
			return 0xC0000034
		}
		h := w.nextHandle
		w.nextHandle++
		if strings.Contains(low, "ntdll") {
			w.handles[h] = "ntdll"
		} else {
			w.handles[h] = "exe"
		}
		if args[0] != 0 {
			w.writeU32(uint64(args[0]), uint32(h))
		}
		return 0
	case "ZwCreateSection":
		kind, ok := w.handles[uint64(args[6])]
		if !ok {
			kind = "exe"
		}
		secH := w.nextHandle
		w.nextHandle++
		w.handles[secH] = kind
		if args[0] != 0 {
			w.writeU32(uint64(args[0]), uint32(secH))
		}
		return 0
	case "ZwMapViewOfSection":
		kind := w.handles[uint64(args[0])]
		if kind == "" {
			kind = "ntdll"
		}
		var base, vsz uint64
		if kind == "ntdll" {
			ntd := w.modules["ntdll.dll"]
			base = ntd.base
			vsz = ntd.size
		} else {
			base = w.rawFileBase
			vsz = w.rawFileSize
		}
		if args[2] != 0 {
			w.writeU32(uint64(args[2]), uint32(base))
		}
		if args[6] != 0 {
			w.writeU32(uint64(args[6]), uint32(vsz))
		}
		return 0
	case "ZwRaiseHardError":
		if w.verbose && args[3] != 0 {
			for i := uint64(0); i < 3; i++ {
				if p := w.readU32(uint64(args[3]) + i*4); p != 0 {
					if s := w.readUnicodeString(uint64(p)); s != "" {
						fmt.Printf("  [harderror %d] %q\n", i, s)
					}
				}
			}
		}
		return 0
	case "ZwClose":
		if _, ok := w.handles[uint64(args[0])]; ok {
			delete(w.handles, uint64(args[0]))
			return 0
		}
		return 0xC0000008
	case "ZwAllocateVirtualMemory":
		var reqSize uint64
		if args[3] != 0 {
			reqSize = uint64(w.readU32(uint64(args[3])))
		}
		var reqBase uint64
		if args[1] != 0 {
			reqBase = uint64(w.readU32(uint64(args[1])))
		}
		p := w.virtualAllocAt(reqBase, reqSize)
		if args[1] != 0 {
			w.writeU32(uint64(args[1]), uint32(p))
		}
		if args[3] != 0 {
			aligned := alignPageUp(reqSize)
			if aligned == 0 {
				aligned = 0x1000
			}
			w.writeU32(uint64(args[3]), uint32(aligned))
		}
		return 0
	case "ZwProtectVirtualMemory":
		if args[4] != 0 {
			w.writeU32(uint64(args[4]), 0x20)
		}
		return 0
	case "ZwFreeVirtualMemory", "ZwUnmapViewOfSection", "ZwFlushInstructionCache", "ZwSetInformationProcess":
		return 0
	case "ZwSetInformationThread":
		if args[1] == 0x11 {
			if args[3] != 0 {
				return 0xC0000004
			}
			w.threadHidden = true
		}
		return 0
	case "ZwQueryInformationThread":
		if args[1] == 0x11 {
			if args[3] < 1 {
				return 0xC0000004
			}
			if args[2] != 0 {
				if w.threadHidden {
					w.writeU8(uint64(args[2]), 1)
				} else {
					w.writeU8(uint64(args[2]), 0)
				}
			}
			if args[4] != 0 {
				w.writeU32(uint64(args[4]), 1)
			}
			return 0
		}
		return 0
	case "ZwCreateDebugObject":
		h := w.nextHandle
		w.nextHandle++
		w.handles[h] = "debug"
		if args[0] != 0 {
			w.writeU32(uint64(args[0]), uint32(h))
		}
		return 0
	case "ZwQueryObject":
		if args[1] == 2 {
			const need = 0x60
			if args[4] != 0 {
				w.writeU32(uint64(args[4]), need)
			}
			if args[2] == 0 || args[3] < need {
				return 0xC0000004
			}
			buf := make([]byte, need)
			binary.LittleEndian.PutUint32(buf[0x08:], 1)
			binary.LittleEndian.PutUint32(buf[0x0C:], 1)
			w.uc.MemWrite(uint64(args[2]), buf)
			return 0
		}
		return 0
	case "ZwQueryInformationProcess":
		infoBuf := uint64(args[2])
		infoLen := args[3]
		pRet := uint64(args[4])
		switch args[1] {
		case 7, 30:
			if infoBuf != 0 && infoLen >= 4 {
				w.writeU32(infoBuf, 0)
			}
			if pRet != 0 {
				w.writeU32(pRet, 4)
			}
			if args[1] == 30 {
				return 0xC0000353
			}
			return 0
		case 31:
			if infoBuf != 0 && infoLen >= 4 {
				w.writeU32(infoBuf, 1)
			}
			if pRet != 0 {
				w.writeU32(pRet, 4)
			}
			return 0
		case 0:
			if infoBuf != 0 && infoLen >= 24 {
				buf := make([]byte, 24)
				binary.LittleEndian.PutUint32(buf[4:], uint32(w.pebBase))
				binary.LittleEndian.PutUint32(buf[16:], 2468)
				binary.LittleEndian.PutUint32(buf[20:], 1200)
				w.uc.MemWrite(infoBuf, buf)
			}
			if pRet != 0 {
				w.writeU32(pRet, 24)
			}
			return 0
		}
		return 0
	case "ZwQuerySystemInformation":
		switch args[0] {
		case 0x23:
			if args[1] != 0 && args[2] >= 2 {
				w.writeU8(uint64(args[1]), 0)
				w.writeU8(uint64(args[1])+1, 1)
			}
			if args[3] != 0 {
				w.writeU32(uint64(args[3]), 2)
			}
			return 0
		case 5:
			if args[3] != 0 {
				w.writeU32(uint64(args[3]), 0x180)
			}
			if args[1] == 0 || args[2] < 0x180 {
				return 0xC0000004
			}
			w.uc.MemWrite(uint64(args[1]), make([]byte, 0x180))
			return 0
		}
		return 0xC0000002
	case "ZwQueryVirtualMemory":
		if args[2] == 0 && args[3] != 0 {
			buf := make([]byte, 28)
			binary.LittleEndian.PutUint32(buf[0:], args[1]&^0xFFF)
			binary.LittleEndian.PutUint32(buf[4:], uint32(w.pe.imageBase))
			binary.LittleEndian.PutUint32(buf[8:], 0x40)
			binary.LittleEndian.PutUint32(buf[12:], 0x10000)
			binary.LittleEndian.PutUint32(buf[16:], 0x1000)
			binary.LittleEndian.PutUint32(buf[20:], 0x40)
			binary.LittleEndian.PutUint32(buf[24:], 0x1000000)
			w.uc.MemWrite(uint64(args[3]), buf)
			if args[5] != 0 {
				w.writeU32(uint64(args[5]), 28)
			}
			return 0
		}
		return 0xC0000002
	case "ZwTerminateProcess":
		return 0
	}
	return 0
}

func (w *WinLoader) convWideToMulti(src uint64, srcLen int32, dst uint64, dstCap int32) uint32 {
	if src == 0 {
		return 0
	}
	var out []byte
	if srcLen < 0 {
		for i := 0; i < 65536; i++ {
			v := w.readU16(src + uint64(i*2))
			out = append(out, byte(v))
			if v == 0 {
				break
			}
		}
	} else {
		if srcLen > 65536 {
			srcLen = 65536
		}
		out = make([]byte, srcLen)
		for i := int32(0); i < srcLen; i++ {
			out[i] = byte(w.readU16(src + uint64(i*2)))
		}
	}
	if dstCap == 0 || dst == 0 {
		return uint32(len(out))
	}
	n := len(out)
	if int32(n) > dstCap {
		n = int(dstCap)
	}
	w.uc.MemWrite(dst, out[:n])
	return uint32(n)
}

func (w *WinLoader) convMultiToWide(src uint64, srcLen int32, dst uint64, dstCap int32) uint32 {
	if src == 0 {
		return 0
	}
	var out []uint16
	if srcLen < 0 {
		for i := 0; i < 65536; i++ {
			b, err := w.uc.MemRead(src+uint64(i), 1)
			if err != nil {
				break
			}
			out = append(out, uint16(b[0]))
			if b[0] == 0 {
				break
			}
		}
	} else {
		if srcLen > 65536 {
			srcLen = 65536
		}
		out = make([]uint16, srcLen)
		for i := int32(0); i < srcLen; i++ {
			b, _ := w.uc.MemRead(src+uint64(i), 1)
			if len(b) > 0 {
				out[i] = uint16(b[0])
			}
		}
	}
	if dstCap == 0 || dst == 0 {
		return uint32(len(out))
	}
	n := len(out)
	if int32(n) > dstCap {
		n = int(dstCap)
	}
	raw := make([]byte, n*2)
	for i := 0; i < n; i++ {
		binary.LittleEndian.PutUint16(raw[i*2:], out[i])
	}
	w.uc.MemWrite(dst, raw)
	return uint32(n)
}

var coreZwList = []string{
	"ZwAllocateVirtualMemory", "ZwClose", "ZwContinue", "ZwCreateDebugObject", "ZwCreateFile",
	"ZwCreateSection", "ZwDelayExecution", "ZwDeviceIoControlFile", "ZwFlushInstructionCache", "ZwFreeVirtualMemory",
	"ZwGetContextThread", "ZwMapViewOfSection", "ZwOpenFile", "ZwOpenSection", "ZwProtectVirtualMemory",
	"ZwQueryInformationFile", "ZwQueryInformationProcess", "ZwQueryInformationThread", "ZwQueryObject",
	"ZwQuerySection", "ZwQuerySystemInformation", "ZwQueryVirtualMemory", "ZwRaiseHardError",
	"ZwReadFile", "ZwSetContextThread", "ZwSetInformationProcess", "ZwSetInformationThread", "ZwTerminateProcess",
	"ZwUnmapViewOfSection", "ZwWriteFile",
}

var requiredKernel32Exports = []string{
	"ExitProcess", "FreeLibrary", "GetCurrentProcess", "GetCurrentProcessId",
	"GetCurrentThread", "GetCurrentThreadId", "GetLastError", "SetLastError",
	"GetModuleFileNameA", "GetModuleFileNameW", "GetModuleHandleA", "GetModuleHandleW",
	"GetModuleHandleExA", "GetModuleHandleExW", "GetProcAddress", "GetProcessHeap",
	"GetStdHandle", "GetTickCount", "GetTickCount64", "HeapAlloc", "HeapFree",
	"HeapReAlloc", "HeapCreate", "HeapDestroy", "IsDebuggerPresent",
	"CheckRemoteDebuggerPresent", "IsWow64Process", "LoadLibraryA", "LoadLibraryW",
	"LoadLibraryExA", "LoadLibraryExW", "VirtualAlloc", "VirtualFree", "VirtualProtect",
	"VirtualQuery", "WriteFile", "ReadFile", "CloseHandle", "FlushInstructionCache",
	"QueryPerformanceCounter", "QueryPerformanceFrequency", "GetSystemInfo",
	"GetNativeSystemInfo", "GetVersion", "GetVersionExA", "GetVersionExW",
	"TlsAlloc", "TlsFree", "TlsGetValue", "TlsSetValue", "Sleep",
}

var win10x64SSNs = map[uint32]string{
	0x0002: "ZwDeviceIoControlFile",
	0x0006: "ZwReadFile",
	0x0008: "ZwWriteFile",
	0x000D: "ZwSetInformationThread",
	0x000F: "ZwClose",
	0x0010: "ZwQueryObject",
	0x0011: "ZwQueryInformationFile",
	0x0018: "ZwAllocateVirtualMemory",
	0x0019: "ZwQueryInformationProcess",
	0x001C: "ZwSetInformationProcess",
	0x001E: "ZwFreeVirtualMemory",
	0x0023: "ZwQueryVirtualMemory",
	0x0025: "ZwQueryInformationThread",
	0x0028: "ZwMapViewOfSection",
	0x002A: "ZwUnmapViewOfSection",
	0x002C: "ZwTerminateProcess",
	0x0033: "ZwOpenFile",
	0x0034: "ZwDelayExecution",
	0x0036: "ZwQuerySystemInformation",
	0x0037: "ZwOpenSection",
	0x0043: "ZwContinue",
	0x004A: "ZwCreateSection",
	0x0050: "ZwProtectVirtualMemory",
	0x0051: "ZwQuerySection",
	0x0055: "ZwCreateFile",
	0x0065: "ZwFlushInstructionCache",
	0x00A4: "ZwCreateDebugObject",
	0x00A6: "ZwCreateDebugObject",
	0x00F2: "ZwGetContextThread",
	0x0169: "ZwRaiseHardError",
	0x018B: "ZwSetContextThread",
}

var stdcallArgCount = map[string]int{
	"GetProcessHeap": 0, "GetLastError": 0, "GetCurrentProcess": 0, "GetCurrentProcessId": 0,
	"GetCurrentThread": 0, "GetCurrentThreadId": 0, "GetTickCount": 0, "IsDebuggerPresent": 0,
	"GetVersion": 0, "TlsAlloc": 0, "GetCommandLineA": 0, "GetCommandLineW": 0,
	"GetACP": 0, "GetOEMCP": 0, "GetEnvironmentStringsW": 0, "GetConsoleCP": 0,
	"FlsAlloc": 1, "FlsGetValue": 1, "FlsFree": 1, "EnterCriticalSection": 1,
	"LeaveCriticalSection": 1, "DeleteCriticalSection": 1, "InitializeCriticalSection": 1,
	"DecodePointer": 1, "EncodePointer": 1, "GetStartupInfoA": 1, "GetStartupInfoW": 1,
	"FreeEnvironmentStringsW": 1, "GetFileType": 1, "SetHandleCount": 1,
	"IsProcessorFeaturePresent": 1, "SetUnhandledExceptionFilter": 1, "UnhandledExceptionFilter": 1,
	"InterlockedIncrement": 1, "InterlockedDecrement": 1, "IsValidCodePage": 1,
	"SuspendThread": 1, "ResumeThread": 1, "LoadLibraryA": 1, "LoadLibraryW": 1,
	"GetModuleHandleA": 1, "GetModuleHandleW": 1, "FreeLibrary": 1, "ExitProcess": 1,
	"CloseHandle": 1, "GetStdHandle": 1, "SetLastError": 1, "Sleep": 1,
	"TlsGetValue": 1, "TlsFree": 1, "GetSystemInfo": 1, "GetNativeSystemInfo": 1,
	"GetVersionExA": 1, "GetVersionExW": 1, "GetSystemTimeAsFileTime": 1, "HeapDestroy": 1,
	"LocalFree": 1, "GlobalFree": 1, "QueryPerformanceCounter": 1, "QueryPerformanceFrequency": 1,
	"RtlGetVersion": 1, "ZwClose": 1, "NtClose": 1,
	"FlsSetValue": 2, "InitializeCriticalSectionAndSpinCount": 2, "GetCPInfo": 2,
	"InterlockedExchange": 2, "InterlockedExchangeAdd": 2, "GetConsoleMode": 2,
	"CreateToolhelp32Snapshot": 2, "Thread32First": 2, "Thread32Next": 2,
	"TerminateProcess": 2, "GetThreadContext": 2, "SetThreadContext": 2,
	"GetCurrentDirectoryW": 2, "GetCurrentDirectoryA": 2, "GetSystemDirectoryW": 2,
	"GetSystemDirectoryA": 2, "GetWindowsDirectoryW": 2, "GetWindowsDirectoryA": 2,
	"GetProcAddress": 2, "LocalAlloc": 2, "GlobalAlloc": 2, "IsWow64Process": 2,
	"CheckRemoteDebuggerPresent": 2, "TlsSetValue": 2, "RtlInitUnicodeString": 2,
	"ZwUnmapViewOfSection": 2, "NtUnmapViewOfSection": 2, "ZwTerminateProcess": 2,
	"NtTerminateProcess": 2, "ZwDelayExecution": 2, "NtDelayExecution": 2,
	"InitializeCriticalSectionEx": 3, "HeapSize": 3, "InterlockedCompareExchange": 3,
	"OpenThread": 3, "HeapAlloc": 3, "HeapFree": 3, "HeapCreate": 3, "VirtualFree": 3,
	"VirtualQuery": 3, "GetModuleFileNameA": 3, "GetModuleFileNameW": 3,
	"GetModuleHandleExA": 3, "GetModuleHandleExW": 3, "LoadLibraryExA": 3, "LoadLibraryExW": 3,
	"FlushInstructionCache": 3, "RtlAllocateHeap": 3, "RtlFreeHeap": 3,
	"ZwOpenSection": 3, "NtOpenSection": 3, "ZwFlushInstructionCache": 3, "NtFlushInstructionCache": 3,
	"HeapSetInformation": 4, "GetStringTypeW": 4, "VirtualQueryEx": 4,
	"ZwCreateDebugObject": 4, "NtCreateDebugObject": 4, "VirtualAlloc": 4,
	"VirtualProtect": 4, "RtlUnwind": 4, "HeapReAlloc": 4, "MessageBoxA": 4, "MessageBoxW": 4,
	"LdrLoadDll": 4, "LdrGetDllHandle": 4, "LdrGetProcedureAddress": 4,
	"ZwFreeVirtualMemory": 4, "NtFreeVirtualMemory": 4, "ZwQuerySystemInformation": 4,
	"NtQuerySystemInformation": 4, "ZwSetInformationThread": 4, "NtSetInformationThread": 4,
	"ZwSetInformationProcess": 4, "NtSetInformationProcess": 4,
	"GetStringTypeA": 5, "WriteFile": 5, "ReadFile": 5,
	"ZwProtectVirtualMemory": 5, "NtProtectVirtualMemory": 5,
	"ZwQueryInformationProcess": 5, "NtQueryInformationProcess": 5,
	"ZwQueryInformationThread": 5, "NtQueryInformationThread": 5,
	"ZwQueryInformationFile": 5, "NtQueryInformationFile": 5,
	"ZwQueryObject": 5, "NtQueryObject": 5, "ZwQuerySection": 5, "NtQuerySection": 5,
	"LCMapStringW": 6, "LCMapStringA": 6, "MultiByteToWideChar": 6,
	"ZwOpenFile": 6, "NtOpenFile": 6, "ZwAllocateVirtualMemory": 6, "NtAllocateVirtualMemory": 6,
	"ZwQueryVirtualMemory": 6, "NtQueryVirtualMemory": 6, "ZwRaiseHardError": 6, "NtRaiseHardError": 6,
	"ZwCreateSection": 7, "NtCreateSection": 7,
	"WideCharToMultiByte": 8,
	"ZwMapViewOfSection": 10, "NtMapViewOfSection": 10,
}
