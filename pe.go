package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"sort"
	"strings"
)

const (
	dosSignature  = 0x5A4D
	ntSignature   = 0x00004550
	pe32Magic     = 0x010B
	pe32PlusMagic = 0x020B

	sectionCntCode        = 0x00000020
	sectionCntInitData    = 0x00000040
	sectionCntUninitData  = 0x00000080
	sectionMemDiscardable = 0x02000000
	sectionMemExecute     = 0x20000000
	sectionMemRead        = 0x40000000
	sectionMemWrite       = 0x80000000

	dllCharDynamicBase = 0x0040

	dirExport     = 0
	dirImport     = 1
	dirResource   = 2
	dirException  = 3
	dirSecurity   = 4
	dirBaseReloc  = 5
	dirDebug      = 6
	dirTLS        = 9
	dirLoadConfig = 10
	dirBoundImp   = 11
	dirIAT        = 12
	dirDelayImp   = 13
	dirCLR        = 14

	relocTypeHighLow uint8 = 3
	relocTypeDir64   uint8 = 10
)

type SectionInfo struct {
	Name             string
	VirtualSize      uint32
	VirtualAddress   uint32
	SizeOfRawData    uint32
	PointerToRawData uint32
	Characteristics  uint32
}

type DataDirectory struct {
	VirtualAddress uint32
	Size           uint32
}

type ImportEntry struct {
	LibraryName string
	FuncName    string
	Ordinal     uint16
	ByOrdinal   bool
	Hint        uint16
	IATRVA      uint32
	INTRVA      uint32
}

type RelocEntry struct {
	RVA  uint32
	Type uint8
}

type PEFile struct {
	data            []byte
	mem             []byte // mapped flat virtual image (indexed by RVA)
	is64            bool
	machine         uint16
	imageBase       uint64
	sectionAlign    uint32
	fileAlign       uint32
	sizeOfImage     uint32
	sizeOfHeaders   uint32
	entryPointRVA   uint32
	subsystem       uint16
	dllChars        uint16
	ntHeadersOffset int
	optHeaderOffset int
	optHeaderSize   uint16
	sectionsOffset  int
	sections        []SectionInfo
	imports         []ImportEntry
	dataDirectories [16]DataDirectory
}

func alignUp(val, align uint32) uint32 {
	if align == 0 {
		return val
	}
	rem := val % align
	if rem == 0 {
		return val
	}
	return val + (align - rem)
}

func parsePE(data []byte) (*PEFile, error) {
	if len(data) < 64 {
		return nil, fmt.Errorf("file too small to be a PE")
	}
	if binary.LittleEndian.Uint16(data[0:2]) != dosSignature {
		return nil, fmt.Errorf("invalid DOS signature")
	}

	lfanew := int(int32(binary.LittleEndian.Uint32(data[60:64])))
	if lfanew < 0 || lfanew+24 > len(data) {
		return nil, fmt.Errorf("NT headers offset 0x%X is out of file bounds", lfanew)
	}
	if binary.LittleEndian.Uint32(data[lfanew:lfanew+4]) != ntSignature {
		return nil, fmt.Errorf("invalid NT signature")
	}

	fhOff := lfanew + 4
	machine := binary.LittleEndian.Uint16(data[fhOff : fhOff+2])
	numSections := int(binary.LittleEndian.Uint16(data[fhOff+2 : fhOff+4]))
	sizeOfOptHeader := int(binary.LittleEndian.Uint16(data[fhOff+16 : fhOff+18]))

	ohOff := fhOff + 20
	if ohOff+2 > len(data) {
		return nil, fmt.Errorf("optional header is out of file bounds")
	}

	magic := binary.LittleEndian.Uint16(data[ohOff : ohOff+2])
	var is64 bool
	minOptHeader := 96
	switch magic {
	case pe32Magic:
		is64 = false
	case pe32PlusMagic:
		is64 = true
		minOptHeader = 112
	default:
		return nil, fmt.Errorf("unsupported optional header magic 0x%04X", magic)
	}

	if sizeOfOptHeader < minOptHeader || ohOff+sizeOfOptHeader > len(data) {
		return nil, fmt.Errorf("optional header (%d bytes) is out of file bounds", sizeOfOptHeader)
	}

	rawCopy := make([]byte, len(data))
	copy(rawCopy, data)

	pe := &PEFile{
		data:            rawCopy,
		is64:            is64,
		machine:         machine,
		ntHeadersOffset: lfanew,
		optHeaderOffset: ohOff,
		optHeaderSize:   uint16(sizeOfOptHeader),
		entryPointRVA:   binary.LittleEndian.Uint32(rawCopy[ohOff+16 : ohOff+20]),
		sectionAlign:    binary.LittleEndian.Uint32(rawCopy[ohOff+32 : ohOff+36]),
		fileAlign:       binary.LittleEndian.Uint32(rawCopy[ohOff+36 : ohOff+40]),
		sizeOfImage:     binary.LittleEndian.Uint32(rawCopy[ohOff+56 : ohOff+60]),
		sizeOfHeaders:   binary.LittleEndian.Uint32(rawCopy[ohOff+60 : ohOff+64]),
		subsystem:       binary.LittleEndian.Uint16(rawCopy[ohOff+68 : ohOff+70]),
		dllChars:        binary.LittleEndian.Uint16(rawCopy[ohOff+70 : ohOff+72]),
	}
	if pe.sectionAlign == 0 {
		pe.sectionAlign = 0x1000
	}
	if pe.fileAlign == 0 {
		pe.fileAlign = 0x200
	}

	var ddOff int
	if pe.is64 {
		pe.imageBase = binary.LittleEndian.Uint64(rawCopy[ohOff+24 : ohOff+32])
		ddOff = ohOff + 112
	} else {
		pe.imageBase = uint64(binary.LittleEndian.Uint32(rawCopy[ohOff+28 : ohOff+32]))
		ddOff = ohOff + 96
	}

	numDirs := binary.LittleEndian.Uint32(rawCopy[ddOff-4 : ddOff])
	for i := 0; i < 16 && uint32(i) < numDirs; i++ {
		if ddOff+i*8+8 > ohOff+sizeOfOptHeader {
			break
		}
		pe.dataDirectories[i].VirtualAddress = binary.LittleEndian.Uint32(rawCopy[ddOff+i*8:])
		pe.dataDirectories[i].Size = binary.LittleEndian.Uint32(rawCopy[ddOff+i*8+4:])
	}

	sectionsOff := ohOff + sizeOfOptHeader
	pe.sectionsOffset = sectionsOff
	if sectionsOff+numSections*40 > len(rawCopy) {
		return nil, fmt.Errorf("section table (%d entries) is out of file bounds", numSections)
	}

	pe.sections = make([]SectionInfo, numSections)
	imgEnd := pe.sizeOfImage
	for i := 0; i < numSections; i++ {
		sOff := sectionsOff + i*40
		nameBytes := rawCopy[sOff : sOff+8]
		nameLen := bytes.IndexByte(nameBytes, 0)
		if nameLen == -1 {
			nameLen = 8
		}
		sec := SectionInfo{
			Name:             string(nameBytes[:nameLen]),
			VirtualSize:      binary.LittleEndian.Uint32(rawCopy[sOff+8:]),
			VirtualAddress:   binary.LittleEndian.Uint32(rawCopy[sOff+12:]),
			SizeOfRawData:    binary.LittleEndian.Uint32(rawCopy[sOff+16:]),
			PointerToRawData: binary.LittleEndian.Uint32(rawCopy[sOff+20:]),
			Characteristics:  binary.LittleEndian.Uint32(rawCopy[sOff+36:]),
		}
		pe.sections[i] = sec

		span := sec.VirtualSize
		if sec.SizeOfRawData > span {
			span = sec.SizeOfRawData
		}
		if end := alignUp(sec.VirtualAddress+span, pe.sectionAlign); end > imgEnd {
			imgEnd = end
		}
	}

	if imgEnd == 0 {
		imgEnd = alignUp(pe.sizeOfHeaders, pe.sectionAlign)
		if imgEnd == 0 {
			imgEnd = pe.sectionAlign
		}
	}
	pe.sizeOfImage = imgEnd
	pe.mem = make([]byte, imgEnd)

	hdrLen := int(pe.sizeOfHeaders)
	if hdrLen == 0 {
		hdrLen = sectionsOff + numSections*40
	}
	if hdrLen > len(rawCopy) {
		hdrLen = len(rawCopy)
	}
	if hdrLen > len(pe.mem) {
		hdrLen = len(pe.mem)
	}
	copy(pe.mem[:hdrLen], rawCopy[:hdrLen])

	for _, s := range pe.sections {
		if s.PointerToRawData == 0 || s.SizeOfRawData == 0 {
			continue
		}
		if int(s.PointerToRawData) >= len(rawCopy) || int(s.VirtualAddress) >= len(pe.mem) {
			continue
		}
		n := int(s.SizeOfRawData)
		if int(s.PointerToRawData)+n > len(rawCopy) {
			n = len(rawCopy) - int(s.PointerToRawData)
		}
		if int(s.VirtualAddress)+n > len(pe.mem) {
			n = len(pe.mem) - int(s.VirtualAddress)
		}
		if n > 0 {
			copy(pe.mem[s.VirtualAddress:int(s.VirtualAddress)+n],
				rawCopy[s.PointerToRawData:int(s.PointerToRawData)+n])
		}
	}

	pe.imports = pe.parseImports()
	return pe, nil
}

func (pe *PEFile) clone() *PEFile {
	if pe == nil {
		return nil
	}
	cp := *pe
	if pe.data != nil {
		cp.data = make([]byte, len(pe.data))
		copy(cp.data, pe.data)
	}
	if pe.mem != nil {
		cp.mem = make([]byte, len(pe.mem))
		copy(cp.mem, pe.mem)
	}
	if pe.sections != nil {
		cp.sections = make([]SectionInfo, len(pe.sections))
		copy(cp.sections, pe.sections)
	}
	if pe.imports != nil {
		cp.imports = make([]ImportEntry, len(pe.imports))
		copy(cp.imports, pe.imports)
	}
	return &cp
}

func (pe *PEFile) ptrSize() int {
	if pe.is64 {
		return 8
	}
	return 4
}

func (pe *PEFile) inImage(va uint64) bool {
	if va < pe.imageBase {
		return false
	}
	return va-pe.imageBase < uint64(len(pe.mem))
}

func (pe *PEFile) sectionMappedSpan(s SectionInfo) uint32 {
	sz := s.VirtualSize
	if s.SizeOfRawData > sz {
		sz = s.SizeOfRawData
	}
	if sz == 0 {
		return 0
	}
	return alignUp(sz, pe.sectionAlign)
}

func (pe *PEFile) sectionIndexAtRVA(rva uint32) int {
	for i, s := range pe.sections {
		span := pe.sectionMappedSpan(s)
		if span == 0 {
			continue
		}
		if rva >= s.VirtualAddress && uint64(rva) < uint64(s.VirtualAddress)+uint64(span) {
			return i
		}
	}
	return -1
}

func (pe *PEFile) sectionIndexAtVA(va uint64) int {
	if !pe.inImage(va) {
		return -1
	}
	return pe.sectionIndexAtRVA(uint32(va - pe.imageBase))
}

func (pe *PEFile) readMemBytes(rva, n uint32) ([]byte, bool) {
	if uint64(rva)+uint64(n) > uint64(len(pe.mem)) {
		return nil, false
	}
	return pe.mem[rva : rva+n], true
}

func (pe *PEFile) writeMemBytes(rva uint32, b []byte) bool {
	if uint64(rva)+uint64(len(b)) > uint64(len(pe.mem)) {
		return false
	}
	copy(pe.mem[rva:], b)
	return true
}

func (pe *PEFile) readU16RVA(rva uint32) (uint16, bool) {
	if uint64(rva)+2 > uint64(len(pe.mem)) {
		return 0, false
	}
	return binary.LittleEndian.Uint16(pe.mem[rva:]), true
}

func (pe *PEFile) readU32RVA(rva uint32) (uint32, bool) {
	if uint64(rva)+4 > uint64(len(pe.mem)) {
		return 0, false
	}
	return binary.LittleEndian.Uint32(pe.mem[rva:]), true
}

func (pe *PEFile) readU64RVA(rva uint32) (uint64, bool) {
	if uint64(rva)+8 > uint64(len(pe.mem)) {
		return 0, false
	}
	return binary.LittleEndian.Uint64(pe.mem[rva:]), true
}

func (pe *PEFile) writeU32RVA(rva uint32, v uint32) bool {
	if uint64(rva)+4 > uint64(len(pe.mem)) {
		return false
	}
	binary.LittleEndian.PutUint32(pe.mem[rva:], v)
	return true
}

func (pe *PEFile) writeU64RVA(rva uint32, v uint64) bool {
	if uint64(rva)+8 > uint64(len(pe.mem)) {
		return false
	}
	binary.LittleEndian.PutUint64(pe.mem[rva:], v)
	return true
}

func (pe *PEFile) readCStringRVA(rva uint32, maxLen int) (string, bool) {
	if int(rva) >= len(pe.mem) {
		return "", false
	}
	lim := len(pe.mem) - int(rva)
	if maxLen > 0 && lim > maxLen {
		lim = maxLen
	}
	end := bytes.IndexByte(pe.mem[rva:int(rva)+lim], 0)
	if end < 0 {
		return "", false
	}
	return string(pe.mem[rva : int(rva)+end]), true
}

func rvaToRawOffset(pe *PEFile, rva uint32) (uint32, error) {
	if rva < pe.sizeOfHeaders {
		if int(rva) >= len(pe.data) {
			return 0, fmt.Errorf("header RVA 0x%X is out of file bounds", rva)
		}
		return rva, nil
	}

	for _, s := range pe.sections {
		span := s.VirtualSize
		if s.SizeOfRawData > span {
			span = s.SizeOfRawData
		}
		if rva < s.VirtualAddress || rva >= s.VirtualAddress+span {
			continue
		}
		if s.PointerToRawData == 0 {
			return 0, fmt.Errorf("RVA 0x%X is in section %q which has no raw data", rva, s.Name)
		}
		offsetInSection := rva - s.VirtualAddress
		if offsetInSection >= s.SizeOfRawData {
			return 0, fmt.Errorf("RVA 0x%X is in the virtual-only (BSS) part of section %q", rva, s.Name)
		}
		rawOffset := s.PointerToRawData + offsetInSection
		if int(rawOffset) >= len(pe.data) {
			return 0, fmt.Errorf("computed raw offset 0x%X for RVA 0x%X is out of file bounds", rawOffset, rva)
		}
		return rawOffset, nil
	}

	return 0, fmt.Errorf("RVA 0x%X was not found in any section", rva)
}

func (pe *PEFile) parseImports() []ImportEntry {
	impDirRVA := pe.dataDirectories[dirImport].VirtualAddress
	if impDirRVA == 0 || int(impDirRVA)+20 > len(pe.mem) {
		return nil
	}

	ptrSz := uint32(pe.ptrSize())
	var out []ImportEntry

	for descIdx := uint32(0); descIdx < 2048; descIdx++ {
		off := impDirRVA + descIdx*20
		if uint64(off)+20 > uint64(len(pe.mem)) {
			break
		}
		oft, _ := pe.readU32RVA(off)
		nameRVA, _ := pe.readU32RVA(off + 12)
		ft, _ := pe.readU32RVA(off + 16)
		if oft == 0 && nameRVA == 0 && ft == 0 {
			break
		}
		if nameRVA == 0 {
			continue
		}
		dllName, ok := pe.readCStringRVA(nameRVA, 260)
		if !ok || dllName == "" {
			continue
		}

		// Use OriginalFirstThunk (INT) if valid, otherwise fall back to FirstThunk (IAT).
		lookupRVA := oft
		if lookupRVA == 0 || int(lookupRVA) >= len(pe.mem) {
			lookupRVA = ft
		}
		if lookupRVA == 0 {
			continue
		}

		for i := uint32(0); i < 8192; i++ {
			entryRVA := lookupRVA + i*ptrSz
			var val uint64
			var okRead bool
			if pe.is64 {
				val, okRead = pe.readU64RVA(entryRVA)
			} else {
				var v32 uint32
				v32, okRead = pe.readU32RVA(entryRVA)
				val = uint64(v32)
			}
			if !okRead || val == 0 {
				break
			}

			var iatSlot uint32
			if ft != 0 {
				iatSlot = ft + i*ptrSz
			}
			var intSlot uint32
			if oft != 0 {
				intSlot = oft + i*ptrSz
			}

			entry := ImportEntry{
				LibraryName: dllName,
				IATRVA:      iatSlot,
				INTRVA:      intSlot,
			}

			var isOrd bool
			if pe.is64 {
				isOrd = (val & 0x8000000000000000) != 0
			} else {
				isOrd = (val & 0x80000000) != 0
			}

			if isOrd {
				entry.ByOrdinal = true
				entry.Ordinal = uint16(val & 0xFFFF)
			} else {
				hnRVA := uint32(val)
				hint, okH := pe.readU16RVA(hnRVA)
				fnName, okN := pe.readCStringRVA(hnRVA+2, 512)
				if !okH || !okN {
					continue
				}
				entry.Hint = hint
				entry.FuncName = fnName
			}

			out = append(out, entry)
		}
	}

	return out
}

func (pe *PEFile) nextSectionRVA() uint32 {
	next := alignUp(pe.sizeOfHeaders, pe.sectionAlign)
	if next == 0 {
		next = pe.sectionAlign
	}
	for _, s := range pe.sections {
		span := s.VirtualSize
		if s.SizeOfRawData > span {
			span = s.SizeOfRawData
		}
		if span == 0 {
			span = pe.sectionAlign
		}
		if end := alignUp(s.VirtualAddress+span, pe.sectionAlign); end > next {
			next = end
		}
	}
	if pe.sizeOfImage > next {
		next = alignUp(pe.sizeOfImage, pe.sectionAlign)
	}
	return next
}

func (pe *PEFile) appendSection(name string, payload []byte, chars uint32) (uint32, int) {
	rva := pe.nextSectionRVA()
	vsize := uint32(len(payload))
	if vsize == 0 {
		vsize = pe.sectionAlign
	}
	newEnd := alignUp(rva+vsize, pe.sectionAlign)
	if int(newEnd) > len(pe.mem) {
		grown := make([]byte, newEnd)
		copy(grown, pe.mem)
		pe.mem = grown
	}
	if len(payload) > 0 {
		copy(pe.mem[rva:], payload)
	}
	pe.sizeOfImage = newEnd

	sec := SectionInfo{
		Name:            name,
		VirtualSize:     uint32(len(payload)),
		VirtualAddress:  rva,
		SizeOfRawData:   alignUp(uint32(len(payload)), pe.fileAlign),
		Characteristics: chars,
	}
	pe.sections = append(pe.sections, sec)
	return rva, len(pe.sections) - 1
}

type rebuildConfig struct {
	dropSections           []int
	extraRelocs            []RelocEntry
	clearDynamicBaseIfLost bool
}

// rebuildPE serializes the in-memory PE back into a clean on-disk PE file,
// repacking sections to FileAlign, optionally dropping VMP sections, merging
// base relocations, and clearing stale header fields/directories.
func (pe *PEFile) rebuildPE(cfg rebuildConfig) ([]byte, error) {
	if pe == nil || len(pe.mem) == 0 {
		return nil, fmt.Errorf("cannot rebuild empty PE image")
	}

	secAlign := pe.sectionAlign
	if secAlign == 0 {
		secAlign = 0x1000
	}
	fileAlign := pe.fileAlign
	if fileAlign == 0 {
		fileAlign = 0x200
	}

	dropSet := make(map[int]bool, len(cfg.dropSections))
	for _, idx := range cfg.dropSections {
		if idx >= 0 && idx < len(pe.sections) {
			dropSet[idx] = true
		}
	}

	relocDir := pe.dataDirectories[dirBaseReloc]
	relocSecIdx := -1
	if relocDir.VirtualAddress != 0 && relocDir.Size >= 8 {
		relocSecIdx = pe.sectionIndexAtRVA(relocDir.VirtualAddress)
	}

	var oldRelocs []RelocEntry
	if relocDir.VirtualAddress != 0 && relocDir.Size >= 8 && (relocSecIdx < 0 || !dropSet[relocSecIdx]) {
		oldRelocs = parseBaseRelocs(pe, relocDir.VirtualAddress, relocDir.Size)
	}

	type diskSec struct {
		hdr     SectionInfo
		data    []byte
		isReloc bool
	}

	var kept []diskSec
	for i, s := range pe.sections {
		if dropSet[i] {
			continue
		}

		vsize := s.VirtualSize
		if vsize == 0 {
			vsize = s.SizeOfRawData
		}
		var body []byte
		if vsize > 0 && int(s.VirtualAddress) < len(pe.mem) {
			avail := len(pe.mem) - int(s.VirtualAddress)
			n := int(vsize)
			if n > avail {
				n = avail
			}
			slice := pe.mem[s.VirtualAddress : int(s.VirtualAddress)+n]
			pureBSS := (s.Characteristics&(sectionCntUninitData|sectionCntCode|sectionCntInitData)) == sectionCntUninitData &&
				s.SizeOfRawData == 0
			if !pureBSS || bytesNonZero(slice) {
				body = make([]byte, n)
				copy(body, slice)
			}
		}

		isRel := i == relocSecIdx || (relocSecIdx < 0 && strings.EqualFold(s.Name, ".reloc"))
		kept = append(kept, diskSec{
			hdr:     s,
			data:    body,
			isReloc: isRel,
		})
	}

	rvaInKept := func(rva uint32) bool {
		for _, k := range kept {
			span := k.hdr.VirtualSize
			if uint32(len(k.data)) > span {
				span = uint32(len(k.data))
			}
			if span == 0 {
				continue
			}
			end := alignUp(k.hdr.VirtualAddress+span, secAlign)
			if rva >= k.hdr.VirtualAddress && rva < end {
				return true
			}
		}
		return false
	}

	dirs := pe.dataDirectories
	dirs[dirBoundImp] = DataDirectory{}
	dirs[dirSecurity] = DataDirectory{}
	for d := 0; d < 16; d++ {
		if d == dirBoundImp || d == dirSecurity || d == dirBaseReloc {
			continue
		}
		if dirs[d].VirtualAddress != 0 && !rvaInKept(dirs[d].VirtualAddress) {
			dirs[d] = DataDirectory{}
		}
	}

	var survivingRelocs []RelocEntry
	for _, r := range oldRelocs {
		if len(dropSet) == 0 || rvaInKept(r.RVA) {
			survivingRelocs = append(survivingRelocs, r)
		}
	}

	if len(cfg.extraRelocs) > 0 || (len(oldRelocs) > 0 && len(dropSet) > 0) {
		var merged []RelocEntry
		// Avoid creating a partial .reloc when original fixups were stripped, since
		// leaving DYNAMIC_BASE on with only newly patched sites breaks ASLR on x86.
		if len(survivingRelocs) == 0 && cfg.clearDynamicBaseIfLost {
			merged = nil
		} else {
			merged = append(merged, survivingRelocs...)
			for _, r := range cfg.extraRelocs {
				if r.Type != 0 {
					merged = append(merged, r)
				}
			}
		}

		if len(merged) == 0 {
			dirs[dirBaseReloc] = DataDirectory{}
		} else {
			blob := encodeBaseRelocs(merged)
			written := false
			for i := range kept {
				if !kept[i].isReloc {
					continue
				}
				fits := true
				if i+1 < len(kept) {
					needEnd := alignUp(kept[i].hdr.VirtualAddress+uint32(len(blob)), secAlign)
					if needEnd > kept[i+1].hdr.VirtualAddress {
						fits = false
					}
				}
				if fits {
					kept[i].data = blob
					kept[i].hdr.VirtualSize = uint32(len(blob))
					kept[i].hdr.Characteristics = sectionCntInitData | sectionMemRead | sectionMemDiscardable
					dirs[dirBaseReloc] = DataDirectory{
						VirtualAddress: kept[i].hdr.VirtualAddress,
						Size:           uint32(len(blob)),
					}
					written = true
					break
				}
			}
			if !written {
				nextVA := secAlign
				for _, k := range kept {
					span := k.hdr.VirtualSize
					if uint32(len(k.data)) > span {
						span = uint32(len(k.data))
					}
					if span == 0 {
						span = secAlign
					}
					if end := alignUp(k.hdr.VirtualAddress+span, secAlign); end > nextVA {
						nextVA = end
					}
				}
				kept = append(kept, diskSec{
					hdr: SectionInfo{
						Name:            ".reloc",
						VirtualSize:     uint32(len(blob)),
						VirtualAddress:  nextVA,
						Characteristics: sectionCntInitData | sectionMemRead | sectionMemDiscardable,
					},
					data:    blob,
					isReloc: true,
				})
				dirs[dirBaseReloc] = DataDirectory{
					VirtualAddress: nextVA,
					Size:           uint32(len(blob)),
				}
			}
		}
	} else if dirs[dirBaseReloc].VirtualAddress != 0 && !rvaInKept(dirs[dirBaseReloc].VirtualAddress) {
		dirs[dirBaseReloc] = DataDirectory{}
	}

	dllChars := pe.dllChars
	if cfg.clearDynamicBaseIfLost && (dirs[dirBaseReloc].VirtualAddress == 0 || dirs[dirBaseReloc].Size == 0) {
		dllChars &^= dllCharDynamicBase
	}

	minHdr := uint32(pe.sectionsOffset + len(kept)*40)
	hdrSize := alignUp(minHdr, fileAlign)
	if pe.sizeOfHeaders > hdrSize {
		if len(kept) == 0 || pe.sizeOfHeaders <= kept[0].hdr.VirtualAddress {
			hdrSize = alignUp(pe.sizeOfHeaders, fileAlign)
		}
	}
	if len(kept) > 0 && hdrSize > kept[0].hdr.VirtualAddress {
		return nil, fmt.Errorf("rebuilt headers (0x%X) overlap first section (0x%X)", hdrSize, kept[0].hdr.VirtualAddress)
	}

	rawCursor := hdrSize
	imgEnd := alignUp(hdrSize, secAlign)
	for i := range kept {
		k := &kept[i]
		if len(k.data) == 0 {
			k.hdr.PointerToRawData = 0
			k.hdr.SizeOfRawData = 0
		} else {
			rsz := alignUp(uint32(len(k.data)), fileAlign)
			k.hdr.PointerToRawData = rawCursor
			k.hdr.SizeOfRawData = rsz
			rawCursor += rsz
		}
		if k.hdr.VirtualSize == 0 && k.hdr.SizeOfRawData > 0 {
			k.hdr.VirtualSize = k.hdr.SizeOfRawData
		}
		span := k.hdr.VirtualSize
		if k.hdr.SizeOfRawData > span {
			span = k.hdr.SizeOfRawData
		}
		if span == 0 {
			span = secAlign
		}
		if end := alignUp(k.hdr.VirtualAddress+span, secAlign); end > imgEnd {
			imgEnd = end
		}
	}

	out := make([]byte, rawCursor)
	hdrCopy := pe.sectionsOffset
	if hdrCopy > len(pe.mem) {
		hdrCopy = len(pe.mem)
	}
	copy(out[:hdrCopy], pe.mem[:hdrCopy])

	fhOff := pe.ntHeadersOffset + 4
	binary.LittleEndian.PutUint16(out[fhOff+2:fhOff+4], uint16(len(kept)))
	// Clear COFF symbol table pointers since file offsets changed.
	if binary.LittleEndian.Uint32(out[fhOff+8:fhOff+12]) != 0 {
		binary.LittleEndian.PutUint32(out[fhOff+8:fhOff+12], 0)
		binary.LittleEndian.PutUint32(out[fhOff+12:fhOff+16], 0)
	}

	oh := pe.optHeaderOffset
	binary.LittleEndian.PutUint32(out[oh+16:oh+20], pe.entryPointRVA)
	if pe.is64 {
		binary.LittleEndian.PutUint64(out[oh+24:oh+32], pe.imageBase)
	} else {
		binary.LittleEndian.PutUint32(out[oh+28:oh+32], uint32(pe.imageBase))
	}
	binary.LittleEndian.PutUint32(out[oh+32:oh+36], secAlign)
	binary.LittleEndian.PutUint32(out[oh+36:oh+40], fileAlign)
	binary.LittleEndian.PutUint32(out[oh+56:oh+60], imgEnd)
	binary.LittleEndian.PutUint32(out[oh+60:oh+64], hdrSize)
	binary.LittleEndian.PutUint32(out[oh+64:oh+68], 0) // CheckSum
	binary.LittleEndian.PutUint16(out[oh+68:oh+70], pe.subsystem)
	binary.LittleEndian.PutUint16(out[oh+70:oh+72], dllChars)

	ddOff := oh + 96
	if pe.is64 {
		ddOff = oh + 112
	}
	numDD := binary.LittleEndian.Uint32(out[ddOff-4 : ddOff])
	if numDD > 16 {
		numDD = 16
	}
	for i := uint32(0); i < numDD; i++ {
		off := ddOff + int(i)*8
		if off+8 > oh+int(pe.optHeaderSize) {
			break
		}
		binary.LittleEndian.PutUint32(out[off:off+4], dirs[i].VirtualAddress)
		binary.LittleEndian.PutUint32(out[off+4:off+8], dirs[i].Size)
	}

	for i, k := range kept {
		sOff := pe.sectionsOffset + i*40
		clear(out[sOff : sOff+40])
		name := k.hdr.Name
		if len(name) > 8 {
			name = name[:8]
		}
		copy(out[sOff:sOff+8], name)
		binary.LittleEndian.PutUint32(out[sOff+8:sOff+12], k.hdr.VirtualSize)
		binary.LittleEndian.PutUint32(out[sOff+12:sOff+16], k.hdr.VirtualAddress)
		binary.LittleEndian.PutUint32(out[sOff+16:sOff+20], k.hdr.SizeOfRawData)
		binary.LittleEndian.PutUint32(out[sOff+20:sOff+24], k.hdr.PointerToRawData)
		binary.LittleEndian.PutUint32(out[sOff+36:sOff+40], k.hdr.Characteristics)
		if len(k.data) > 0 && k.hdr.PointerToRawData != 0 {
			copy(out[k.hdr.PointerToRawData:], k.data)
		}
	}

	return out, nil
}

func bytesNonZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return true
		}
	}
	return false
}

func parseBaseRelocs(pe *PEFile, dirRVA, dirSize uint32) []RelocEntry {
	if dirRVA == 0 || dirSize < 8 || int(dirRVA) >= len(pe.mem) {
		return nil
	}
	if uint64(dirRVA)+uint64(dirSize) > uint64(len(pe.mem)) {
		dirSize = uint32(len(pe.mem)) - dirRVA
	}

	var out []RelocEntry
	for pos := uint32(0); pos+8 <= dirSize; {
		pageRVA, ok1 := pe.readU32RVA(dirRVA + pos)
		blkSz, ok2 := pe.readU32RVA(dirRVA + pos + 4)
		if !ok1 || !ok2 || blkSz < 8 || pos+blkSz > dirSize {
			break
		}
		cnt := (blkSz - 8) / 2
		for i := uint32(0); i < cnt; i++ {
			w, ok := pe.readU16RVA(dirRVA + pos + 8 + i*2)
			if !ok {
				break
			}
			t := uint8(w >> 12)
			if t == 0 {
				continue
			}
			out = append(out, RelocEntry{
				RVA:  pageRVA + uint32(w&0xFFF),
				Type: t,
			})
		}
		pos += blkSz
	}
	return out
}

func encodeBaseRelocs(list []RelocEntry) []byte {
	if len(list) == 0 {
		return nil
	}
	type pair struct {
		rva uint32
		t   uint8
	}
	seen := make(map[pair]struct{}, len(list))
	uniq := make([]RelocEntry, 0, len(list))
	for _, r := range list {
		if r.Type == 0 {
			continue
		}
		p := pair{r.RVA, r.Type}
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		uniq = append(uniq, r)
	}
	if len(uniq) == 0 {
		return nil
	}

	sort.Slice(uniq, func(i, j int) bool {
		if uniq[i].RVA != uniq[j].RVA {
			return uniq[i].RVA < uniq[j].RVA
		}
		return uniq[i].Type < uniq[j].Type
	})

	var buf []byte
	for i := 0; i < len(uniq); {
		page := uniq[i].RVA &^ 0xFFF
		j := i + 1
		for j < len(uniq) && (uniq[j].RVA&^0xFFF) == page {
			j++
		}
		n := j - i
		padded := n
		if padded&1 != 0 {
			padded++
		}
		blkSz := uint32(8 + padded*2)
		off := len(buf)
		buf = append(buf, make([]byte, blkSz)...)
		binary.LittleEndian.PutUint32(buf[off:], page)
		binary.LittleEndian.PutUint32(buf[off+4:], blkSz)
		for k := 0; k < n; k++ {
			word := (uint16(uniq[i+k].Type) << 12) | uint16(uniq[i+k].RVA&0xFFF)
			binary.LittleEndian.PutUint16(buf[off+8+k*2:], word)
		}
		i = j
	}
	return buf
}
