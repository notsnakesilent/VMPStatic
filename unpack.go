package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"math/bits"

	"github.com/ulikunitz/xz/lzma"
)

const (
	lzmaPropsSize = 5
	lzmaProbeSize = 512
)

// VMP 3.9/3.10+ omits explicit LZMA properties and uses stock lc=3, lp=0, pb=2 with a 64MB dict.
var defaultLZMAProps = []byte{0x5D, 0x00, 0x00, 0x00, 0x04}

type packerEntry struct {
	src uint32
	dst uint32
}

type unpackResult struct {
	pe           *PEFile
	layout       SectionLayout
	method       string
	oep          uint32
	oepRecovered bool
	directSlots  map[uint32]ResolvedAPI
	stubToAPI    map[uint64]ResolvedAPI
	writtenSlots map[uint32]uint64
	unpackedSecs map[int]bool
	emuNote      string
}

func unpackPE(srcPE *PEFile, layout SectionLayout, vmp VMPResult, forceEmulate, verbose bool) (*unpackResult, error) {
	pe := srcPE.clone()
	res := &unpackResult{
		pe:           pe,
		layout:       layout,
		method:       "none",
		oep:          pe.entryPointRVA,
		directSlots:  make(map[uint32]ResolvedAPI),
		stubToAPI:    make(map[uint64]ResolvedAPI),
		writtenSlots: make(map[uint32]uint64),
		unpackedSecs: make(map[int]bool),
	}

	epSec := pe.getEntryPointSection()
	epInVMP := epSec >= 0 && layout.isVMP(epSec)

	if !layout.HasPacker && !epInVMP {
		res.oepRecovered = true
		return res, nil
	}

	if layout.HasPacker && !forceEmulate {
		if ok, method, staticOEP, unpackedSet := tryStaticPackerUnpack(pe, layout, verbose); ok {
			res.method = method
			if staticOEP != 0 {
				res.oep = staticOEP
				res.oepRecovered = true
				pe.entryPointRVA = staticOEP
			}
			for idx := range unpackedSet {
				res.unpackedSecs[idx] = true
			}
			fixUnpackedSectionHeaders(pe, res.unpackedSecs, res.oep)
			res.layout = refineLayoutAfterUnpack(pe, layout)
			return res, nil
		}
	}

	loader, err := newWinLoader(pe, layout, verbose)
	if err != nil {
		return nil, fmt.Errorf("init unicorn loader: %w", err)
	}
	defer loader.close()

	runErr := loader.runToOEP(10_000_000_000)

	// Keep partial slot/API data even if anti-tamper aborts after unpacking.
	for k, v := range loader.stubToAPI {
		res.stubToAPI[k] = v
	}
	for k, v := range loader.writtenSlots {
		res.writtenSlots[k] = v
		if api, ok := loader.stubToAPI[v]; ok {
			res.directSlots[k] = api
		}
	}
	for k, v := range loader.unpackedSecs {
		if v {
			res.unpackedSecs[k] = true
		}
	}

	if runErr == nil && loader.reachedOEP {
		res.method = "unicorn"
		res.oep = loader.oep
		res.oepRecovered = true
		pe.entryPointRVA = loader.oep
		fixUnpackedSectionHeaders(pe, res.unpackedSecs, res.oep)
		res.layout = refineLayoutAfterUnpack(pe, layout)
		return res, nil
	}

	if len(res.unpackedSecs) > 0 {
		fixUnpackedSectionHeaders(pe, res.unpackedSecs, 0)
		crtOEP := findCRTEntryFallback(pe, layout)
		res.method = "unicorn-partial"
		if crtOEP != 0 {
			res.oep = crtOEP
			res.oepRecovered = true
			pe.entryPointRVA = crtOEP
		}
		fixUnpackedSectionHeaders(pe, res.unpackedSecs, res.oep)
		res.layout = refineLayoutAfterUnpack(pe, layout)
		if runErr != nil {
			res.emuNote = runErr.Error()
		}
		return res, nil
	}

	if runErr != nil {
		return nil, runErr
	}
	return nil, fmt.Errorf("failed to reach OEP")
}

func packedSectionsList(pe *PEFile) []SectionInfo {
	var out []SectionInfo
	for _, s := range pe.sections {
		if s.SizeOfRawData == 0 && s.PointerToRawData == 0 && (s.Characteristics&sectionCntUninitData) == 0 {
			out = append(out, s)
		}
	}
	return out
}

func tryStaticPackerUnpack(pe *PEFile, layout SectionLayout, verbose bool) (bool, string, uint32, map[int]bool) {
	dests := packedSectionsList(pe)
	if len(dests) == 0 {
		return false, "", 0, nil
	}

	var entries []packerEntry
	var props []byte
	var method string

	if piBase, legacyProps, ok := findPackerInfoLegacy(pe, dests); ok {
		for i := range dests {
			off := piBase + i*8
			if off+8 > len(pe.data) {
				return false, "", 0, nil
			}
			entries = append(entries, packerEntry{
				src: binary.LittleEndian.Uint32(pe.data[off:]),
				dst: binary.LittleEndian.Uint32(pe.data[off+4:]),
			})
		}
		props = legacyProps
		method = "static-lzma"
	} else if _, v39Entries, ok := findPackerInfoV39(pe, dests); ok {
		entries = v39Entries
		props = defaultLZMAProps
		method = "static-lzma-rol7"
	} else {
		return false, "", 0, nil
	}

	unpackedSet := make(map[int]bool, len(entries))
	decompressedCount := 0
	for i, e := range entries {
		compRawOff, err := rvaToRawOffset(pe, e.src)
		if err != nil || int(e.dst) >= len(pe.mem) {
			return false, "", 0, nil
		}
		limit := len(pe.mem) - int(e.dst)
		if sidx := pe.sectionIndexAtRVA(e.dst); sidx >= 0 {
			if span := int(pe.sectionMappedSpan(pe.sections[sidx])); span > 0 && span < limit {
				limit = span
			}
		}
		out, err := decompressLZMA(props, pe.data[compRawOff:], limit)
		if err != nil || len(out) == 0 {
			return false, "", 0, nil
		}
		pe.writeMemBytes(e.dst, out)
		if sidx := pe.sectionIndexAtRVA(e.dst); sidx >= 0 {
			unpackedSet[sidx] = true
		}
		decompressedCount++
		if verbose {
			fmt.Printf("  [static] block %d: SrcRVA=0x%08X DstRVA=0x%08X (%d bytes)\n", i, e.src, e.dst, len(out))
		}
	}
	if decompressedCount == 0 {
		return false, "", 0, nil
	}

	oep := findCRTEntryFallback(pe, layout)
	return true, method, oep, unpackedSet
}

func findPackerInfoLegacy(pe *PEFile, dests []SectionInfo) (int, []byte, bool) {
	var rvaPattern []byte
	for _, s := range dests {
		rvaPattern = append(rvaPattern, 0xFF, 0xFF, 0xFF, 0xFF)
		var vaBytes [4]byte
		binary.LittleEndian.PutUint32(vaBytes[:], s.VirtualAddress)
		rvaPattern = append(rvaPattern, vaBytes[:]...)
	}

	matchIdx := findPattern(pe.data, rvaPattern)
	if matchIdx < 8 {
		return 0, nil, false
	}

	propsRVA := binary.LittleEndian.Uint32(pe.data[matchIdx-8:])
	propsRawOff, err := rvaToRawOffset(pe, propsRVA)
	if err != nil || int(propsRawOff)+lzmaPropsSize > len(pe.data) {
		return 0, nil, false
	}
	props := pe.data[propsRawOff : propsRawOff+lzmaPropsSize]
	src0 := binary.LittleEndian.Uint32(pe.data[matchIdx:])
	raw0, err := rvaToRawOffset(pe, src0)
	if err != nil || !probeLZMA(props, pe.data[raw0:]) {
		return 0, nil, false
	}
	return matchIdx, props, true
}

func findPackerInfoV39(pe *PEFile, dests []SectionInfo) (int, []packerEntry, bool) {
	data := pe.data
	n := len(dests)
	if n < 2 {
		return 0, nil, false
	}

	isDest := make(map[uint32]bool, n)
	for _, s := range dests {
		isDest[s.VirtualAddress] = true
	}

	blockOffset := func(entryOff int) (uint32, bool) {
		if entryOff+8 > len(data) {
			return 0, false
		}
		raw, err := rvaToRawOffset(pe, binary.LittleEndian.Uint32(data[entryOff:]))
		if err != nil || data[raw] != 0 {
			return 0, false
		}
		return raw, true
	}

	for i := 0; i+8*n <= len(data); i++ {
		plausible := true
		for k := 0; k < n && plausible; k++ {
			_, plausible = blockOffset(i + k*8)
		}
		if !plausible {
			continue
		}

		stored := binary.LittleEndian.Uint32(data[i+4:])
		for _, seed := range dests {
			key := stored ^ seed.VirtualAddress

			entries := make([]packerEntry, 0, n)
			seen := make(map[uint32]bool, n)
			for k := 0; k < n; k++ {
				dst := binary.LittleEndian.Uint32(data[i+k*8+4:]) ^ bits.RotateLeft32(key, 7*k)
				if !isDest[dst] || seen[dst] {
					break
				}
				seen[dst] = true
				entries = append(entries, packerEntry{
					src: binary.LittleEndian.Uint32(data[i+k*8:]),
					dst: dst,
				})
			}
			if len(entries) != n {
				continue
			}

			decodes := true
			for k := 0; k < n && decodes; k++ {
				raw, _ := blockOffset(i + k*8)
				decodes = probeLZMA(defaultLZMAProps, data[raw:])
			}
			if decodes {
				return i, entries, true
			}
		}
	}

	return 0, nil, false
}

func newLZMAReader(props, compressed []byte) (io.Reader, error) {
	if len(props) != lzmaPropsSize {
		return nil, fmt.Errorf("LZMA props must be %d bytes, got %d", lzmaPropsSize, len(props))
	}
	var hdr [13]byte
	copy(hdr[:5], props)
	binary.LittleEndian.PutUint64(hdr[5:], 0xFFFFFFFFFFFFFFFF)
	return lzma.NewReader(io.MultiReader(bytes.NewReader(hdr[:]), bytes.NewReader(compressed)))
}

func probeLZMA(props, compressed []byte) bool {
	r, err := newLZMAReader(props, compressed)
	if err != nil {
		return false
	}
	n, err := io.ReadFull(r, make([]byte, lzmaProbeSize))
	if err == io.EOF || err == io.ErrUnexpectedEOF {
		return n > 0
	}
	return err == nil
}

func decompressLZMA(props, compressed []byte, limit int) ([]byte, error) {
	r, err := newLZMAReader(props, compressed)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(io.LimitReader(r, int64(limit)))
}

func fixUnpackedSectionHeaders(pe *PEFile, unpackedSecs map[int]bool, oep uint32) {
	oepSec := -1
	if oep != 0 {
		oepSec = pe.sectionIndexAtRVA(oep)
	}
	for i := range pe.sections {
		if !unpackedSecs[i] && i != oepSec {
			continue
		}
		s := &pe.sections[i]
		s.Characteristics |= sectionMemRead
		s.Characteristics &^= sectionCntUninitData
		if i == oepSec || (s.Characteristics&sectionMemExecute) != 0 {
			s.Characteristics |= sectionCntCode | sectionMemExecute
		} else {
			s.Characteristics |= sectionCntInitData
		}
		if s.VirtualSize == 0 && s.SizeOfRawData > 0 {
			s.VirtualSize = s.SizeOfRawData
		}
	}
}

func refineLayoutAfterUnpack(pe *PEFile, old SectionLayout) SectionLayout {
	return old
}

func findCRTEntryFallback(pe *PEFile, layout SectionLayout) uint32 {
	for _, idx := range layout.OrigIndices {
		s := pe.sections[idx]
		if (s.Characteristics&sectionMemExecute) == 0 && idx != 0 {
			continue
		}
		start := s.VirtualAddress
		end := start + pe.sectionMappedSpan(s)
		if end > uint32(len(pe.mem)) {
			end = uint32(len(pe.mem))
		}
		if pe.is64 {
			// MSVC x64 Release: sub rsp, 28h; call __security_init_cookie; add rsp, 28h; jmp __scrt_common_main_seh
			for rva := start; rva+18 <= end; rva++ {
				b := pe.mem[rva : rva+18]
				if b[0] == 0x48 && b[1] == 0x83 && b[2] == 0xEC && b[3] == 0x28 &&
					b[4] == 0xE8 &&
					b[9] == 0x48 && b[10] == 0x83 && b[11] == 0xC4 && b[12] == 0x28 &&
					b[13] == 0xE9 {
					return rva
				}
			}
			// MSVC x64 Debug: sub rsp, 28h; call __security_init_cookie; call __scrt_common_main_seh; add rsp, 28h; ret
			for rva := start; rva+19 <= end; rva++ {
				b := pe.mem[rva : rva+19]
				if b[0] == 0x48 && b[1] == 0x83 && b[2] == 0xEC && b[3] == 0x28 &&
					b[4] == 0xE8 && b[9] == 0xE8 &&
					b[14] == 0x48 && b[15] == 0x83 && b[16] == 0xC4 && b[17] == 0x28 &&
					b[18] == 0xC3 {
					return rva
				}
			}
		} else {
			for rva := start; rva+10 <= end; rva++ {
				b := pe.mem[rva : rva+10]
				if b[0] == 0xE8 && b[5] == 0xE9 {
					cRel := int32(binary.LittleEndian.Uint32(b[1:5]))
					jRel := int32(binary.LittleEndian.Uint32(b[6:10]))
					cTgt := uint32(int64(rva) + 5 + int64(cRel))
					jTgt := uint32(int64(rva) + 10 + int64(jRel))
					if pe.sectionIndexAtRVA(cTgt) == idx && pe.sectionIndexAtRVA(jTgt) == idx {
						return rva
					}
				}
			}
		}
	}
	return 0
}
