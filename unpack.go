package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"math/bits"
	"strings"

	"github.com/ulikunitz/xz/lzma"
)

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

type legacyPackChunk struct {
	srcOff   uint32
	dstRVA   uint32
	origSize uint32
	rol7     bool
}

func unpackPE(srcPE *PEFile, layout SectionLayout, vmp VMPResult, verbose bool) (*unpackResult, error) {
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

	if layout.HasPacker && !strings.HasPrefix(vmp.Version, "3.12") {
		if ok, method, staticOEP := tryLegacyStaticUnpack(pe, &layout, verbose); ok {
			res.method = method
			res.oep = staticOEP
			res.oepRecovered = staticOEP != 0
			for _, idx := range layout.OrigIndices {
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

	runErr := loader.runToOEP(2_500_000_000)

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
		if crtOEP := findCRTEntryFallback(pe, layout); crtOEP != 0 {
			res.method = "unicorn-partial"
			res.oep = crtOEP
			res.oepRecovered = true
			pe.entryPointRVA = crtOEP
			fixUnpackedSectionHeaders(pe, res.unpackedSecs, res.oep)
			res.layout = refineLayoutAfterUnpack(pe, layout)
			if runErr != nil {
				res.emuNote = runErr.Error()
			}
			return res, nil
		}
	}

	if runErr != nil {
		return nil, runErr
	}
	return nil, fmt.Errorf("failed to reach OEP")
}

func tryLegacyStaticUnpack(pe *PEFile, layout *SectionLayout, verbose bool) (bool, string, uint32) {
	if len(layout.VMPIndices) == 0 {
		return false, "", 0
	}

	var emptyOrig []int
	for _, idx := range layout.OrigIndices {
		s := pe.sections[idx]
		if s.SizeOfRawData == 0 && s.VirtualSize > 0 {
			emptyOrig = append(emptyOrig, idx)
		}
	}
	if len(emptyOrig) == 0 {
		return false, "", 0
	}

	chunks, usedRol7 := findLegacyPackerChunks(pe, layout, emptyOrig)
	if len(chunks) == 0 {
		return false, "", 0
	}

	decompressed := 0
	for _, ch := range chunks {
		rawStream := pe.data[ch.srcOff:]
		out, err := decompressVMPLZMA(rawStream, ch.origSize, ch.rol7)
		if err != nil || len(out) == 0 {
			continue
		}
		if len(out) > int(ch.origSize) {
			out = out[:ch.origSize]
		}
		pe.writeMemBytes(ch.dstRVA, out)
		decompressed++
		if verbose {
			fmt.Printf("  [legacy] unpacked %d bytes -> RVA 0x%x (rol7=%v)\n", len(out), ch.dstRVA, ch.rol7)
		}
	}
	if decompressed == 0 {
		return false, "", 0
	}

	oep := findCRTEntryFallback(pe, *layout)
	method := "legacy-lzma"
	if usedRol7 {
		method = "legacy-lzma-rol7"
	}
	return true, method, oep
}

func findLegacyPackerChunks(pe *PEFile, layout *SectionLayout, targetSecs []int) ([]legacyPackChunk, bool) {
	if len(pe.data) < 64 {
		return nil, false
	}

	targetMap := make(map[uint32]uint32, len(targetSecs))
	for _, idx := range targetSecs {
		s := pe.sections[idx]
		targetMap[s.VirtualAddress] = s.VirtualSize
	}

	for _, vidx := range layout.VMPIndices {
		vs := pe.sections[vidx]
		start := int(vs.PointerToRawData)
		end := start + int(vs.SizeOfRawData)
		if start <= 0 || end > len(pe.data) || end-start < 24 {
			continue
		}
		for off := start; off+12 <= end; off += 4 {
			src := binary.LittleEndian.Uint32(pe.data[off:])
			dst := binary.LittleEndian.Uint32(pe.data[off+4:])
			sz := binary.LittleEndian.Uint32(pe.data[off+8:])
			wantSz, ok := targetMap[dst]
			if !ok || src == 0 || src >= pe.sizeOfImage || sz == 0 || sz > wantSz*2 {
				continue
			}
			rawOff, err := rvaToRawOffset(pe, src)
			if err != nil || int(rawOff)+16 >= len(pe.data) {
				continue
			}
			rol7, valid := looksLikeVMPLZMAHeader(pe.data[rawOff:])
			if !valid {
				continue
			}
			var out []legacyPackChunk
			usedRol7 := rol7
			for cur := off; cur+12 <= end; cur += 12 {
				s2 := binary.LittleEndian.Uint32(pe.data[cur:])
				d2 := binary.LittleEndian.Uint32(pe.data[cur+4:])
				z2 := binary.LittleEndian.Uint32(pe.data[cur+8:])
				if s2 == 0 && d2 == 0 {
					break
				}
				if d2 >= pe.sizeOfImage || z2 == 0 || z2 > 64*1024*1024 {
					break
				}
				r2, err := rvaToRawOffset(pe, s2)
				if err != nil || int(r2)+16 >= len(pe.data) {
					break
				}
				isRol, okHdr := looksLikeVMPLZMAHeader(pe.data[r2:])
				if !okHdr {
					break
				}
				usedRol7 = usedRol7 || isRol
				out = append(out, legacyPackChunk{
					srcOff:   r2,
					dstRVA:   d2,
					origSize: z2,
					rol7:     isRol,
				})
			}
			if len(out) > 0 {
				return out, usedRol7
			}
		}
	}
	return nil, false
}

func looksLikeVMPLZMAHeader(b []byte) (rol7 bool, ok bool) {
	if len(b) < 6 {
		return false, false
	}
	if checkLZMA5(b[:5], false) {
		return false, true
	}
	if checkLZMA5(b[:5], true) {
		return true, true
	}
	return false, false
}

func checkLZMA5(b []byte, rol7 bool) bool {
	dec := func(x byte) byte {
		if rol7 {
			return bits.RotateLeft8(x, 1) // VMP 3.9+ rotates LZMA bytes left by 7
		}
		return x
	}
	props := dec(b[0])
	if props != 0x5D {
		return false
	}
	dictBytes := [4]byte{dec(b[1]), dec(b[2]), dec(b[3]), dec(b[4])}
	dict := binary.LittleEndian.Uint32(dictBytes[:])
	if dict < 4096 || dict > 64*1024*1024 {
		return false
	}
	return (dict & (dict - 1)) == 0
}

func decompressVMPLZMA(stream []byte, outSize uint32, rol7 bool) ([]byte, error) {
	if len(stream) < 8 {
		return nil, fmt.Errorf("lzma stream too short")
	}

	var decoded []byte
	if rol7 {
		limit := len(stream)
		if limit > int(outSize)+4096 {
			limit = int(outSize) + 4096
		}
		decoded = make([]byte, limit)
		for i := 0; i < limit; i++ {
			decoded[i] = bits.RotateLeft8(stream[i], 1)
		}
	} else {
		decoded = stream
	}

	var hdr [13]byte
	copy(hdr[:5], decoded[:5])
	binary.LittleEndian.PutUint64(hdr[5:], uint64(outSize))

	r := io.MultiReader(bytes.NewReader(hdr[:]), bytes.NewReader(decoded[5:]))
	lz, err := lzma.NewReader(r)
	if err != nil {
		return nil, err
	}
	buf := make([]byte, outSize)
	n, err := io.ReadFull(lz, buf)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		if n == 0 {
			return nil, err
		}
	}
	return buf[:n], nil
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
	ref := classifySections(pe)
	for _, idx := range old.VMPIndices {
		if idx >= 0 && idx < len(pe.sections) && !ref.isVMP(idx) {
			ref.VMPIndices = append(ref.VMPIndices, idx)
		}
	}
	vmpSet := make(map[int]bool, len(ref.VMPIndices))
	for _, i := range ref.VMPIndices {
		vmpSet[i] = true
	}
	filteredOrig := ref.OrigIndices[:0]
	for _, idx := range ref.OrigIndices {
		if !vmpSet[idx] {
			filteredOrig = append(filteredOrig, idx)
		}
	}
	ref.OrigIndices = filteredOrig
	ref.HasPacker = old.HasPacker
	ref.HasImportProt = old.HasImportProt
	return ref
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
			// MSVC x64: sub rsp, 28h; call __security_init_cookie; add rsp, 28h; jmp __scrt_common_main_seh
			for rva := start; rva+18 <= end; rva++ {
				b := pe.mem[rva : rva+18]
				if b[0] == 0x48 && b[1] == 0x83 && b[2] == 0xEC && b[3] == 0x28 &&
					b[4] == 0xE8 &&
					b[9] == 0x48 && b[10] == 0x83 && b[11] == 0xC4 && b[12] == 0x28 &&
					b[13] == 0xE9 {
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
