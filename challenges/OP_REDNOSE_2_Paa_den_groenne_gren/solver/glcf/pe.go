package main

import (
	"encoding/binary"
	"fmt"
)

type section struct {
	name    string
	vsize   uint32
	vaddr   uint32
	rawsize uint32
	rawptr  uint32
}

func (s section) contains(rva uint32) bool {
	size := s.vsize
	if size == 0 {
		size = s.rawsize
	}
	return rva >= s.vaddr && rva < s.vaddr+size
}

// readPE takes the GLCF resource blob and the 16-byte AES key out of a PE file.
// keyRVA is the relative virtual address of the key, not its file offset.
func readPE(data []byte, keyRVA uint32) (blob, key []byte, err error) {
	if len(data) < 0x40 {
		return nil, nil, fmt.Errorf("file too small for a PE header")
	}
	peOff := binary.LittleEndian.Uint32(data[0x3c:])
	if int(peOff)+24 > len(data) {
		return nil, nil, fmt.Errorf("bad PE header offset %#x", peOff)
	}
	numSec := binary.LittleEndian.Uint16(data[peOff+6:])
	optSize := binary.LittleEndian.Uint16(data[peOff+20:])
	// PE32+ optional header: data directories start at +112.
	dataDirOff := peOff + 24 + 112
	rsrcRVA := binary.LittleEndian.Uint32(data[dataDirOff+2*8:])

	secOff := peOff + 24 + uint32(optSize)
	var sections []section
	for i := uint16(0); i < numSec; i++ {
		o := secOff + uint32(i)*40
		if int(o)+40 > len(data) {
			return nil, nil, fmt.Errorf("section table runs past the file end")
		}
		var name [8]byte
		copy(name[:], data[o:o+8])
		sections = append(sections, section{
			name:    string(trimZeros(name[:])),
			vsize:   binary.LittleEndian.Uint32(data[o+8:]),
			vaddr:   binary.LittleEndian.Uint32(data[o+12:]),
			rawsize: binary.LittleEndian.Uint32(data[o+16:]),
			rawptr:  binary.LittleEndian.Uint32(data[o+20:]),
		})
	}

	toOffset := func(rva uint32) (uint32, error) {
		for _, s := range sections {
			if s.contains(rva) {
				return s.rawptr + (rva - s.vaddr), nil
			}
		}
		return 0, fmt.Errorf("rva %#x outside sections", rva)
	}

	rsrcOff, err := toOffset(rsrcRVA)
	if err != nil {
		return nil, nil, err
	}
	// Resource tree: type 10 (RCDATA) -> name 101 -> first language.
	blobRVA, blobSize, err := findResource(data, rsrcOff, 10, 101)
	if err != nil {
		return nil, nil, err
	}
	blobOff, err := toOffset(blobRVA)
	if err != nil {
		return nil, nil, err
	}
	if int(blobOff)+int(blobSize) > len(data) {
		return nil, nil, fmt.Errorf("resource runs past the file end")
	}
	blob = data[blobOff : blobOff+blobSize]

	keyOff, err := toOffset(keyRVA)
	if err != nil {
		return nil, nil, err
	}
	if int(keyOff)+16 > len(data) {
		return nil, nil, fmt.Errorf("key runs past the file end")
	}
	return blob, data[keyOff : keyOff+16], nil
}

// dirEntry is one entry of a resource directory table.
type dirEntry struct {
	name  uint32
	union uint32
}

// findResource walks type -> name -> language in the PE resource tree and
// returns the RVA and size of the first matching data entry.
func findResource(data []byte, rsrcOff uint32, wantType, wantName uint32) (rva, size uint32, err error) {
	table := func(off uint32) ([]dirEntry, error) {
		if int(off)+16 > len(data) {
			return nil, fmt.Errorf("resource directory past file end")
		}
		named := binary.LittleEndian.Uint16(data[off+12:])
		idented := binary.LittleEndian.Uint16(data[off+14:])
		count := int(named) + int(idented)
		entries := make([]dirEntry, 0, count)
		for i := 0; i < count; i++ {
			o := off + 16 + uint32(i)*8
			if int(o)+8 > len(data) {
				return nil, fmt.Errorf("resource entry past file end")
			}
			entries = append(entries, dirEntry{
				name:  binary.LittleEndian.Uint32(data[o:]),
				union: binary.LittleEndian.Uint32(data[o+4:]),
			})
		}
		return entries, nil
	}

	types, err := table(rsrcOff)
	if err != nil {
		return 0, 0, err
	}
	var typeOff uint32
	for _, e := range types {
		if e.name == wantType {
			typeOff = e.union & 0x7fffffff
			break
		}
	}
	if typeOff == 0 {
		return 0, 0, fmt.Errorf("resource type %d not found", wantType)
	}

	names, err := table(rsrcOff + typeOff)
	if err != nil {
		return 0, 0, err
	}
	var nameOff uint32
	for _, e := range names {
		if e.name == wantName {
			nameOff = e.union & 0x7fffffff
			break
		}
	}
	if nameOff == 0 {
		return 0, 0, fmt.Errorf("resource name %d not found", wantName)
	}

	langs, err := table(rsrcOff + nameOff)
	if err != nil {
		return 0, 0, err
	}
	if len(langs) == 0 {
		return 0, 0, fmt.Errorf("resource name %d has no language", wantName)
	}
	// A data entry: the union is an RVA to IMAGE_RESOURCE_DATA_ENTRY.
	dataOff, err := toOffsetAt(data, langs[0].union&0x7fffffff)
	if err != nil {
		return 0, 0, err
	}
	rva = binary.LittleEndian.Uint32(data[dataOff:])
	size = binary.LittleEndian.Uint32(data[dataOff+4:])
	if rva == 0 || size == 0 {
		return 0, 0, fmt.Errorf("empty resource entry")
	}
	return rva, size, nil
}

// toOffsetAt resolves an RVA through the .rsrc section, which is the only one
// the resource tree points into. It reuses the caller's section mapping by
// resolving against the whole file: rsrc is contiguous, so a plain lookup of
// the directory RVA against the sections works.
func toOffsetAt(data []byte, rva uint32) (uint32, error) {
	peOff := binary.LittleEndian.Uint32(data[0x3c:])
	numSec := binary.LittleEndian.Uint16(data[peOff+6:])
	optSize := binary.LittleEndian.Uint16(data[peOff+20:])
	secOff := peOff + 24 + uint32(optSize)
	for i := uint16(0); i < numSec; i++ {
		o := secOff + uint32(i)*40
		vaddr := binary.LittleEndian.Uint32(data[o+12:])
		vsize := binary.LittleEndian.Uint32(data[o+8:])
		rawptr := binary.LittleEndian.Uint32(data[o+20:])
		if vsize == 0 {
			vsize = binary.LittleEndian.Uint32(data[o+16:])
		}
		if rva >= vaddr && rva < vaddr+vsize {
			return rawptr + (rva - vaddr), nil
		}
	}
	return 0, fmt.Errorf("rva %#x outside sections", rva)
}
