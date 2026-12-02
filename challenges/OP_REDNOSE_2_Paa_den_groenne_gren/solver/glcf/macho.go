package main

import (
	"bytes"
	"debug/macho"
	"fmt"
	"io"
)

// readMachO pulls the GLCF blob and the AES key out of the Mac build of the
// loader. The blob lives in its own __glcfg section; the key is the
// _BUILD_KEY symbol, which sits inside __const.
func readMachO(data []byte) (blob, key []byte, err error) {
	f, err := macho.NewFile(bytes.NewReader(data))
	if err != nil {
		return nil, nil, fmt.Errorf("macho: %w", err)
	}
	defer f.Close()

	blob, err = readSection(f, "__glcfg")
	if err != nil {
		return nil, nil, err
	}
	if f.Symtab == nil {
		return nil, nil, fmt.Errorf("no symbol table")
	}
	for _, s := range f.Symtab.Syms {
		if s.Name != "_BUILD_KEY" {
			continue
		}
		key, err = readAddress(f, data, s.Value, 16)
		if err != nil {
			return nil, nil, err
		}
		return blob, key, nil
	}
	return nil, nil, fmt.Errorf("_BUILD_KEY symbol not found")
}

// readSection returns the file bytes of a named section.
func readSection(f *macho.File, name string) ([]byte, error) {
	sec := f.Section(name)
	if sec == nil {
		return nil, fmt.Errorf("section %s not found", name)
	}
	b, err := io.ReadAll(sec.Open())
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", name, err)
	}
	return b, nil
}

// readAddress reads n bytes at a linked address through its section mapping.
func readAddress(f *macho.File, data []byte, addr uint64, n int) ([]byte, error) {
	for _, sec := range f.Sections {
		if addr < sec.Addr || addr+uint64(n) > sec.Addr+sec.Size {
			continue
		}
		off := uint64(sec.Offset) + (addr - sec.Addr)
		if int(off)+n > len(data) {
			return nil, fmt.Errorf("address %#x runs past the file end", addr)
		}
		return data[off : off+uint64(n)], nil
	}
	return nil, fmt.Errorf("address %#x outside sections", addr)
}
