// Command msect inspects a Mach-O binary: section table, symbol table and printable
// runs inside a chosen section.
package main

import (
	"debug/macho"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"log"
	"strings"
)

// readSect returns the bytes of the named section.
func readSect(f *macho.File, name string) ([]byte, error) {
	s := f.Section(name)
	if s == nil {
		return nil, fmt.Errorf("no section %q", name)
	}
	return io.ReadAll(s.Open())
}

// decodeHex decodes a hex string, ignoring spaces.
func decodeHex(s string) ([]byte, error) {
	return hex.DecodeString(strings.ReplaceAll(s, " ", ""))
}

func main() {
	path := flag.String("path", "", "Mach-O file")
	sect := flag.String("strings", "", "print printable runs from this section")
	xor := flag.String("xor", "", "single-byte XOR sweep this section, print runs containing -want")
	xorkey := flag.String("xorkey", "", "repeating XOR key (hex) applied to -xor's section")
	want := flag.String("want", "NC3{", "substring an XOR-decoded run must contain")
	min := flag.Int("min", 4, "minimum run length")
	hexdump := flag.String("hex", "", "hexdump this section")
	limit := flag.Int("limit", 4096, "max bytes to hexdump")
	flag.Parse()

	f, err := macho.Open(*path)
	if err != nil {
		log.Fatalf("open %s: %v", *path, err)
	}
	defer f.Close()

	fmt.Printf("file %s  cputype=%v sub=%v  ncmsds=%d\n", *path, f.Cpu, f.SubCpu, len(f.Sections))
	for _, s := range f.Sections {
		fmt.Printf("  %-16s %-10s addr=0x%x size=%-8d offset=0x%x align=%d\n",
			s.SectionHeader.Name, s.SectionHeader.Seg, s.Addr, s.Size, s.Offset, s.Align)
	}
	if f.Symtab != nil {
		fmt.Printf("symbols (%d):\n", len(f.Symtab.Syms))
		for _, s := range f.Symtab.Syms {
			fmt.Printf("  %-32s value=0x%x ntype=0x%x sect=%d\n", s.Name, s.Value, s.Type, s.Sect)
		}
	}

	if *xor != "" {
		data, err := readSect(f, *xor)
		if err != nil {
			log.Fatalf("read %s: %v", *xor, err)
		}
		keys := [][]byte{nil}
		if *xorkey != "" {
			k, err := decodeHex(*xorkey)
			if err != nil {
				log.Fatalf("-xorkey: %v", err)
			}
			keys = append(keys, k)
		}
		if *xorkey == "" {
			keys = keys[:0]
			for i := 0; i < 256; i++ {
				keys = append(keys, []byte{byte(i)})
			}
		}
		for _, k := range keys {
			out := make([]byte, len(data))
			for i, b := range data {
				out[i] = b ^ k[i%len(k)]
			}
			var cur strings.Builder
			for _, b := range out {
				if b >= 0x20 && b < 0x7f {
					cur.WriteByte(b)
				} else {
					if cur.Len() >= *min && strings.Contains(cur.String(), *want) {
						fmt.Printf("key=% x  %q\n", k, cur.String())
					}
					cur.Reset()
				}
			}
			if cur.Len() >= *min && strings.Contains(cur.String(), *want) {
				fmt.Printf("key=% x  %q\n", k, cur.String())
			}
		}
	}

	if *sect != "" {
		data, err := readSect(f, *sect)
		if err != nil {
			log.Fatalf("read %s: %v", *sect, err)
		}
		var cur strings.Builder
		flush := func() {
			if cur.Len() >= *min {
				fmt.Printf("%q\n", cur.String())
			}
			cur.Reset()
		}
		for _, b := range data {
			if b >= 0x20 && b < 0x7f {
				cur.WriteByte(b)
			} else {
				flush()
			}
		}
		flush()
	}

	if *hexdump != "" {
		data, err := readSect(f, *hexdump)
		if err != nil {
			log.Fatalf("read %s: %v", *hexdump, err)
		}
		if len(data) > *limit {
			data = data[:*limit]
		}
		for i := 0; i < len(data); i += 16 {
			hi := i + 16
			if hi > len(data) {
				hi = len(data)
			}
			fmt.Printf("%04x  % x\n", i, data[i:hi])
		}
	}
}
