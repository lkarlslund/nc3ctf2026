// mostab dumps Mach-O STAB symbols (N_SO, N_OSO, N_SOL ...) plus build-version
// load commands, which leak the build machine's source paths and usernames.
package main

import (
	"debug/macho"
	"encoding/binary"
	"flag"
	"fmt"
	"os"
)

func stabName(t uint8) string {
	switch t {
	case 0x20:
		return "N_GSYM"
	case 0x22:
		return "N_FNAME"
	case 0x26:
		return "N_STSYM"
	case 0x28:
		return "N_LCSYM"
	case 0x2a:
		return "N_BNSYM"
	case 0x40:
		return "N_SO"
	case 0x44:
		return "N_OSO"
	case 0x64:
		return "N_SO_BSD"
	case 0x84:
		return "N_LSYM"
	case 0x86:
		return "N_PSYM"
	case 0x82:
		return "N_SSYM"
	case 0xa2:
		return "N_BINCL"
	case 0xa4:
		return "N_EINCL"
	case 0xc2:
		return "N_LBRAC"
	case 0xc4:
		return "N_RBRAC"
	case 0xca:
		return "N_SOL"
	}
	return fmt.Sprintf("N_STAB_0x%02x", t)
}

// nlist64 mirrors macho.Nlist64 with the string-table n_strx exposed.
type nlist64 struct {
	Strx  uint32
	Type  uint8
	Desc  int16
	Other uint8
	Sect  uint32
	Value uint64
}

func main() {
	path := flag.String("path", "", "mach-o file")
	only := flag.String("only", "", "comma list of stab types to print, e.g. N_SO,N_OSO,N_SOL (empty = all)")
	flag.Parse()

	f, err := macho.Open(*path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "open:", err)
		os.Exit(1)
	}
	defer f.Close()

	fmt.Printf("arch=%v cpusubtype=%v\n", f.Cpu, f.SubCpu)
	if f.Symtab == nil {
		fmt.Println("no symtab")
	} else {
		// Symtab is parsed by debug/macho; re-read raw to keep n_strx.
		// debug/macho resolves names for non-stab symbols, so use the raw
		// linkedit bytes via the section-like Command for SYMTAB.
		for _, c := range f.Loads {
			raw := c.Raw()
			if len(raw) < 8 {
				continue
			}
			if binary.LittleEndian.Uint32(raw) != 2 { // LC_SYMTAB
				continue
			}
			symoff := binary.LittleEndian.Uint32(raw[8:])
			nsyms := binary.LittleEndian.Uint32(raw[12:])
			stroff := binary.LittleEndian.Uint32(raw[16:])
			strsize := binary.LittleEndian.Uint32(raw[20:])
			fh, err := os.Open(*path)
			if err != nil {
				fmt.Fprintln(os.Stderr, "raw:", err)
				os.Exit(1)
			}
			defer fh.Close()
			symbuf := make([]byte, 16*nsyms)
			if _, err := fh.ReadAt(symbuf, int64(symoff)); err != nil {
				fmt.Fprintln(os.Stderr, "syms:", err)
				os.Exit(1)
			}
			strs := make([]byte, strsize)
			if _, err := fh.ReadAt(strs, int64(stroff)); err != nil {
				fmt.Fprintln(os.Stderr, "strs:", err)
				os.Exit(1)
			}
			seen := map[string]bool{}
			for i := uint32(0); i < nsyms; i++ {
				rec := symbuf[16*i:]
				s := nlist64{
					Strx:  binary.LittleEndian.Uint32(rec),
					Type:  rec[4],
					Desc:  int16(binary.LittleEndian.Uint16(rec[6:])),
					Other: rec[5],
					Sect:  binary.LittleEndian.Uint32(rec[8:]),
					Value: binary.LittleEndian.Uint64(rec[8:]),
				}
				if s.Type&0xe0 == 0 {
					continue
				}
				name := stabName(s.Type)
				if *only != "" && !want(*only, name) {
					continue
				}
				str := cstr(strs, s.Strx)
				key := name + "\x00" + str
				if seen[key] {
					continue
				}
				seen[key] = true
				fmt.Printf("%-10s value=%#x sect=%d  %s\n", name, s.Value, s.Sect, str)
			}
		}
	}

	// Load commands that reveal the build toolchain.
	for _, c := range f.Loads {
		raw := c.Raw()
		if len(raw) < 8 {
			continue
		}
		cmd := binary.LittleEndian.Uint32(raw)
		switch cmd {
		case 0x32: // LC_BUILD_VERSION
			fmt.Printf("LC_BUILD_VERSION platform=%d minos=%d.%d sdk=%d.%d tools=%d\n",
				binary.LittleEndian.Uint32(raw[8:]),
				binary.LittleEndian.Uint32(raw[12:])>>16, binary.LittleEndian.Uint32(raw[12:])&0xffff,
				binary.LittleEndian.Uint32(raw[16:])>>16, binary.LittleEndian.Uint32(raw[16:])&0xffff,
				binary.LittleEndian.Uint32(raw[20:]))
			for i := uint32(0); i < binary.LittleEndian.Uint32(raw[20:]); i++ {
				off := 24 + i*8
				if int(off)+8 > len(raw) {
					break
				}
				fmt.Printf("  tool=%d version=%d.%d.%d\n",
					binary.LittleEndian.Uint32(raw[off:]),
					binary.LittleEndian.Uint32(raw[off+4:])>>16,
					(binary.LittleEndian.Uint32(raw[off+4:])>>8)&0xff,
					binary.LittleEndian.Uint32(raw[off+4:])&0xff)
			}
		case 0x15: // LC_VERSION_MIN_MACOSX
			fmt.Printf("LC_VERSION_MIN_MACOSX version=%d.%d.%d sdk=%d.%d.%d\n",
				binary.LittleEndian.Uint32(raw[8:])>>16,
				(binary.LittleEndian.Uint32(raw[8:])>>8)&0xff,
				binary.LittleEndian.Uint32(raw[8:])&0xff,
				binary.LittleEndian.Uint32(raw[12:])>>16,
				(binary.LittleEndian.Uint32(raw[12:])>>8)&0xff,
				binary.LittleEndian.Uint32(raw[12:])&0xff)
		}
	}
}

func want(list, name string) bool {
	for _, p := range split(list, ',') {
		if p == name {
			return true
		}
	}
	return false
}

func split(s string, sep byte) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == sep {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return append(out, s[start:])
}

func cstr(b []byte, off uint32) string {
	if int(off) >= len(b) {
		return ""
	}
	end := off
	for int(end) < len(b) && b[end] != 0 {
		end++
	}
	return string(b[off:end])
}
