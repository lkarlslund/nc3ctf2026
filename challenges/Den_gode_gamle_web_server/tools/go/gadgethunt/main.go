// Command gadgethunt scans an ELF shared object for short ROP gadgets by byte pattern.
//
// The challenge server serves /libphp.so, an unstripped PIE build of PHP 8.5.11, so a
// chain has to be assembled from gadgets inside that one mapping. This tool reports the
// virtual addresses of a default pattern set (stack pivots, argument pops and syscalls)
// so a chain can be drafted without a full gadget framework.
package main

import (
	"debug/elf"
	"flag"
	"fmt"
	"os"
	"strings"
)

// gadget is a name and the machine-code bytes that make it up.
type gadget struct {
	name string
	hex  string
}

// defaultSet lists the gadgets a first chain needs: a stack pivot that takes rsp from a
// register we already control at the hijack point, the argument pops for open/read/write,
// and a raw syscall in case the PLT stubs turn out to be awkward.
var defaultSet = []gadget{
	{"pop rdi; ret", "5fc3"},
	{"pop rsi; ret", "5ec3"},
	{"pop rdx; ret", "5ac3"},
	{"pop rsi; pop r15; ret", "5e410fc3"},
	{"pop rax; ret", "58c3"},
	{"pop rcx; ret", "59c3"},
	{"pop r8; ret", "410ec3"},
	{"pop r10; pop r11; ret", "415a415bc3"},
	{"leave; ret", "c9c3"},
	{"mov rsp, rsi; ret", "4889f4c3"},
	{"mov rsp, rdi; ret", "4889fcc3"},
	{"mov rsp, rax; ret", "4889e4c3"},
	{"mov rsp, rdx; ret", "4889d4c3"},
	{"xchg eax, esp; ret", "660f c7 e0c3"},
	{"syscall; ret", "0f05c3"},
	{"syscall", "0f05"},
	{"ret", "c3"},
}

func main() {
	path := flag.String("lib", "challenges/Den_gode_gamle_web_server/work/libphp.so", "ELF file")
	limit := flag.Int("limit", 4, "addresses to report per gadget")
	pats := flag.String("pat", "", "extra patterns, comma separated name:hex pairs")
	flag.Parse()

	set := defaultSet
	if *pats != "" {
		for _, spec := range strings.Split(*pats, ",") {
			name, hex, ok := strings.Cut(spec, ":")
			if !ok {
				fmt.Fprintf(os.Stderr, "bad -pat entry %q, want name:hex\n", spec)
				continue
			}
			set = append(set, gadget{name, hex})
		}
	}

	f, err := elf.Open(*path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "open %s: %v\n", *path, err)
		os.Exit(1)
	}
	defer f.Close()

	total := 0
	for _, g := range set {
		want, err := parseHex(g.hex)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", g.name, err)
			continue
		}
		hits := 0
		for _, sec := range f.Sections {
			if sec.Flags&elf.SHF_EXECINSTR == 0 || sec.Type != elf.SHT_PROGBITS {
				continue
			}
			data, err := sec.Data()
			if err != nil {
				continue
			}
			for off := 0; off+len(want) <= len(data); off++ {
				if !match(data[off:off+len(want)], want) {
					continue
				}
				hits++
				if hits <= *limit {
					fmt.Printf("%-24s %#x  (%s+%#x, %d bytes)\n", g.name,
						sec.Addr+uint64(off), sec.Name, off, len(want))
				}
			}
		}
		fmt.Printf("%-24s total %d\n", g.name, hits)
		total += hits
	}
	fmt.Printf("scanned %s: %d executable bytes matched\n", *path, total)
}

// parseHex accepts hex bytes with optional spaces, which keeps the pattern table readable.
func parseHex(s string) ([]byte, error) {
	s = strings.ReplaceAll(s, " ", "")
	if len(s)%2 != 0 {
		return nil, fmt.Errorf("odd number of hex digits in %q", s)
	}
	out := make([]byte, len(s)/2)
	for i := range out {
		v, err := fmt.Sscanf(s[2*i:2*i+2], "%02x", &out[i])
		_ = v
		if err != nil {
			return nil, fmt.Errorf("bad hex %q: %v", s, err)
		}
	}
	return out, nil
}

func match(have, want []byte) bool {
	for i := range want {
		if have[i] != want[i] {
			return false
		}
	}
	return true
}
