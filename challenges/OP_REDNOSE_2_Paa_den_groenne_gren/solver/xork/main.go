// Command xork hunts for short obfuscated strings in a Mach-O by trying
// single-byte XOR keys over every readable-looking run in the data sections.
package main

import (
	"debug/macho"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"
)

var sections = flag.String("sections", "__const,__cstring,__data,__glcfg,__text", "comma-separated section names to scan")

func printable(b byte) bool { return b >= 0x20 && b <= 0x7e }

// runs returns the printable ASCII runs of at least n bytes in data.
func runs(data []byte, n int) []string {
	var out []string
	start := -1
	for i, b := range data {
		if printable(b) {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 && i-start >= n {
			out = append(out, string(data[start:i]))
		}
		start = -1
	}
	if len(data)-start >= n && start >= 0 {
		out = append(out, string(data[start:]))
	}
	return out
}

func main() {
	path := flag.String("path", "", "Mach-O file to scan")
	min := flag.Int("min", 5, "minimum run length to report")
	flag.Parse()

	f, err := macho.Open(*path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "open:", err)
		os.Exit(1)
	}
	defer f.Close()

	for _, name := range strings.Split(*sections, ",") {
		name = strings.TrimSpace(name)
		s := f.Section(name)
		if s == nil {
			continue
		}
		rc, err := os.Open(*path)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", name, err)
			continue
		}
		data := make([]byte, s.Size)
		if _, err := rc.ReadAt(data, int64(s.Offset)); err != nil {
			fmt.Fprintf(os.Stderr, "%s read: %v\n", name, err)
			rc.Close()
			continue
		}
		rc.Close()
		fmt.Printf("##### %s size=%d addr=%#x offset=%#x\n", name, s.Size, s.Addr, s.Offset)
		fmt.Printf("      raw: %s\n", hex.EncodeToString(data))
		for _, r := range runs(data, *min) {
			fmt.Printf("      plain %q\n", r)
		}

		// Single-byte XOR sweep, keyed by the byte that produced the run.
		type hit struct {
			key byte
			s   string
		}
		var hits []hit
		for k := 0; k < 256; k++ {
			xored := make([]byte, len(data))
			for i, b := range data {
				xored[i] = b ^ byte(k)
			}
			for _, r := range runs(xored, *min) {
				hits = append(hits, hit{byte(k), r})
			}
		}
		// Report the keys that yield the most characters: the likely real text.
		score := map[byte]int{}
		for _, h := range hits {
			score[h.key] += len(h.s)
		}
		keys := make([]byte, 0, len(score))
		for k := range score {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return score[keys[i]] > score[keys[j]] })
		top := 6
		if len(keys) < top {
			top = len(keys)
		}
		for _, k := range keys[:top] {
			var parts []string
			for _, h := range hits {
				if h.key == byte(k) {
					parts = append(parts, fmt.Sprintf("%q", h.s))
				}
			}
			fmt.Printf("      xor %#02x -> %s\n", k, strings.Join(parts, ", "))
		}
	}
}
