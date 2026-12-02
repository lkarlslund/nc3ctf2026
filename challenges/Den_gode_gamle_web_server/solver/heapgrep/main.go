// Command heapgrep reads a slice of a running process's memory and reports where given byte
// patterns occur, together with the ZendMM chunk header in front of each hit.
//
// The gdb route to the same facts costs half a minute per rep because gdb reads libphp's 265 MB
// symbol table before the worker will answer. The ini value strings are ASCII and unique, so the
// worker's [heap] region alone answers the geometry questions: how many per-directory entries a
// given .htaccess really registers, where each value zend_string sits, which entry is whose
// neighbour, and what the 16-byte chunk header in front of each value says. A header whose size
// field is off by one byte is the free-list corruption this challenge turns into code execution.
//
// Usage:
//
//	bin/heapgrep -pid 12345 -needle AAAAAAAA0123456789ABCDEF -needle IIIIIIII0123456789ABCDEF
package main

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
)

type mapping struct {
	lo, hi   uint64
	name     string
	writable bool
}

// heapRange returns the [heap] mapping of pid, which is the brk heap ZendMM grows with sbrk.
func heapRange(pid int) (uint64, uint64, error) {
	f, err := os.Open(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		return 0, 0, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasSuffix(line, "[heap]") {
			continue
		}
		fields := strings.Fields(line)
		rng := strings.SplitN(fields[0], "-", 2)
		lo, err := strconv.ParseUint(rng[0], 16, 64)
		if err != nil {
			return 0, 0, err
		}
		hi, err := strconv.ParseUint(rng[1], 16, 64)
		if err != nil {
			return 0, 0, err
		}
		return lo, hi, nil
	}
	return 0, 0, fmt.Errorf("no [heap] mapping for pid %d", pid)
}

func main() {
	var (
		pid       = flag.Int("pid", 0, "process id to read (required)")
		needles   multiFlag
		label     = flag.String("label", "", "tag printed with every hit")
		lo        = flag.Uint64("lo", 0, "override the [heap] start address, hex or decimal")
		hi        = flag.Uint64("hi", 0, "override the [heap] end address, hex or decimal")
		before    = flag.Int("before", 16, "bytes of chunk header to print in front of a hit")
		after     = flag.Int("after", 40, "bytes to print from the hit")
		limit     = flag.Int("limit", 400, "maximum hits printed per needle")
		showEmpty = flag.Bool("show-empty", false, "also print needles with no hit")
	)
	flag.Var(&needles, "needle", "pattern to look for, repeatable (raw text)")
	flag.Parse()

	if *pid == 0 || len(needles) == 0 {
		fmt.Fprintln(os.Stderr, "heapgrep: -pid and at least one -needle are required")
		os.Exit(2)
	}

	start, end := *lo, *hi
	if start == 0 || end == 0 {
		var err error
		start, end, err = heapRange(*pid)
		if err != nil {
			fmt.Fprintf(os.Stderr, "heapgrep: %v\n", err)
			os.Exit(1)
		}
	}

	mem, err := os.Open(fmt.Sprintf("/proc/%d/mem", *pid))
	if err != nil {
		fmt.Fprintf(os.Stderr, "heapgrep: %v\n", err)
		os.Exit(1)
	}
	defer mem.Close()

	buf := make([]byte, end-start)
	n, err := mem.ReadAt(buf, int64(start))
	if err != nil && n == 0 {
		fmt.Fprintf(os.Stderr, "heapgrep: read at %#x: %v\n", start, err)
		os.Exit(1)
	}
	buf = buf[:n]
	fmt.Printf("==HEAP== pid=%d lo=%#x hi=%#x bytes=%d label=%s\n", *pid, start, end, n, *label)

	for _, needle := range needles {
		nb := []byte(needle)
		hits := 0
		for off := 0; off+len(nb) <= len(buf); {
			i := bytes.Index(buf[off:], nb)
			if i < 0 {
				break
			}
			abs := uint64(off + i)
			if hits < *limit {
				hb := abs - uint64(min(*before, int(abs)))
				head := buf[hb : hb+uint64(min(*before, int(abs)))]
				tail := buf[abs : abs+uint64(min(*after, len(buf)-int(abs)))]
				fmt.Printf("HIT needle=%q addr=%#x off=%#x\n", needle, start+abs, abs)
				fmt.Printf("  head %s | %s\n", hex.EncodeToString(head), ascii(head))
				fmt.Printf("  text %s | %s\n", hex.EncodeToString(tail), ascii(tail))
			}
			hits++
			off += i + 1
		}
		if hits != 0 || *showEmpty {
			fmt.Printf("NEEDLE %q hits=%d\n", needle, hits)
		}
	}
}

// multiFlag collects repeated -needle values.
type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

func ascii(b []byte) string {
	out := make([]byte, 0, len(b))
	for _, c := range b {
		if c >= 0x20 && c < 0x7f {
			out = append(out, c)
		} else {
			out = append(out, '.')
		}
	}
	return string(out)
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
