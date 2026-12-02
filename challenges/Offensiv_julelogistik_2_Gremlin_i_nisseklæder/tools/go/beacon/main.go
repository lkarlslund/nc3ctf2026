// Command beacon rebuilds the strings that xmas_c2 writes byte by byte into its
// beacon packet. It reads objdump output on stdin and pairs each "add $0xN,%rax"
// offset with the following "movb $0xX,(%rax)" store, then prints the buffers.
//
// Usage: objdump -d xmas_c2 | ./bin/beacon
package main

import (
	"bufio"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
)

var (
	addRe  = regexp.MustCompile(`add\s+\$0x([0-9a-f]+),%rax`)
	movbRe = regexp.MustCompile(`movb\s+\$0x([0-9a-f]+),\(%rax\)`)
	leaRe  = regexp.MustCompile(`lea\s+0x[0-9a-f]+\(%rip\),%rax\s+#\s+([0-9a-f]+)`)
)

func main() {
	sc := bufio.NewScanner(os.Stdin)
	cur := -1                // offset of the pending store, from the add
	stores := map[int]byte{} // absolute address -> byte
	dest := -1               // address of the last lea'd buffer pointer
	n := 0
	for sc.Scan() {
		n++
		line := sc.Text()
		if m := addRe.FindStringSubmatch(line); m != nil {
			v, _ := strconv.ParseInt(m[1], 16, 64)
			cur = int(v)
			continue
		}
		if m := movbRe.FindStringSubmatch(line); m != nil {
			if cur >= 0 && dest >= 0 {
				v, _ := strconv.ParseUint(m[1], 16, 8)
				stores[dest+cur] = byte(v)
			}
			continue
		}
		if m := leaRe.FindStringSubmatch(line); m != nil {
			// "lea 0x2bc8(%rip),%rax  # 4070 <pkg+0x30>" sets the buffer pointer.
			if !movbRe.MatchString(line) {
				v, _ := strconv.ParseInt(m[1], 16, 64)
				if v >= 0x4000 {
					dest = int(v)
					cur = 0
				}
			}
			continue
		}
	}
	if err := sc.Err(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "read %d lines, %d stores, dest=%x cur=%d\n", n, len(stores), dest, cur)

	// Group stores into runs of consecutive addresses and print each run.
	addrs := make([]int, 0, len(stores))
	for a := range stores {
		addrs = append(addrs, a)
	}
	sort.Ints(addrs)
	for i := 0; i < len(addrs); i++ {
		start := addrs[i]
		buf := []byte{stores[start]}
		for i+1 < len(addrs) && addrs[i+1] == start+len(buf) {
			buf = append(buf, stores[addrs[i+1]])
			i++
		}
		fmt.Printf("0x%x: %q\n", start, string(buf))
	}
}
