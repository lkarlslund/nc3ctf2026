// Command nissehemmeligt solves challenge 52 (Nissehemmeligt).
//
// The binary ekstra_sikker reads one line, SHA-256s it and compares the digest
// against a stored 32-byte value. The flag is the string whose digest matches.
// This solver brute-forces candidate strings over a chosen alphabet and prints
// every match.
//
// Usage:
//
//	go run ./cmd/nissehemmeligt            # brute force lengths 1..8
//	go run ./cmd/nissehemmeligt -max 10    # up to length 10
//	go run ./cmd/nissehemmeligt -wordlist f.txt   # test each line of a file
package main

import (
	"bufio"
	"crypto/sha256"
	"flag"
	"fmt"
	"os"
	"strings"
)

// target is flag_sha256 from ekstra_sikker's .rodata (address 0x20020).
var target = [32]byte{
	0x4f, 0xdc, 0xc6, 0xc1, 0xee, 0x2c, 0x85, 0xa8,
	0xa3, 0x46, 0x3d, 0x39, 0x12, 0x43, 0x42, 0x6d,
	0xce, 0x03, 0x44, 0xa1, 0xf5, 0x3b, 0xa8, 0x7c,
	0xc5, 0x52, 0x98, 0xf5, 0x37, 0x20, 0x21, 0xe2,
}

// alphabet is the character set for brute force. Flags in this CTF use
// lowercase, digits, underscore and braces; the set below covers them plus
// uppercase and hyphen so a plain word also matches.
const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-{}"

func matches(s string) bool {
	h := sha256.Sum256([]byte(s))
	return h == target
}

func bruteForce(maxLen int) []string {
	var found []string
	letters := []byte(alphabet)

	// Run each length separately so we can report progress and stop early.
	for n := 1; n <= maxLen; n++ {
		buf := make([]byte, n)
		fmt.Fprintf(os.Stderr, "length %d...\n", n)
		before := len(found)

		var rec func(depth int)
		rec = func(depth int) {
			if depth == n {
				if matches(string(buf)) {
					found = append(found, string(buf))
				}
				return
			}
			for _, c := range letters {
				buf[depth] = c
				rec(depth + 1)
			}
		}
		rec(0)
		if len(found) > before {
			fmt.Fprintf(os.Stderr, "  hit at length %d\n", n)
		}
	}
	return found
}

func wordList(path string) []string {
	var found []string
	f, err := os.Open(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return found
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r\n")
		if line == "" {
			continue
		}
		if matches(line) {
			found = append(found, line)
		}
	}
	return found
}

func main() {
	maxLen := flag.Int("max", 8, "maximum brute-force length")
	wl := flag.String("wordlist", "", "test each line of this file instead of brute forcing")
	flag.Parse()

	var found []string
	if *wl != "" {
		found = wordList(*wl)
	} else {
		found = bruteForce(*maxLen)
	}

	if len(found) == 0 {
		fmt.Println("no match")
		return
	}
	for _, s := range found {
		fmt.Printf("%q\n", s)
	}
}