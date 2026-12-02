package main

// vctrans rewrites badge-code walk candidates into station-name candidates.
//
// Usage: vctrans <walks.txt> <badge2name.tsv> <out.txt> [maxLen] [joiners]
//
// Each input line is a concatenation of badge codes (2-4 chars, longest match
// wins). Each code is replaced by its station name. Several joiners are
// emitted per walk: "", "-", " ", and both are lower-cased as extra variants.

import (
	"bufio"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
)

type joiner struct {
	sep      string
	lower    bool
	trimDash bool
}

func main() {
	if len(os.Args) < 4 {
		fmt.Fprintln(os.Stderr, "usage: vctrans <walks.txt> <badge2name.tsv> <out.txt> [maxLen] [joiners]")
		os.Exit(2)
	}
	maxLen := 64
	if len(os.Args) > 4 {
		v, err := strconv.Atoi(os.Args[4])
		if err != nil {
			fatal(err)
		}
		maxLen = v
	}
	joiners := []joiner{{"", false, false}, {"-", false, false}, {" ", false, false},
		{"", true, false}, {"-", true, false}, {" ", true, false}}
	if len(os.Args) > 5 {
		joiners = nil
		for _, spec := range strings.Split(os.Args[5], ",") {
			parts := strings.SplitN(spec, ":", 2)
			j := joiner{sep: parts[0]}
			if len(parts) == 2 && parts[1] == "lower" {
				j.lower = true
			}
			joiners = append(joiners, j)
		}
	}

	names := map[string]string{}
	if err := loadTSV(os.Args[2], names); err != nil {
		fatal(err)
	}
	maxCode := 0
	for c := range names {
		if len(c) > maxCode {
			maxCode = len(c)
		}
	}

	in, err := os.Open(os.Args[1])
	if err != nil {
		fatal(err)
	}
	defer in.Close()
	out, err := os.Create(os.Args[3])
	if err != nil {
		fatal(err)
	}
	defer out.Close()
	w := bufio.NewWriterSize(out, 1<<20)
	seen := map[string]struct{}{}

	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	var total, emitted, unparsed int
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		total++
		toks, ok := tokenize(line, names, maxCode)
		if !ok {
			unparsed++
			continue
		}
		for _, j := range joiners {
			parts := make([]string, 0, len(toks))
			for _, t := range toks {
				n := names[t]
				if j.lower {
					n = strings.ToLower(n)
				}
				parts = append(parts, n)
			}
			s := strings.Join(parts, j.sep)
			if j.trimDash {
				s = strings.ReplaceAll(s, "--", "-")
			}
			if len(s) == 0 || len(s) > maxLen {
				continue
			}
			if _, dup := seen[s]; dup {
				continue
			}
			seen[s] = struct{}{}
			fmt.Fprintln(w, s)
			emitted++
		}
	}
	if err := sc.Err(); err != nil {
		fatal(err)
	}
	if err := w.Flush(); err != nil {
		fatal(err)
	}
	fmt.Printf("walks=%d emitted=%d unparsed=%d maxLen=%d joiners=%d\n", total, emitted, unparsed, maxLen, len(joiners))
}

func tokenize(s string, names map[string]string, maxCode int) ([]string, bool) {
	var toks []string
	for i := 0; i < len(s); {
		match := ""
		for l := maxCode; l >= 2; l-- {
			if i+l <= len(s) {
				if c := s[i : i+l]; names[c] != "" {
					match = c
					break
				}
			}
		}
		if match == "" {
			return nil, false
		}
		toks = append(toks, match)
		i += len(match)
	}
	return toks, true
}

func loadTSV(path string, dst map[string]string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "\t", 2)
		if len(parts) != 2 {
			continue
		}
		dst[parts[0]] = parts[1]
	}
	return sc.Err()
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "error:", err)
	keys := make([]string, 0)
	_ = keys
	sort.Strings(keys)
	os.Exit(1)
}
