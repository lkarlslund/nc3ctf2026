package main

// vcwalk generates station-badge password candidates from the Tokyo Subway Route
// Map's own station frames. Each map frame holds the full badge group of a
// station (every line that serves it), in map order. A candidate is the
// concatenation of every station's badge group along a contiguous walk.
//
//	vcwalk <stations29.json> <out.txt> [maxStops]
//
// Line order comes from the badge numbers themselves: all stations carrying a
// given line letter are sorted by their number on that line, so a walk is a run
// of consecutive station numbers on one line. This avoids gaps in scraped stop
// lists; the Oedo line list for example drops E02 Higashi-shinjuku.
//
// Walks emitted: contiguous runs on one line (both directions), runs that
// transfer at a shared station between two lines, and intra-station
// permutations of each station's own badge group.

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
)

type station struct {
	Name  string   `json:"name"`
	Codes []string `json:"codes"`
}

type stFile struct {
	Stations map[string]station `json:"stations"`
}

// badge is one map tile such as E06 or Mb04: a line letter run plus a number.
type badge struct {
	letter string
	num    int
}

func parseBadge(s string) (badge, bool) {
	i := 0
	for i < len(s) && !(s[i] >= '0' && s[i] <= '9') {
		i++
	}
	if i == 0 || i == len(s) {
		return badge{}, false
	}
	n, err := strconv.Atoi(s[i:])
	if err != nil {
		return badge{}, false
	}
	return badge{letter: s[:i], num: n}, true
}

func permutations(in []string) [][]string {
	if len(in) <= 1 {
		return [][]string{append([]string(nil), in...)}
	}
	var out [][]string
	for i := range in {
		rest := make([]string, 0, len(in)-1)
		rest = append(rest, in[:i]...)
		rest = append(rest, in[i+1:]...)
		for _, p := range permutations(rest) {
			out = append(out, append([]string{in[i]}, p...))
		}
	}
	return out
}

type entry struct {
	slug string
	num  int
}

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: vcwalk <stations29.json> <out.txt> [maxStops]")
		os.Exit(2)
	}
	maxStops := 6
	if len(os.Args) > 3 {
		fmt.Sscanf(os.Args[3], "%d", &maxStops)
	}

	sb, err := os.ReadFile(os.Args[1])
	if err != nil {
		fail(err)
	}

	// group maps a station key to its concatenated badge group, in map order.
	// The input is either stations29-style JSON or a plain file with one badge
	// group per line, as vcframes.py writes.
	group := map[string]string{}
	perLetter := map[string][]entry{}
	var ownCodes [][]string

	addGroup := func(key, g string, codes []string) {
		if g == "" {
			return
		}
		group[key] = g
		ownCodes = append(ownCodes, codes)
		for _, c := range codes {
			b, ok := parseBadge(c)
			if !ok {
				continue
			}
			perLetter[b.letter] = append(perLetter[b.letter], entry{slug: key, num: b.num})
		}
	}

	if strings.HasSuffix(os.Args[1], ".json") {
		var sf stFile
		if err := json.Unmarshal(sb, &sf); err != nil {
			fail(err)
		}
		for slug, st := range sf.Stations {
			addGroup(slug, strings.Join(st.Codes, ""), st.Codes)
		}
	} else {
		for i, line := range strings.Fields(string(sb)) {
			addGroup(fmt.Sprintf("f%04d", i), line, splitBadges(line))
		}
	}

	letters := make([]string, 0, len(perLetter))
	for l := range perLetter {
		letters = append(letters, l)
	}
	sort.Strings(letters)

	var all [][]string
	for _, l := range letters {
		es := perLetter[l]
		sort.SliceStable(es, func(i, j int) bool {
			if es[i].num != es[j].num {
				return es[i].num < es[j].num
			}
			return es[i].slug < es[j].slug
		})
		// A station carrying the same letter twice appears once in the run.
		var seq []string
		prev := ""
		for _, e := range es {
			if e.slug == prev {
				continue
			}
			prev = e.slug
			seq = append(seq, group[e.slug])
		}
		if len(seq) < 2 {
			continue
		}
		all = append(all, seq)
		rev := make([]string, len(seq))
		for i := range seq {
			rev[i] = seq[len(seq)-1-i]
		}
		all = append(all, rev)
	}

	seen := map[string]bool{}
	var out []string
	add := func(parts []string) {
		if len(parts) == 0 {
			return
		}
		s := strings.Join(parts, "")
		if len(s) < 4 || seen[s] {
			return
		}
		seen[s] = true
		out = append(out, s)
	}

	// Contiguous runs of 1..maxStops stations on a single line.
	for _, seq := range all {
		for i := range seq {
			var acc []string
			for j := i; j < len(seq) && j-i < maxStops; j++ {
				acc = append(acc, seq[j])
				add(acc)
			}
		}
	}

	// Each station on its own, with its badges permuted.
	for _, codes := range ownCodes {
		for _, p := range permutations(codes) {
			add(p)
		}
	}

	// Transfers: a run ending at a shared station continues onto another line.
	for _, a := range all {
		for _, b := range all {
			for i := 1; i < len(a); i++ {
				for j := 0; j < len(b)-1; j++ {
					if a[i] != b[j] {
						continue
					}
					lo := i - 1
					if i-maxStops+1 < lo {
						lo = i - maxStops + 1
					}
					if lo < 0 {
						lo = 0
					}
					for start := i; start >= lo; start-- {
						acc := append([]string{}, a[start:i+1]...)
						for k := j + 1; k < len(b) && k-j < maxStops; k++ {
							acc = append(acc, b[k])
							add(acc)
						}
					}
				}
			}
		}
	}

	sort.Strings(out)
	f, err := os.Create(os.Args[2])
	if err != nil {
		fail(err)
	}
	defer f.Close()
	for _, s := range out {
		fmt.Fprintln(f, s)
	}
	want := "E02F12E03E04E05E06T06Y13N10N11M22"
	_, ok := seen[want]
	fmt.Printf("walks=%d lines=%d verified_chain=%v\n", len(out), len(all), ok)
}

// splitBadges cuts a concatenated group such as "E06T06Y13N10" back into its
// badges: each badge is a letter run followed by digits.
func splitBadges(g string) []string {
	var out []string
	start := 0
	for i := 1; i < len(g); i++ {
		if g[i] >= 'A' && g[i] <= 'Z' {
			out = append(out, g[start:i])
			start = i
		}
	}
	if start < len(g) {
		out = append(out, g[start:])
	}
	return out
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}
