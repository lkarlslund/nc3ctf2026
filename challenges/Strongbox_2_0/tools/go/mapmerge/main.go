// mapmerge rebuilds the route network from what the map actually prints.
//
// The note's password is the concatenation of the station-number badges of
// every complex along a route, so the map - not Wikipedia - decides which codes
// a station shows. Wikipedia differs from the map in both directions: it lists
// lines the map omits (Korakuen's Mita badge) and it renames stations
// (Wakamatsu-kawada for the map's Tochomae), so the Wikipedia code sets are only
// used to say which complex belongs to which station.
//
// Usage:
//
//	mapmerge <badges.json> <net.json> <out.json>
//
// badges.json is the complex list from badges3.py ([{"codes": ["E02","F12"],
// "x":..,"y":..}]); net.json and out.json are the {line: [[code,name],...]}
// shape vcroute reads.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
)

type complexT struct {
	Codes []string `json:"codes"`
	X     int      `json:"x"`
	Y     int      `json:"y"`
}

func norm(c string) string {
	c = strings.ToUpper(strings.TrimSpace(c))
	if len(c) == 2 && c[1] >= '0' && c[1] <= '9' {
		return c[:1] + "0" + c[1:]
	}
	return c
}

// match picks the complex whose code set contains every wanted code and adds
// the fewest extra badges, so a complex that belongs to a neighbouring station
// with extra lines loses to the tight fit.
func match(cs []complexT, want []string, near [2]int, used map[int]bool) (int, bool) {
	w := map[string]bool{}
	for _, c := range want {
		w[norm(c)] = true
	}
	best, bestScore := -1, 1<<30
	for i, c := range cs {
		if used[i] {
			continue
		}
		have := map[string]bool{}
		for _, b := range c.Codes {
			have[norm(b)] = true
		}
		ok := true
		for k := range w {
			if !have[k] {
				ok = false
				break
			}
		}
		if !ok {
			continue
		}
		score := 4 * absInt(len(c.Codes)-len(w))
		if near != [2]int{} {
			dx, dy := absInt(c.X-near[0]), absInt(c.Y-near[1])
			if dx > 80 || dy > 80 {
				continue
			}
			score += dx + dy
		}
		if score < bestScore {
			best, bestScore = i, score
		}
	}
	return best, best >= 0
}

func absInt(a int) int {
	if a < 0 {
		return -a
	}
	return a
}

func main() {
	if len(os.Args) != 4 {
		fmt.Fprintln(os.Stderr, "usage: mapmerge <badges.json> <net.json> <out.json>")
		os.Exit(2)
	}
	var cs []complexT
	readJSON(os.Args[1], &cs)
	var net map[string][][]string
	readJSON(os.Args[2], &net)

	// Lines are walked in order so the previous station gives a position hint
	// for the next one; that keeps two identical code sets apart (a line that
	// numbers two neighbouring complexes the same way).
	out := map[string][][]string{}
	used := map[int]bool{}
	matched, total := 0, 0
	for line, sts := range net {
		var rows [][]string
		var last [2]int
		for _, st := range sts {
			if len(st) < 2 {
				continue
			}
			total++
			i, ok := match(cs, []string{st[0]}, last, used)
			if !ok {
				// No badge on the map carries this code: keep the Wikipedia
				// code rather than dropping the station from the walk.
				rows = append(rows, []string{norm(st[0]), st[1]})
				continue
			}
			used[i] = true
			last = [2]int{cs[i].X, cs[i].Y}
			matched++
			rows = append(rows, []string{strings.Join(cs[i].Codes, ""), st[1]})
		}
		out[line] = rows
	}
	b, err := json.MarshalIndent(out, "", " ")
	if err != nil {
		panic(err)
	}
	if err := os.WriteFile(os.Args[3], b, 0o644); err != nil {
		panic(err)
	}
	fmt.Fprintf(os.Stderr, "%d complexes, %d stations, %d taken from the map\n", len(cs), total, matched)
}

func readJSON(path string, v any) {
	raw, err := os.ReadFile(path)
	if err != nil {
		panic(err)
	}
	if err := json.Unmarshal(raw, v); err != nil {
		panic(err)
	}
}

var _ = sort.Strings
