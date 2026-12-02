// Command vclines builds a Tokyo subway station graph from Wikipedia line pages.
//
// Station numbers on those pages are rendered as SVG badges named
// "<Line>_station_<L>-<nn>.svg" (Tokyo Metro) or "Toei_<Line>_station_<L>-<nn>.svg"
// (Toei), so a badge plus the station link that follows it in the same table row
// gives the ordered (code, name) pairs needed to rebuild each line.
//
// Usage:
//
//	vclines <outdir> <file.html>:<letter> [<file.html>:<letter> ...]
//
// It writes <outdir>/net.json in the format bin/vcroute expects.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// longVowels folds the inconsistent macron spellings used across the pages.
var longVowels = strings.NewReplacer(
	"ō", "o", "Ō", "O", "ū", "u", "Ū", "U", "ā", "a", "Ā", "A",
	"ē", "e", "Ē", "E", "ī", "i", "Ī", "I", "ǒ", "o", "ŏ", "o",
	"ṃ", "m", "ś", "s", "ṣ", "s", "ñ", "n", "ǔ", "u",
)

type stop struct {
	Code string `json:"code"`
	Name string `json:"name"`
}
type line struct {
	Name    string   `json:"name"`
	Stops   []stop   `json:"stops"`
	Termini []string `json:"termini"`
}

var (
	badgeRe   = regexp.MustCompile(`(?i)station[_ ]([A-Z]{1,2})-(\d{2})\.svg`)
	linkRe    = regexp.MustCompile(`href="https://en\.wikipedia\.org/wiki/([^"#]+)_(?:Station|station)[^"]*"[^>]*>([^<]{2,60})</a>`)
	stationRe = regexp.MustCompile(`href="https://en\.wikipedia\.org/wiki/([^"#]*?Station[^"]*)"[^>]*>([^<]{2,60})</a>`)
)

// normName makes station names comparable across the different pages, which
// spell long vowels inconsistently ("Kōrakuen" on the Mita Line, "Korakuen" on
// the Namboku Line).
func normName(s string) string {
	s = longVowels.Replace(s)
	s = strings.ReplaceAll(s, "–", "-")
	s = strings.ReplaceAll(s, "—", "-")
	s = strings.ToLower(s)
	if i := strings.Index(s, "("); i > 0 {
		s = s[:i]
	}
	s = strings.TrimSuffix(strings.TrimSpace(s), "station")
	s = strings.TrimSuffix(strings.TrimSpace(s), "railway station")
	s = strings.ReplaceAll(s, ".", "")
	s = strings.ReplaceAll(s, "'", "")
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteByte(byte(r))
		} else {
			b.WriteByte(' ')
		}
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: vclines <outdir> <file.html>:<letter> ...")
		os.Exit(1)
	}
	outDir := os.Args[1]
	var lines []line
	for _, spec := range os.Args[2:] {
		i := strings.LastIndexByte(spec, ':')
		path, letter := spec[:i], strings.ToUpper(spec[i+1:])
		data, err := os.ReadFile(path)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", path, err)
			continue
		}
		h := string(data)
		stops := extract(h)
		if len(stops) == 0 {
			fmt.Fprintf(os.Stderr, "%s: no stops found\n", path)
			continue
		}
		ln := line{Name: letter + ":" + filepath.Base(path), Stops: stops}
		ln.Termini = []string{stops[0].Name, stops[len(stops)-1].Name}
		fmt.Printf("%-46s %3d stops  %s -> %s\n", filepath.Base(path), len(stops), stops[0].Code, stops[len(stops)-1].Code)
		lines = append(lines, ln)
	}

	// Merge stops that share a normalized name into one station complex.
	type complex struct {
		name  string
		codes map[string]bool
	}
	byKey := map[string]*complex{}
	var order []string
	for _, ln := range lines {
		for _, s := range ln.Stops {
			k := normName(s.Name)
			if k == "" {
				continue
			}
			c := byKey[k]
			if c == nil {
				c = &complex{name: s.Name, codes: map[string]bool{}}
				byKey[k] = c
				order = append(order, k)
			}
			c.codes[strings.ToUpper(s.Code)] = true
		}
	}
	sort.Strings(order)
	nets := map[string]any{
		"generated": "wikipedia line pages via vclines",
		"lines":     lines,
		"complexes": func() []map[string]any {
			out := make([]map[string]any, 0, len(order))
			for _, k := range order {
				c := byKey[k]
				codes := make([]string, 0, len(c.codes))
				for cd := range c.codes {
					codes = append(codes, cd)
				}
				sort.Strings(codes)
				out = append(out, map[string]any{"name": c.name, "codes": codes})
			}
			return out
		}(),
	}
	os.MkdirAll(outDir, 0o755)
	b, _ := json.MarshalIndent(nets, "", " ")
	if err := os.WriteFile(filepath.Join(outDir, "net.json"), b, 0o644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("wrote %s/net.json with %d complexes\n", outDir, len(order))
}

// extract walks badge matches and grabs the station link that follows each one.
func extract(h string) []stop {
	var out []stop
	seen := map[string]bool{}
	locs := badgeRe.FindAllStringSubmatchIndex(h, -1)
	for n, loc := range locs {
		letter := h[loc[2]:loc[3]]
		num := h[loc[4]:loc[5]]
		end := loc[1]
		windowEnd := end + 4000
		if n+1 < len(locs) && locs[n+1][0] < windowEnd {
			windowEnd = locs[n+1][0]
		}
		if windowEnd > len(h) {
			windowEnd = len(h)
		}
		win := h[end:windowEnd]
		m := stationRe.FindStringSubmatch(win)
		if m == nil {
			continue
		}
		name := strings.TrimSpace(m[2])
		if name == "" {
			continue
		}
		code := letter + num
		key := code + "|" + normName(name)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, stop{Code: code, Name: name})
	}
	return out
}
