// Command julelist writes password candidates for the Offensiv julelogistik
// box: Danish christmas words and the gremlin's house style (l33t substitutions,
// underscores, a year tail), which is how the challenge author spells secrets.
//
// Usage: ./bin/julelist > tmp/ojl/themed.txt
package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"
)

var words = []string{
	"jul", "jule", "julemand", "julemanden", "nisse", "nissen", "julenisse",
	"nisser", "nisserne", "gomler", "gomlerne", "gløgg", "risalamande",
	"flæskesteg", "andeg", "and", "andesteg", "ribensteg", "medisterpølse",
	"risengrød", "julegrød", "klejner", "pebernød", "kringle", "julehjerter",
	"pakke", "pakker", "gaver", "juletræ", "julepynt", "nordpolen",
	"santa", "santaclaus", "juleskjorte", "nissepajs", "julefrokost",
	"sodavand", "konfekt", "kanel", "ingefær", "brændevin", "snaps", "hygge",
	"julehygge", "pejs", "frost", "vinter", "sne", "snow", "december",
	"julekalender", "julenisser", "julemandens", "gløggens", "cracker",
	"gremlin", "gremlins", "av", "antivirus", "yara", "yara_x", "yax",
	"webhook", "julenisse2026", "xmas", "juleaften", "rødgrød", "frikadar",
}

var tails = []string{"", "1", "!", "2026", "2025", "2024", "2026!", "_2026", "-2026", "2026?"}

// l33t applies the substitutions seen in the flags and the gremlin credential.
func l33t(s string) string {
	r := strings.NewReplacer("a", "4", "e", "3", "o", "0", "i", "1", "s", "z")
	return r.Replace(s)
}

func main() {
	seen := map[string]bool{}
	w := bufio.NewWriter(os.Stdout)
	defer w.Flush()
	add := func(s string) {
		if s != "" && !seen[s] {
			seen[s] = true
			fmt.Fprintln(w, s)
		}
	}
	for _, word := range words {
		for _, tail := range tails {
			add(word + tail)
			add(strings.Title(word) + tail) //nolint:staticcheck // simple candidate shaping
			add(l33t(word) + tail)
			add(strings.ToUpper(string(word[0])) + word[1:] + tail)
		}
		// Underscore-joined two-word forms, the gremlin's spelling style.
		for _, other := range []string{"jul", "nisse", "2026", "2025", "med", "og"} {
			add(word + "_" + other)
			add(l33t(word) + "_" + l33t(other))
			add(other + "_" + word)
		}
	}
}
