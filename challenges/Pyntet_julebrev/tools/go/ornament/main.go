// Command ornament decodes the Pyntet julebrev message. Each letter is written
// as a pair of decorations, and symboltabel.txt gives the pairing, so the text
// is read two runes at a time. An unknown pair is printed in brackets rather
// than guessed, which is how a transcription slip shows up.
//
// Usage: ornament <text>
package main

import (
	"fmt"
	"os"
	"strings"
)

// symbols maps each decoration pair from symboltabel.txt back to a letter.
var symbols = map[string]string{
	"🎄🎄": "a", "🎄🎁": "b", "🎄⭐": "c", "🎄❄": "d", "🎄🦌": "e", "🎄🍪": "f",
	"🎁🎄": "g", "🎁🎁": "h", "🎁⭐": "i", "🎁❄": "j", "🎁🦌": "k", "🎁🍪": "l",
	"⭐🎄": "m", "⭐🎁": "n", "⭐⭐": "o", "⭐❄": "p", "⭐🦌": "q", "⭐🍪": "r",
	"❄🎄": "s", "❄🎁": "t", "❄⭐": "u", "❄❄": "v", "❄🦌": "w", "❄🍪": "x",
	"🦌🎄": "y", "🦌🎁": "z", "🦌⭐": "æ", "🦌❄": "ø", "🦌🦌": "å", "🦌🍪": "_",
}

func decode(text string) string {
	var b strings.Builder
	runes := []rune(text)
	for i := 0; i+1 < len(runes); i += 2 {
		pair := string(runes[i : i+2])
		if letter, ok := symbols[pair]; ok {
			b.WriteString(letter)
		} else {
			b.WriteString("[" + pair + "?]")
		}
	}
	return b.String()
}

func main() {
	if len(os.Args) < 2 {
		fmt.Println("usage: ornament <text>")
		return
	}
	fmt.Println(decode(os.Args[1]))
}
