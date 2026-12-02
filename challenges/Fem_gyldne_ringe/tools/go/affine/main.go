// Command affine decodes the Fem gyldne ringe ciphertext. The portal encrypts
// a letter as c = 5*v + 8 (mod 26), so decoding multiplies the offset by 21,
// the inverse of 5 modulo 26. Underscores separate words and pass through.
//
// Usage: affine <text>
package main

import (
	"fmt"
	"os"
)

func decode(text string) string {
	out := make([]rune, 0, len(text))
	for _, r := range text {
		switch {
		case r == '_':
			out = append(out, r)
		case r >= 'a' && r <= 'z':
			v := int(r - 'a')
			// 5*21 = 105 = 1 (mod 26), so 21 is the inverse of 5.
			p := (21 * (v - 8)) % 26
			if p < 0 {
				p += 26
			}
			out = append(out, rune('a'+p))
		default:
			out = append(out, r)
		}
	}
	return string(out)
}

func main() {
	if len(os.Args) < 2 {
		fmt.Println("usage: affine <text>")
		return
	}
	fmt.Println(decode(os.Args[1]))
}
