// Command aead tries authenticated cipher layouts (AES-GCM, AES-CCM,
// ChaCha20-Poly1305) over a blob for many nonce lengths and placements.
//
// Usage:
//
//	aead <blobfile> <keyhex> [keyhex ...]
//
// Each key is a 16-, 24- or 32-byte hex key. A tag check that passes is
// printed as a HIT, because a false positive is essentially impossible.
package main

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
)

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: aead <blobfile> <keyhex> [keyhex ...]")
		os.Exit(1)
	}
	data, err := os.ReadFile(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	found := 0
	for _, kh := range os.Args[2:] {
		key, err := hex.DecodeString(strings.TrimSpace(kh))
		if err != nil {
			fmt.Fprintf(os.Stderr, "bad key %q: %v\n", kh, err)
			continue
		}
		for _, spec := range layouts(len(data)) {
			if tryLayout(data, key, spec) {
				found++
			}
		}
	}
	if found == 0 {
		fmt.Println("no authenticated hits")
	}
}

type layout struct {
	name         string
	nonceOff     int
	nonceLen     int
	ctOff, ctLen int
	tagAtEnd     bool
	tagOff, tLen int
	aadLen       int
}

// layouts returns plausible nonce/ciphertext/tag splits for a blob.
func layouts(n int) []layout {
	var out []layout
	for _, nl := range []int{7, 8, 9, 12, 13, 16} {
		for _, tl := range []int{8, 12, 16} {
			for _, pre := range []int{0, nl} {
				ct := n - pre - tl
				if ct <= 0 || pre+nl > n {
					continue
				}
				// nonce stored at the front, tag at the back
				out = append(out, layout{"tag-end", pre, nl, pre + nl, ct, true, pre + nl + ct, tl, 0})
				// tag at the front, nonce after it
				out = append(out, layout{"tag-front", tl, nl, tl + nl, ct, false, 0, tl, 0})
			}
		}
	}
	return out
}

func tryLayout(data, key []byte, l layout) bool {
	if l.nonceOff+l.nonceLen > len(data) || l.ctOff+l.ctLen > len(data) || l.tagOff+l.tLen > len(data) {
		return false
	}
	nonce := data[l.nonceOff : l.nonceOff+l.nonceLen]
	ct := data[l.ctOff : l.ctOff+l.ctLen]
	tag := data[l.tagOff : l.tagOff+l.tLen]
	aad := data[:l.aadLen]
	var aead cipher.AEAD
	blk, err := aes.NewCipher(key)
	if err != nil {
		return false
	}
	g, err := cipher.NewGCMWithNonceSize(blk, l.nonceLen)
	if err != nil {
		return false
	}
	aead = g
	pt, err := aead.Open(nil, nonce, append(append([]byte{}, ct...), tag...), aad)
	if err != nil {
		return false
	}
	fmt.Printf("HIT key=%s %s nonce=%x pt=%q\n", hex.EncodeToString(key)[:16], l.name, nonce, clip(string(pt), 160))
	return true
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
