// xc cracks a high-entropy blob that was written over a JPEG's XMP packet (or
// any other carrier) by trying many key derivations and cipher modes per
// candidate password.
//
//	xc <blob> <wordlist> [starts=0,16,196] [lens=0,32,64,256,272,1024,2048,2720]
//
// A length of 0 means "to the end of the file". AEAD modes report on tag
// verification; the stream and block modes report when the plaintext is
// printable ASCII.
package main

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rc4"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"fmt"
	"hash"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/pbkdf2"
	"golang.org/x/crypto/scrypt"
	"golang.org/x/crypto/twofish"
)

type region struct {
	off, len int
}

type keys struct {
	name string
	k    []byte // 16/32-byte symmetric key
	k2   []byte // second 32 bytes, for XTS tweaks
}

func derivs(pw string, blob []byte) []keys {
	s16, s64 := blob[:16], blob[:64]
	var out []keys
	add := func(n string, b []byte) {
		out = append(out, keys{n, b, nil})
	}
	sum := func(h hash.Hash, b []byte) []byte {
		h.Reset()
		h.Write(b)
		return h.Sum(nil)
	}
	s256 := sum(sha256.New(), []byte(pw))
	add("sha256", s256)
	s512 := sum(sha512.New(), []byte(pw))
	add("sha512", s512[:32])
	add("sha1", sum(sha1.New(), []byte(pw)))
	add("md5", sum(md5.New(), []byte(pw)))
	raw := make([]byte, 32)
	copy(raw, pw)
	add("raw", raw)
	add("sha256+iv", sum(sha256.New(), append([]byte(pw), s16...)))
	add("pbkdf2-100k", pbkdf2.Key([]byte(pw), s16, 100000, 32, sha256.New))
	add("pbkdf2-4k", pbkdf2.Key([]byte(pw), s16, 4096, 32, sha256.New))
	sc, _ := scrypt.Key([]byte(pw), s16, 16384, 8, 1, 32)
	add("scrypt", sc)
	// VeraCrypt shape: PBKDF2-HMAC-SHA512 over the container salt.
	for _, it := range []int{500000, 2048, 15000} {
		k := pbkdf2.Key([]byte(pw), s64, it, 64, sha512.New)
		out = append(out, keys{"pbkdf2-sha512-" + strconv.Itoa(it), k[:32], k[32:]})
	}
	return out
}

func printable(b []byte) bool {
	if len(b) < 16 {
		return false
	}
	ok := 0
	for _, c := range b {
		if c == '\n' || c == '\r' || c == '\t' || (c >= 32 && c < 127) {
			ok++
		}
	}
	return ok*10 >= len(b)*9
}

func unpad(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	n := int(b[len(b)-1])
	if n == 0 || n > 16 || n > len(b) {
		return nil
	}
	for _, c := range b[len(b)-n:] {
		if int(c) != n {
			return nil
		}
	}
	return b[:len(b)-n]
}

func gfMul(b []byte) {
	// XTS alpha multiply in GF(2^128), little-endian, reduction x^128+x^7+x^2+x+1
	carry := byte(0)
	for i := range b {
		next := b[i] >> 7
		b[i] = b[i]<<1 | carry
		carry = next
	}
	if carry != 0 {
		b[0] ^= 0x87
	}
}

func xtsUnit(key, tweakKey, data []byte) []byte {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil
	}
	tk, err := aes.NewCipher(tweakKey)
	if err != nil {
		return nil
	}
	tweak := make([]byte, 16)
	tk.Encrypt(tweak, tweak)
	out := make([]byte, len(data))
	xx := make([]byte, 16)
	for off := 0; off+16 <= len(data); off += 16 {
		for i := 0; i < 16; i++ {
			xx[i] = data[off+i] ^ tweak[i]
		}
		blk.Encrypt(xx, xx)
		for i := 0; i < 16; i++ {
			out[off+i] = xx[i] ^ tweak[i]
		}
		gfMul(tweak)
	}
	return out
}

func newBlock(name string, key []byte) (cipher.Block, error) {
	switch name {
	case "twofish":
		return twofish.NewCipher(key)
	}
	return aes.NewCipher(key)
}

type hit struct {
	cand, mode, key string
	off, len        int
	text            string
}

func tryAll(blob []byte, cand string, kk keys, regs []region) []hit {
	var hits []hit
	emit := func(mode string, off, n int, p []byte) {
		if printable(p) {
			s := string(p)
			if len(s) > 120 {
				s = s[:120]
			}
			hits = append(hits, hit{cand, mode, kk.name, off, n, s})
		}
	}
	for _, r := range regs {
		seg := blob[r.off : r.off+r.len]
		for _, cipherName := range []string{"aes", "twofish"} {
			key := kk.k
			if cipherName != "aes" && len(key) != 32 {
				continue
			}
			blk, err := newBlock(cipherName, key)
			if err != nil {
				continue
			}
			bs := blk.BlockSize()
			if len(seg) > 2*bs {
				iv := seg[:bs]
				ct := seg[bs:]
				ct = ct[:len(ct)/bs*bs]
				p := make([]byte, len(ct))
				cipher.NewCBCDecrypter(blk, iv).CryptBlocks(p, ct)
				if u := unpad(p); u != nil {
					emit(cipherName+"-cbc-selfiv", r.off, r.len, u)
				}
				p2 := make([]byte, len(ct))
				cipher.NewCTR(blk, iv).XORKeyStream(p2, ct)
				emit(cipherName+"-ctr-selfiv", r.off, r.len, p2)
			}
			if len(seg)%bs == 0 && len(seg) >= bs {
				p := make([]byte, len(seg))
				cipher.NewCBCDecrypter(blk, make([]byte, bs)).CryptBlocks(p, seg)
				if u := unpad(p); u != nil {
					emit(cipherName+"-cbc-zeroiv", r.off, r.len, u)
				}
			}
		}
		if len(kk.k2) == 32 {
			emit("xts", r.off, r.len, xtsUnit(kk.k, kk.k2, seg))
		}
		if len(seg) > 28 && okKeyLen(len(kk.k)) {
			if a, err := cipher.NewGCM(mustAES(kk.k)); err == nil {
				if p, err := a.Open(nil, seg[:12], seg[12:], nil); err == nil {
					emit("aes-gcm-tag", r.off, r.len, p)
				}
			}
			if len(seg) > 28 {
				if a, err := chacha20poly1305.New(kk.k); err == nil && len(seg) > 12+chacha20poly1305.Overhead {
					if p, err := a.Open(nil, seg[:12], seg[12:], nil); err == nil {
						emit("chachapoly-tag", r.off, r.len, p)
					}
				}
			}
		}
		if len(seg) > 12 && okKeyLen(len(kk.k)) {
			c, err := chacha20.NewUnauthenticatedCipher(kk.k, seg[:12])
			if err == nil {
				p := make([]byte, len(seg)-12)
				c.XORKeyStream(p, seg[12:])
				emit("chacha20-selfiv", r.off, r.len, p)
			}
			c2, err := chacha20.NewUnauthenticatedCipher(kk.k, append(seg[:8], 0, 0, 0, 0))
			if err == nil {
				p := make([]byte, len(seg)-8)
				c2.XORKeyStream(p, seg[8:])
				emit("chacha20-8iv", r.off, r.len, p)
			}
		}
		if len(seg) > 768 {
			if c, err := rc4.NewCipher(kk.k); err == nil {
				c.XORKeyStream(make([]byte, 768), seg[:768])
				p := make([]byte, len(seg)-768)
				c.XORKeyStream(p, seg[768:])
				emit("rc4-drop768", r.off, r.len, p)
			}
		}
	}
	return hits
}

func okKeyLen(n int) bool { return n == 16 || n == 24 || n == 32 }

func mustAES(key []byte) cipher.Block {
	b, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	return b
}

func main() {
	if len(os.Args) < 3 {
		fmt.Println("usage: xc <blob> <wordlist> [starts] [lens]")
		os.Exit(2)
	}
	blob, err := os.ReadFile(os.Args[1])
	if err != nil {
		panic(err)
	}
	starts := []int{0, 16, 196}
	if len(os.Args) > 3 && os.Args[3] != "-" {
		starts = parseInts(os.Args[3])
	}
	lens := []int{0, 32, 64, 256, 272, 1024, 2048, 2720}
	if len(os.Args) > 4 && os.Args[4] != "-" {
		lens = parseInts(os.Args[4])
	}
	var regs []region
	seen := map[[2]int]bool{}
	for _, s := range starts {
		if s >= len(blob) {
			continue
		}
		for _, l := range lens {
			n := l
			if n == 0 {
				n = len(blob) - s
			}
			if n < 16 || s+n > len(blob) || seen[[2]int{s, n}] {
				continue
			}
			seen[[2]int{s, n}] = true
			regs = append(regs, region{s, n})
		}
	}
	f, err := os.Open(os.Args[2])
	if err != nil {
		panic(err)
	}
	defer f.Close()
	var cands []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if s := strings.TrimSpace(sc.Text()); s != "" {
			cands = append(cands, s)
		}
	}
	fmt.Printf("blob %d bytes, %d candidates, %d regions\n", len(blob), len(cands), len(regs))

	nw := runtime.NumCPU()
	ch := make(chan int)
	var mu sync.Mutex
	var found []hit
	var wg sync.WaitGroup
	for i := 0; i < nw; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range ch {
				for _, kk := range derivs(cands[idx], blob) {
					for _, h := range tryAll(blob, cands[idx], kk, regs) {
						mu.Lock()
						found = append(found, h)
						mu.Unlock()
						fmt.Printf("HIT %s key=%s mode=%s off=%d len=%d %q\n", h.cand, h.key, h.mode, h.off, h.len, h.text)
					}
				}
			}
		}()
	}
	for i := range cands {
		ch <- i
	}
	close(ch)
	wg.Wait()
	fmt.Printf("done: %d hits\n", len(found))
}

func parseInts(s string) []int {
	var out []int
	for _, p := range strings.Split(s, ",") {
		v, err := strconv.Atoi(strings.TrimSpace(p))
		if err == nil {
			out = append(out, v)
		}
	}
	return out
}
