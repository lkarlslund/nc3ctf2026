// Command xprobe sweeps candidate passwords against a raw blob, trying several
// key derivations and cipher modes, and reports any that yield ASCII text or
// a marker such as NC3{.
//
// Usage:
//
//	xprobe <blobfile> <wordlist> [marker]
package main

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rc4"
	"crypto/sha256"
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"
)

type hit struct {
	pw, mode string
	score    float64
	text     string
}

func printable(b []byte) (int, int) {
	ok, tot := 0, 0
	for _, c := range b {
		if c == '\n' || c == '\t' || (c >= 32 && c < 127) {
			ok++
		}
		tot++
	}
	return ok, tot
}

// keys returns the named key derivations for a password.
func keys(pw string) map[string][]byte {
	k := make(map[string][]byte, 6)
	s := sha256.Sum256([]byte(pw))
	k["sha256"] = s[:]
	saltRev := sha256.Sum256([]byte(reverse(pw)))
	k["sha256rev"] = saltRev[:]
	m := md5.Sum([]byte(pw))
	k["md5x2"] = append(m[:], m[:]...)
	p := make([]byte, 32)
	copy(p, pw)
	k["raw"] = p
	k["rawxor"] = func() []byte {
		for i := range p {
			p[i] ^= byte(i)
		}
		return p
	}()
	return k
}

func reverse(s string) string {
	b := []byte(s)
	for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
	return string(b)
}

func decrypts(data, key []byte) map[string][]byte {
	out := make(map[string][]byte, 12)
	blk, err := aes.NewCipher(key)
	if err == nil {
		ecb := make([]byte, len(data)&^15)
		for i := 0; i < len(ecb); i += 16 {
			blk.Decrypt(ecb[i:i+16], data[i:i+16])
		}
		out["aes-ecb"] = ecb
		cbc := make([]byte, len(ecb))
		cipher.NewCBCDecrypter(blk, make([]byte, 16)).CryptBlocks(cbc, data[:len(ecb)])
		out["aes-cbc0"] = cbc
		if len(data) > 32 {
			self := make([]byte, (len(data)-16)&^15)
			cipher.NewCBCDecrypter(blk, data[:16]).CryptBlocks(self, data[16:16+len(self)])
			out["aes-cbciv"] = self
		}
		ctr := make([]byte, len(data))
		cipher.NewCTR(blk, make([]byte, 16)).XORKeyStream(ctr, data)
		out["aes-ctr0"] = ctr
		if len(data) > 32 {
			ctr2 := make([]byte, len(data)-16)
			cipher.NewCTR(blk, data[:16]).XORKeyStream(ctr2, data[16:])
			out["aes-ctriv"] = ctr2
		}
	}
	if c, err := rc4.NewCipher(key); err == nil {
		s := make([]byte, len(data))
		c.XORKeyStream(s, data)
		out["rc4"] = s
	}
	if len(key) >= 16 {
		if c, err := rc4.NewCipher(key[:16]); err == nil {
			s := make([]byte, len(data))
			c.XORKeyStream(s, data)
			out["rc4lo"] = s
		}
	}
	// RC4 with the usual 768-byte KSA discard.
	if c, err := rc4.NewCipher(key); err == nil {
		disc := make([]byte, 768+len(data))
		c.XORKeyStream(disc, disc)
		out["rc4drop"] = disc[768:]
	}
	out["xorchacha"] = chacha(data, key, make([]byte, 12))
	if len(key) >= 12 {
		out["xorchacha12"] = chacha(data, key[:32%len(key)+0][:min(32, len(key))], key[:12])
	}
	return out
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// chacha is a minimal ChaCha20 keystream generator (RFC 8439).
func chacha(data, key, nonce []byte) []byte {
	var st [16]uint32
	st[0], st[1], st[2], st[3] = 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574
	for i := 0; i < 8; i++ {
		st[4+i] = uint32(key[4*i]) | uint32(key[4*i+1])<<8 | uint32(key[4*i+2])<<16 | uint32(key[4*i+3])<<24
	}
	st[12] = 0
	for i := 0; i < 3; i++ {
		st[13+i] = uint32(nonce[4*i]) | uint32(nonce[4*i+1])<<8 | uint32(nonce[4*i+2])<<16 | uint32(nonce[4*i+3])<<24
	}
	out := make([]byte, len(data))
	var blk [64]byte
	for off := 0; off < len(data); off += 64 {
		s := st
		s[12] = uint32(off / 64)
		x := s
		for i := 0; i < 10; i++ {
			quarter(&x, 0, 4, 8, 12)
			quarter(&x, 1, 5, 9, 13)
			quarter(&x, 2, 6, 10, 14)
			quarter(&x, 3, 7, 11, 15)
			quarter(&x, 0, 5, 10, 15)
			quarter(&x, 1, 6, 11, 12)
			quarter(&x, 2, 7, 8, 13)
			quarter(&x, 3, 4, 9, 14)
		}
		for i := 0; i < 16; i++ {
			var b [4]byte
			v := x[i] + s[i]
			b[0], b[1], b[2], b[3] = byte(v), byte(v>>8), byte(v>>16), byte(v>>24)
			copy(blk[4*i:], b[:])
		}
		n := copy(out[off:], blk[:])
		if n < 64 {
			break
		}
	}
	return out
}

func quarter(x *[16]uint32, a, b, c, d int) {
	x[a] += x[b]
	x[d] ^= x[a]
	x[d] = x[d]<<16 | x[d]>>16
	x[c] += x[d]
	x[b] ^= x[c]
	x[b] = x[b]<<12 | x[b]>>20
	x[a] += x[b]
	x[d] ^= x[a]
	x[d] = x[d]<<8 | x[d]>>24
	x[c] += x[d]
	x[b] ^= x[c]
	x[b] = x[b]<<7 | x[b]>>25
}

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: xprobe <blobfile> <wordlist> [marker]")
		os.Exit(1)
	}
	data, err := os.ReadFile(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	marker := "NC3{"
	if len(os.Args) > 3 {
		marker = os.Args[3]
	}
	f, err := os.Open(os.Args[2])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer f.Close()
	var pws []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		if s := strings.TrimSpace(sc.Text()); s != "" {
			pws = append(pws, s)
		}
	}

	nw := runtime.NumCPU()
	work := make(chan int)
	res := make(chan hit, 64)
	var wg sync.WaitGroup
	for w := 0; w < nw; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range work {
				pw := pws[i]
				for kn, key := range keys(pw) {
					for mn, out := range decrypts(data, key) {
						ok, tot := printable(out)
						if tot == 0 {
							continue
						}
						score := float64(ok) / float64(tot)
						if strings.Contains(string(out), marker) || score > 0.97 {
							res <- hit{pw, kn + "/" + mn, score, clip(string(out), 90)}
						}
					}
				}
			}
		}()
	}
	go func() {
		for i := range len(pws) {
			work <- i
		}
		close(work)
		wg.Wait()
		close(res)
	}()
	n := 0
	for h := range res {
		n++
		fmt.Printf("HIT %-40s %-14s score=%.3f %q\n", h.pw, h.mode, h.score, h.text)
		if n > 60 {
			break
		}
	}
	if n == 0 {
		fmt.Println("no hits")
	}
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
