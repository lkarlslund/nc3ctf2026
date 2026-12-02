// Command xaead cracks a small high-entropy blob with authenticated ciphers
// and VeraCrypt-shaped key derivations. A tag that verifies is a certain hit.
//
//	xaead <blob> <wordlist> [saltSpecs] [iters]
//
// saltSpecs is a comma list of b:N (first N blob bytes), t:N (last N blob
// bytes), z:N (N zero bytes), or f:file:N (first N bytes of file).
// iters is a comma list of PBKDF2 iteration counts.
package main

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"fmt"
	"hash"
	"os"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/pbkdf2"
)

type salt struct {
	name string
	b    []byte
}

func parseSalts(spec string, blob []byte) []salt {
	if spec == "" {
		spec = "b:8,b:12,b:16,b:64,z:12,z:16"
	}
	var out []salt
	for _, s := range strings.Split(spec, ",") {
		parts := strings.SplitN(s, ":", 2)
		n, _ := strconv.Atoi(parts[1])
		switch parts[0] {
		case "b":
			if n <= len(blob) {
				out = append(out, salt{"b" + parts[1], blob[:n]})
			}
		case "t":
			if n <= len(blob) {
				out = append(out, salt{"t" + parts[1], blob[len(blob)-n:]})
			}
		case "z":
			out = append(out, salt{"z" + parts[1], make([]byte, n)})
		case "f":
			fs := strings.SplitN(parts[1], ":", 2)
			b, err := os.ReadFile(fs[0])
			if err != nil {
				continue
			}
			n, _ := strconv.Atoi(fs[1])
			if n > len(b) {
				n = len(b)
			}
			out = append(out, salt{"f:" + fs[0] + ":" + fs[1], b[:n]})
		}
	}
	return out
}

// candidate key material plus a suggested AEAD nonce taken from the blob.
type key struct {
	name string
	k    []byte
}

func derive(pw string, s salt, iters []int) []key {
	var out []key
	add := func(n string, b []byte) {
		if len(b) == 16 || len(b) == 32 {
			out = append(out, key{n, b})
		}
	}
	h := func(f func() hash.Hash, data []byte) []byte {
		m := f()
		m.Write(data)
		return m.Sum(nil)
	}
	pb := func(f func() hash.Hash, n int) []byte {
		return pbkdf2.Key([]byte(pw), s.b, n, 32, f)
	}
	for _, it := range iters {
		add("p512-"+strconv.Itoa(it)+"-"+s.name, pb(sha512.New, it))
		add("p256-"+strconv.Itoa(it)+"-"+s.name, pb(sha256.New, it))
	}
	add("sha256-"+s.name, h(sha256.New, append([]byte(pw), s.b...)))
	s512 := h(sha512.New, []byte(pw))
	add("sha512", s512[:32])
	add("sha512lo", s512[32:])
	add("sha256", h(sha256.New, []byte(pw)))
	mac := hmac.New(sha256.New, s.b)
	mac.Write([]byte(pw))
	add("hmac256-"+s.name, mac.Sum(nil))
	return out
}

func nonceCandidates(blob []byte, tail []byte) [][2]string {
	var out [][2]string
	if len(blob) >= 12 {
		out = append(out, [2]string{"b12", string(blob[:12])})
		out = append(out, [2]string{"t12", string(blob[len(blob)-12:])})
	}
	if len(blob) >= 8 {
		out = append(out, [2]string{"b8", string(blob[:8])})
		out = append(out, [2]string{"t8", string(blob[len(blob)-8:])})
	}
	if len(tail) >= 12 {
		out = append(out, [2]string{"k12", string(tail[:12])})
	}
	out = append(out, [2]string{"z12", string(make([]byte, 12))})
	return out
}

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: xaead <blob> <wordlist> [saltSpecs] [iters]")
		os.Exit(1)
	}
	blob, err := os.ReadFile(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	f, err := os.Open(os.Args[2])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer f.Close()
	var pws []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if s := strings.TrimSpace(sc.Text()); s != "" {
			pws = append(pws, s)
		}
	}
	salts := parseSalts("", blob)
	if len(os.Args) > 3 && os.Args[3] != "-" {
		salts = parseSalts(os.Args[3], blob)
	}
	iters := []int{500000, 10000, 2048, 1000}
	if len(os.Args) > 4 && os.Args[4] != "-" {
		iters = nil
		for _, s := range strings.Split(os.Args[4], ",") {
			n, _ := strconv.Atoi(s)
			if n > 0 {
				iters = append(iters, n)
			}
		}
	}
	// The container salt is the strongest VeraCrypt-shaped salt.
	if kb, err := os.ReadFile("tmp/strongbox/keys.bin"); err == nil && len(kb) >= 64 {
		salts = append(salts, salt{"keys64", kb[:64]}, salt{"keys32", kb[:32]})
	}

	var wg sync.WaitGroup
	jobs := make(chan string)
	found := 0
	workers := 32
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for pw := range jobs {
				for _, s := range salts {
					for _, kk := range derive(pw, s, iters) {
						try(pw, s.name, kk, blob)
					}
				}
			}
		}()
	}
	for _, p := range pws {
		jobs <- p
	}
	close(jobs)
	wg.Wait()
	fmt.Printf("done: %d passwords, %d salts, %d iters, %d hits\n", len(pws), len(salts), len(iters), found)
}

func try(pw, saltName string, kk key, blob []byte) {
	blk, err := aes.NewCipher(kk.k)
	if err != nil {
		return
	}
	g, err := cipher.NewGCM(blk)
	if err != nil {
		return
	}
	for _, nc := range nonceCandidates(blob, kk.k) {
		n := []byte(nc[1])
		if len(n) != 12 || 12+16 > len(blob) {
			continue
		}
		if pt, err := g.Open(nil, n, blob[12:], nil); err == nil {
			report(pw, saltName, kk.name, "aes-gcm", nc[0], pt)
		}
		if cc, err := chacha20poly1305.New(kk.k); err == nil {
			if pt, err := cc.Open(nil, n, blob[12:], nil); err == nil {
				report(pw, saltName, kk.name, "chachapoly", nc[0], pt)
			}
		}
	}
	// ChaCha20-Poly1305 with the 8-byte original nonce: prefix four zero bytes.
	if len(blob) > 8+16 {
		n := make([]byte, 12)
		copy(n[4:], blob[:8])
		if cc, err := chacha20poly1305.New(kk.k); err == nil {
			if pt, err := cc.Open(nil, n, blob[8:], nil); err == nil {
				report(pw, saltName, kk.name, "chachapoly8", "b8", pt)
			}
		}
		copy(n[4:], blob[len(blob)-8:])
		if cc, err := chacha20poly1305.New(kk.k); err == nil {
			if pt, err := cc.Open(nil, n, blob[:len(blob)-8], nil); err == nil {
				report(pw, saltName, kk.name, "chachapoly8", "t8", pt)
			}
		}
	}
}

var mu sync.Mutex

func report(pw, saltName, keyName, mode, nonce string, pt []byte) {
	mu.Lock()
	defer mu.Unlock()
	s := string(pt)
	if len(s) > 200 {
		s = s[:200]
	}
	fmt.Printf("HIT pw=%q salt=%s key=%s mode=%s nonce=%s => %q\n", pw, saltName, keyName, mode, nonce, s)
}
