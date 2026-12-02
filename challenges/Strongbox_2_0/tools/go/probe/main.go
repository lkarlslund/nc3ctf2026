// Command probe tests VeraCrypt header slots over a range of PBKDF2 iteration
// counts (PIM values) and tries a few AES modes on an opaque blob, so the
// second layer of the Strongbox 2.0 container can be identified.
package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rc4"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"fmt"
	"hash"
	"os"
	"strconv"
	"sync"
)

func pbkdf2(h func() hash.Hash, password, salt []byte, iter, dkLen int) []byte {
	prf := hmac.New(h, password)
	bs := prf.Size()
	dk := make([]byte, 0, ((dkLen+bs-1)/bs)*bs)
	var buf, u []byte
	var blk [4]byte
	for i := 1; i <= (dkLen+bs-1)/bs; i++ {
		binary.BigEndian.PutUint32(blk[:], uint32(i))
		prf.Reset()
		prf.Write(salt)
		prf.Write(blk[:])
		u = prf.Sum(u[:0])
		buf = append(buf[:0], u...)
		for j := 1; j < iter; j++ {
			prf.Reset()
			prf.Write(u)
			u = prf.Sum(u[:0])
			for k := range buf {
				buf[k] ^= u[k]
			}
		}
		dk = append(dk, buf...)
	}
	return dk[:dkLen]
}

func xtsDecrypt(key1, key2, data []byte, unitNo uint64) []byte {
	tw, _ := aes.NewCipher(key2)
	dc, _ := aes.NewCipher(key1)
	out := make([]byte, len(data))
	tk := make([]byte, 16)
	binary.LittleEndian.PutUint64(tk[:8], unitNo)
	tw.Encrypt(tk, tk)
	for i := 0; i+16 <= len(data); i += 16 {
		for j := 0; j < 16; j++ {
			out[i+j] = data[i+j] ^ tk[j]
		}
		dc.Decrypt(out[i:i+16], out[i:i+16])
		for j := 0; j < 16; j++ {
			out[i+j] ^= tk[j]
		}
		carry := byte(0)
		for j := 0; j < 16; j++ {
			n := tk[j] >> 7
			tk[j] = tk[j]<<1 | carry
			carry = n
		}
		if carry == 1 {
			tk[0] ^= 0x87
		}
	}
	return out
}

func preview(b []byte) string {
	n := len(b)
	if n > 48 {
		n = 48
	}
	printable := 0
	for _, c := range b[:n] {
		if c >= 0x20 && c < 0x7f {
			printable++
		}
	}
	return fmt.Sprintf("%d/%d printable  %q", printable, n, b[:n])
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: probe pims <container> <pw> <hdrOff> | probe aes <file> <keyhex> [off] | probe hist <file> [off]")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "pims":
		cont, pw := os.Args[2], os.Args[3]
		off, _ := strconv.ParseInt(os.Args[4], 10, 64)
		prf := "sha512"
		if len(os.Args) > 5 {
			prf = os.Args[5]
		}
		h := sha512.New
		base := 500000
		if prf == "sha256" {
			h = sha256.New
			base = 185000
		}
		raw, err := os.ReadFile(cont)
		if err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		salt := raw[off : off+64]
		enc := raw[off+64 : off+512]
		type job struct {
			label string
			iter  int
		}
		var jobs []job
		jobs = append(jobs, job{"default", base})
		for pim := 0; pim <= 512; pim++ {
			jobs = append(jobs, job{fmt.Sprintf("pim%d(15000+1000p)", pim), 15000 + 1000*pim})
		}
		for pim := 1; pim <= 64; pim++ {
			jobs = append(jobs, job{fmt.Sprintf("pim%d(base*p)", pim), base * pim})
		}
		var mu sync.Mutex
		var wg sync.WaitGroup
		ch := make(chan job)
		for w := 0; w < 8; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for j := range ch {
					dk := pbkdf2(h, []byte(pw), salt, j.iter, 64)
					h := xtsDecrypt(dk[:32], dk[32:64], enc, 0)
					if string(h[:4]) == "VERA" || string(h[:4]) == "TRUE" {
						mu.Lock()
						fmt.Printf("HIT %s iter=%d magic=%q\n", j.label, j.iter, h[:4])
						fmt.Printf("  volsize=%d areastart=%d\n",
							binary.BigEndian.Uint64(h[100-64:108-64]),
							binary.BigEndian.Uint64(h[108-64:116-64]))
						mu.Unlock()
					}
				}
			}()
		}
		for _, j := range jobs {
			ch <- j
		}
		close(ch)
		wg.Wait()
		fmt.Println("done,", len(jobs), "tried")
	case "aes":
		b, err := os.ReadFile(os.Args[2])
		if err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		var key []byte
		key, err = decodeHex(os.Args[3])
		if err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		off := int64(0)
		if len(os.Args) > 4 {
			off, _ = strconv.ParseInt(os.Args[4], 10, 64)
		}
		data := b[off:]
		if len(data) > 64 {
			data = data[:64]
		}
		ecb, err := aes.NewCipher(key[:32])
		if err != nil {
			fmt.Println("aes:", err)
			os.Exit(1)
		}
		out := make([]byte, 48)
		ecb.Decrypt(out[:16], data[:16])
		ecb.Decrypt(out[16:32], data[16:32])
		ecb.Decrypt(out[32:48], data[32:48])
		fmt.Println("ECB :", preview(out))
		out2 := make([]byte, 48)
		prev := make([]byte, 16)
		for i := 0; i < 48; i += 16 {
			ecb.Decrypt(out2[i:i+16], data[i:i+16])
			for j := 0; j < 16; j++ {
				out2[i+j] ^= prev[j]
			}
			prev = data[i : i+16]
		}
		fmt.Println("CBC0:", preview(out2))
		ctr := cipher.NewCTR(ecb, make([]byte, 16))
		out3 := make([]byte, 48)
		ctr.XORKeyStream(out3, data[:48])
		fmt.Println("CTR0:", preview(out3))
		if len(key) >= 64 {
			fmt.Println("XTS0:", preview(xtsDecrypt(key[:32], key[32:64], data[:48], 0)))
		}
	case "xtssweep":
		// xtssweep <file> <keyhex64> [maxUnit]  -- score 32-byte window decrypts
		b, err := os.ReadFile(os.Args[2])
		if err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		key, err := decodeHex(os.Args[3])
		if err != nil || len(key) < 64 {
			fmt.Println("need 64-byte key")
			os.Exit(1)
		}
		maxUnit := 4096
		if len(os.Args) > 4 {
			maxUnit, _ = strconv.Atoi(os.Args[4])
		}
		best := []string{}
		for u := 0; u < maxUnit; u++ {
			if 32 > len(b) {
				break
			}
			out := xtsDecrypt(key[:32], key[32:64], b[0:32], uint64(u))
			printable := 0
			for _, c := range out {
				if c >= 0x20 && c < 0x7f {
					printable++
				}
			}
			if printable >= 26 {
				best = append(best, fmt.Sprintf("unit %4d %2d/32 %q", u, printable, out))
			}
		}
		for _, s := range best {
			fmt.Println(s)
		}
		fmt.Println("done, hits:", len(best))
	case "modes":
		// modes <file> <keyhex32> [off] -- try common stream modes on a blob
		b, err := os.ReadFile(os.Args[2])
		if err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		key, err := decodeHex(os.Args[3])
		if err != nil || len(key) != 32 {
			fmt.Println("need 32-byte key")
			os.Exit(1)
		}
		off := int64(0)
		if len(os.Args) > 4 {
			off, _ = strconv.ParseInt(os.Args[4], 10, 64)
		}
		data := b[off:]
		if len(data) > 64 {
			data = data[:64]
		}
		rc, _ := rc4.NewCipher(key)
		out := make([]byte, 48)
		rc.XORKeyStream(out, data[:48])
		fmt.Println("RC4   :", preview(out))
		rc2, _ := rc4.NewCipher(key)
		out2 := make([]byte, 48)
		rc2.XORKeyStream(out2, data[12:60])
		fmt.Println("RC4+12:", preview(out2))
		blk, err := aes.NewCipher(key)
		if err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		cfb := cipher.NewCFBDecrypter(blk, data[:16])
		out3 := make([]byte, 48)
		cfb.XORKeyStream(out3, data[16:64])
		fmt.Println("CFB16 :", preview(out3))
		ofb := cipher.NewOFB(blk, data[:16])
		out4 := make([]byte, 48)
		ofb.XORKeyStream(out4, data[16:64])
		fmt.Println("OFB16 :", preview(out4))
		out5 := make([]byte, 48)
		chachaXOR(key, data[:12], data[12:60], out5)
		fmt.Println("CC20  :", preview(out5))
	case "hist":
		b, err := os.ReadFile(os.Args[2])
		if err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		off := int64(0)
		if len(os.Args) > 3 {
			off, _ = strconv.ParseInt(os.Args[3], 10, 64)
		}
		b = b[off:]
		var cnt [256]int
		var lsb [2]int
		for _, c := range b {
			cnt[c]++
			lsb[c&1]++
		}
		distinct := 0
		for _, v := range cnt {
			if v > 0 {
				distinct++
			}
		}
		fmt.Println("len", len(b), "distinct", distinct)
		fmt.Println("lsb0/lsb1", lsb[0], lsb[1])
	default:
		fmt.Fprintln(os.Stderr, "unknown mode")
		os.Exit(2)
	}
}

func decodeHex(s string) ([]byte, error) {
	if len(s)%2 == 1 {
		return nil, fmt.Errorf("odd hex length")
	}
	out := make([]byte, len(s)/2)
	for i := range out {
		v, err := strconv.ParseUint(s[2*i:2*i+2], 16, 8)
		if err != nil {
			return nil, err
		}
		out[i] = byte(v)
	}
	return out, nil
}

func chachaXOR(key, nonce, in, out []byte) {
	var st [16]uint32
	st[0], st[1], st[2], st[3] = 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574
	for i := 0; i < 8; i++ {
		st[4+i] = uint32(key[4*i]) | uint32(key[4*i+1])<<8 | uint32(key[4*i+2])<<16 | uint32(key[4*i+3])<<24
	}
	st[12] = 0
	for i := 0; i < 12; i++ {
		st[13+i/4] |= uint32(nonce[i]) << (8 * (i % 4))
	}
	var blk [64]byte
	for i := 0; i < len(in); i += 64 {
		x := st
		x[12] = uint32(i / 64)
		w := x
		for r := 0; r < 10; r++ {
			quarter(&w, 0, 4, 8, 12)
			quarter(&w, 1, 5, 9, 13)
			quarter(&w, 2, 6, 10, 14)
			quarter(&w, 3, 7, 11, 15)
			quarter(&w, 0, 5, 10, 15)
			quarter(&w, 1, 6, 11, 12)
			quarter(&w, 2, 7, 8, 13)
			quarter(&w, 3, 4, 9, 14)
		}
		for j := 0; j < 16; j++ {
			binary.LittleEndian.PutUint32(blk[4*j:], w[j]+x[j])
		}
		for j := 0; j < 64 && i+j < len(in); j++ {
			out[i+j] = in[j] ^ blk[j]
		}
	}
}

func quarter(s *[16]uint32, a, b, c, d int) {
	rot := func(v uint32, n uint) uint32 { return v<<n | v>>(32-n) }
	s[a] += s[b]
	s[d] = rot(s[d]^s[a], 16)
	s[c] += s[d]
	s[b] = rot(s[b]^s[c], 12)
	s[a] += s[b]
	s[d] = rot(s[d]^s[a], 8)
	s[c] += s[d]
	s[b] = rot(s[b]^s[c], 7)
}
