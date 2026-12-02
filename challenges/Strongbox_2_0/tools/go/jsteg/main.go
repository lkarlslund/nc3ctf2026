// Command jsteg extracts the least-significant bits of the quantised DCT
// coefficients of a baseline JPEG, the classic JSteg steganography layout.
//
// The Strongbox 2.0 PROGRESS.JPG has no DQT or SOS marker, so the decoder
// injects standard tables and a 3-component 1x1 scan, matching what libjpeg
// produces for a plain grayscale image saved as YCbCr 4:4:4.
//
// Usage:
//
//	jsteg <image.jpg> [out-prefix]
package main

import (
	"fmt"
	"os"
)

type huff struct {
	firstCode  [17]int
	maxCode    [17]int
	firstIndex [17]int
	val        []byte
}

func buildHuff(bits []byte, vals []byte) *huff {
	h := &huff{val: vals}
	code := 0
	k := 0
	for l := 1; l <= 16; l++ {
		h.firstCode[l] = code
		h.firstIndex[l] = k
		code += int(bits[l-1])
		h.maxCode[l] = code - 1
		k += int(bits[l-1])
		code <<= 1
	}
	return h
}

type reader struct {
	b   []byte
	i   int
	bit int
	cur uint32
	n   int
}

func (r *reader) getBits(n int) int {
	for r.n < n {
		if r.i >= len(r.b) {
			return 0
		}
		b := r.b[r.i]
		r.i++
		if b == 0xFF {
			_ = r.b[r.i]
			r.i++
		}
		r.cur = r.cur<<8 | uint32(b)
		r.n += 8
	}
	r.n -= n
	v := int(r.cur>>uint(r.n)) & (1<<uint(n) - 1)
	r.cur &= 1<<uint(r.n) - 1
	return v
}

func (r *reader) decode(h *huff) int {
	code := 0
	for l := 1; l <= 16; l++ {
		code = code<<1 | r.getBits(1)
		if code >= h.firstCode[l] && code <= h.maxCode[l] {
			return int(h.val[h.firstIndex[l]+code-h.firstCode[l]])
		}
	}
	return -1
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: jsteg <image.jpg> [out-prefix]")
		os.Exit(2)
	}
	b, err := os.ReadFile(os.Args[1])
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	prefix := "lsb"
	if len(os.Args) > 2 {
		prefix = os.Args[2]
	}

	tables := map[byte]*huff{}
	var scanStart int
	w, ht := 0, 0
	for i := 0; i < len(b)-1; {
		if b[i] != 0xFF {
			i++
			continue
		}
		m := b[i+1]
		switch {
		case m == 0xC0: // SOF0
			ht = int(b[i+5])<<8 | int(b[i+6])
			w = int(b[i+7])<<8 | int(b[i+8])
			i += 2 + (int(b[i+2])<<8 | int(b[i+3]))
		case m == 0xC4: // DHT
			ln := int(b[i+2])<<8 | int(b[i+3])
			payload := b[i+4 : i+2+ln]
			id := payload[0]
			bits := payload[1:17]
			vals := payload[17:]
			tables[id] = buildHuff(bits, vals)
			i += 2 + ln
			scanStart = i
		case m == 0xDA: // SOS
			ln := int(b[i+2])<<8 | int(b[i+3])
			scanStart = i + 2 + ln
			i = scanStart
		default:
			if m >= 0xD0 && m <= 0xD7 || m == 0x01 || m == 0xD8 {
				i += 2
				continue
			}
			ln := int(b[i+2])<<8 | int(b[i+3])
			i += 2 + ln
		}
	}
	fmt.Printf("size %dx%d tables:", w, ht)
	for id := range tables {
		fmt.Printf(" %02x", id)
	}
	fmt.Printf(" scan@%d\n", scanStart)
	dc := tables[0x00]
	ac := tables[0x10]
	if dc == nil || ac == nil {
		fmt.Println("missing standard luma tables")
		os.Exit(1)
	}
	r := &reader{b: b[scanStart:]}
	mcuW := (w + 7) / 8
	mcuH := (ht + 7) / 8
	nMCU := mcuW * mcuH
	fmt.Println("mcus:", nMCU)

	var dcBits, acBits, allBits, nzBits, dcValB, acValB []byte
	var curByte [4]byte
	var bitPos [4]int
	push := func(slot int, bit int) {
		curByte[slot] = curByte[slot]<<1 | byte(bit&1)
		bitPos[slot]++
		if bitPos[slot] == 8 {
			switch slot {
			case 0:
				dcBits = append(dcBits, curByte[0])
			case 1:
				acBits = append(acBits, curByte[1])
			case 2:
				allBits = append(allBits, curByte[2])
			case 3:
				nzBits = append(nzBits, curByte[3])
			}
			curByte[slot] = 0
			bitPos[slot] = 0
		}
	}

	for m := 0; m < nMCU; m++ {
		blockNonZero := false
		for c := 0; c < 3; c++ {
			// DC
			t := r.decode(dc)
			dcVal := 0
			if t > 0 {
				v := r.getBits(t)
				if v < 1<<uint(t-1) {
					v -= (1 << uint(t)) - 1
				}
				dcVal = v
			}
			push(0, dcVal&1)
			push(2, dcVal&1)
			dcValB = append(dcValB, byte(dcVal&0xff))
			// AC
			k := 1
			for k <= 63 {
				rs := r.decode(ac)
				if rs < 0 {
					break
				}
				run := rs >> 4
				sz := rs & 0x0f
				if sz == 0 && run == 0 {
					break // EOB
				}
				if sz == 0 {
					k += 16 // ZRL
					continue
				}
				k += run
				v := r.getBits(sz)
				if v < 1<<uint(sz-1) {
					v -= (1 << uint(sz)) - 1
				}
				push(1, v&1)
				push(2, v&1)
				acValB = append(acValB, byte(v&0xff))
				if v != 0 {
					blockNonZero = true
				}
				k++
			}
		}
		if blockNonZero {
			push(3, 1)
		} else {
			push(3, 0)
		}
		if r.i >= len(r.b)-2 {
			fmt.Println("scan exhausted at mcu", m)
			break
		}
	}
	for _, v := range []struct {
		name string
		data []byte
	}{{"dc", dcBits}, {"ac", acBits}, {"all", allBits}, {"nz", nzBits}, {"dcv", dcValB}, {"acv", acValB}} {
		out := prefix + "_" + v.name + ".bin"
		if err := os.WriteFile(out, v.data, 0o644); err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		fmt.Printf("%-4s %d bytes -> %s\n", v.name, len(v.data), out)
	}
}
