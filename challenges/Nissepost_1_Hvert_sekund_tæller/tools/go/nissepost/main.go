// Command nissepost decodes a NissePost capture.
//
// The client generates 48 session bytes with a xorshift32 PRNG seeded from
// time(0): the first 32 bytes are the AES-256-CBC key and the last 16 are the
// IV. The capture timestamps therefore recover the key. Body and response are
// base64 of AES-256-CBC of zlib-compressed data.
package main

import (
	"bytes"
	"compress/zlib"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"os"
)

// session returns the 48 PRNG bytes for a given seed, matching the client loop
// x ^= x<<13; x ^= x>>17; x ^= x<<5; one byte per step.
func session(seed uint32) []byte {
	out := make([]byte, 48)
	x := seed
	for i := range out {
		x ^= x << 13
		x ^= x >> 17
		x ^= x << 5
		out[i] = byte(x)
	}
	return out
}

func decode(b64 []byte, seed uint32) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(b64)))
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 || len(raw)%aes.BlockSize != 0 {
		return nil, fmt.Errorf("bad ciphertext length %d", len(raw))
	}
	s := session(seed)
	blk, err := aes.NewCipher(s[:32])
	if err != nil {
		return nil, err
	}
	plain := make([]byte, len(raw))
	cipher.NewCBCDecrypter(blk, s[32:]).CryptBlocks(plain, raw)
	zr, err := zlib.NewReader(bytes.NewReader(plain))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	return io.ReadAll(zr)
}

// exchange is one client request and its response, both base64.
type exchange struct {
	seedHint uint32 // capture second of the request
	sessKey  []byte // base64 RSA-OAEP of the 48 session bytes
	body     []byte // base64 AES blob
	resp     []byte // base64 AES blob
}

// sessions walks a pcap and pairs each POST /api/v1/julepost with the response
// on the same connection.
func sessions(path string) ([]exchange, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(data) < 24 {
		return nil, fmt.Errorf("short pcap")
	}
	le := binary.LittleEndian
	be := binary.BigEndian
	if le.Uint32(data[:4]) != 0xa1b2c3d4 {
		return nil, fmt.Errorf("unsupported pcap magic %08x", le.Uint32(data[:4]))
	}
	// Sessions are keyed by the unordered port pair, since both ends are
	// loopback. Direction comes from the payload, not the port numbers.
	type pair [2]uint16 // low port, high port
	var (
		out    []exchange
		stream = map[pair]int{}
		bufs   = map[[3]uint16][]byte{}
	)
	off := 24
	for off+16 <= len(data) {
		incl := le.Uint32(data[off+8:])
		ts := le.Uint32(data[off:])
		if off+16+int(incl) > len(data) {
			break
		}
		p := data[off+16 : off+16+int(incl)]
		off += 16 + int(incl)
		if len(p) < 34 || be.Uint16(p[12:14]) != 0x0800 {
			continue
		}
		ihl := int(p[14]&0x0f) * 4
		ip := 14 + ihl
		if len(p) < ip+20 || p[23] != 6 { // TCP
			continue
		}
		sport := be.Uint16(p[ip+0 : ip+2])
		dport := be.Uint16(p[ip+2 : ip+4])
		if le.Uint16(p[20:22])&0x1fff != 0 { // skip IP fragments
			continue
		}
		thl := int(p[ip+12]>>4) * 4
		payload := p[ip+thl:]
		if len(payload) == 0 {
			continue
		}
		lo, hi := sport, dport
		if lo > hi {
			lo, hi = hi, lo
		}
		c := pair{lo, hi}
		id, ok := stream[c]
		if !ok {
			id = len(out)
			stream[c] = id
			out = append(out, exchange{seedHint: ts})
		}
		e := &out[id]
		if ts < e.seedHint {
			e.seedHint = ts
		}
		k := [3]uint16{lo, hi, 0}
		if sport == lo {
			k[2] = 1 // client to server
		}
		bufs[k] = append(bufs[k], payload...)
	}
	// Attach the parsed request and response payloads.
	for k, b := range bufs {
		id, ok := stream[pair{k[0], k[1]}]
		if !ok {
			continue
		}
		e := &out[id]
		head, body, ok := splitHTTP(b)
		if !ok {
			continue
		}
		body = bytes.TrimRight(body, "\r\n")
		switch {
		case bytes.HasPrefix(head, []byte("POST ")):
			e.sessKey = headerValue(head, "X-Session-Key:")
			e.body = body
		case bytes.HasPrefix(head, []byte("HTTP/")):
			e.resp = body
		}
	}
	var keep []exchange
	for _, e := range out {
		if len(e.body) > 0 || len(e.resp) > 0 {
			keep = append(keep, e)
		}
	}
	return keep, nil
}

// splitHTTP returns the header block and the body after the blank line.
func splitHTTP(b []byte) (head, body []byte, ok bool) {
	i := bytes.Index(b, []byte("\r\n\r\n"))
	if i < 0 {
		return nil, nil, false
	}
	return b[:i], b[i+4:], true
}

func headerValue(head []byte, name string) []byte {
	for _, line := range bytes.Split(head, []byte("\r\n")) {
		if bytes.HasPrefix(line, []byte(name)) {
			return bytes.TrimSpace(line[len(name):])
		}
	}
	return nil
}

func main() {
	pcap := flag.String("pcap", "", "capture file")
	window := flag.Int("window", 3, "seconds to try around the capture time")
	seed := flag.Uint64("seed", 0, "try one exact seed instead of the capture time")
	flag.Parse()
	if *pcap == "" {
		fmt.Fprintln(os.Stderr, "usage: nissepost -pcap julepost.pcap")
		os.Exit(2)
	}
	list, err := sessions(*pcap)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	for i, e := range list {
		fmt.Printf("=== exchange %d  ts=%d  sesskey=%d b64  body=%d b64  resp=%d b64\n",
			i, e.seedHint, len(e.sessKey), len(e.body), len(e.resp))
		seeds := []uint32{}
		if *seed != 0 {
			seeds = append(seeds, uint32(*seed))
		} else {
			for d := -*window; d <= *window; d++ {
				seeds = append(seeds, e.seedHint+uint32(d))
			}
		}
		for _, s := range seeds {
			req, err1 := decode(e.body, s)
			resp, err2 := decode(e.resp, s)
			if err1 != nil && err2 != nil {
				continue
			}
			fmt.Printf("  seed=%d %v\n", s, session(s)[:8])
			if err1 == nil {
				fmt.Printf("  request: %s\n", req)
			}
			if err2 == nil {
				fmt.Printf("  response: %s\n", resp)
			}
			break
		}
	}
}
