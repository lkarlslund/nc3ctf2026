// Command h2sweep talks HTTP/2 frames to the old web server by hand, so one
// connection can carry split CONTINUATION frames, oversized headers, and padded
// DATA frames. Those are the request shapes libphp.so and mod_http2 parse into
// fixed buffers, so the response tells us which shapes the server handles.
package main

import (
	"bufio"
	"crypto/tls"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

type shape struct {
	name    string
	headers [][2]string
	chunk   int // split the HEADERS block into CONTINUATION frames of this size
	pad     int // pad the DATA frame by this many bytes
	body    string
}

// lit encodes one header field as a literal, never indexed, no Huffman.
func lit(name, value string) []byte {
	b := []byte{0x00}
	b = append(b, hpackInt(len(name))...)
	b = append(b, name...)
	b = append(b, hpackInt(len(value))...)
	return append(b, value...)
}

// hpackInt encodes a length with a 7-bit integer prefix.
func hpackInt(n int) []byte {
	if n < 0x7f {
		return []byte{byte(n)}
	}
	b := []byte{0x7f}
	n -= 0x7f
	for n >= 0x80 {
		b = append(b, byte(n&0x7f|0x80))
		n >>= 7
	}
	return append(b, byte(n))
}

func frame(typ byte, flags byte, stream uint32, body []byte) []byte {
	h := []byte{byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body)), typ, flags}
	s := make([]byte, 4)
	binary.BigEndian.PutUint32(s, stream)
	return append(append(h, s...), body...)
}

func main() {
	host := flag.String("host", "", "host:port, e.g. h:1337")
	only := flag.String("only", "", "only shapes whose name contains this")
	flag.Parse()
	if *host == "" {
		fmt.Fprintln(os.Stderr, "usage: h2sweep -host h:1337 [-only cont]")
		os.Exit(2)
	}

	base := [][2]string{{":method", "GET"}, {":scheme", "https"}, {":authority", "h"}, {":path", "/index.php"}}
	with := func(extra ...[2]string) [][2]string {
		h := append([][2]string{}, base...)
		return append(h, extra...)
	}
	post := func(n int) [][2]string {
		return with([2]string{"content-type", "multipart/form-data; boundary=B"},
			[2]string{"content-length", fmt.Sprint(40 + n)})
	}

	shapes := []shape{
		{"plain", base, 0, 0, ""},
		{"cookie-long", with([2]string{"cookie", strings.Repeat("c", 2000) + "=1"}), 0, 0, ""},
		{"ua-long", with([2]string{"user-agent", strings.Repeat("u", 4000)}), 0, 0, ""},
		{"many", with([2]string{"x-a", strings.Repeat("a", 300)}, [2]string{"x-b", strings.Repeat("b", 300)}, [2]string{"x-c", strings.Repeat("c", 300)}, [2]string{"x-d", strings.Repeat("d", 300)}, [2]string{"x-e", strings.Repeat("e", 300)}), 0, 0, ""},
		{"cont-64", with([2]string{"x-long", strings.Repeat("z", 900)}), 64, 0, ""},
		{"cont-7", with([2]string{"x-long", strings.Repeat("z", 300)}), 7, 0, ""},
		{"cont-huge", with([2]string{"x-long", strings.Repeat("z", 8000)}), 3000, 0, ""},
		{"path-long", with([2]string{":path", "/index.php?" + strings.Repeat("q", 4000)}), 0, 0, ""},
		{"mp-long-name", post(200), 0, 0, "--B\r\nContent-Disposition: form-data; name=\"" + strings.Repeat("k", 200) + "\"\r\n\r\nv\r\n--B--\r\n"},
		{"mp-long-file", post(2000), 0, 0, "--B\r\nContent-Disposition: form-data; name=\"k\"; filename=\"" + strings.Repeat("f", 2000) + "\"\r\n\r\nv\r\n--B--\r\n"},
		{"mp-pad", post(20), 0, 31, "--B\r\nContent-Disposition: form-data; name=\"k\"\r\n\r\nv\r\n--B--\r\n"},
		{"mp-pad-max", post(20), 0, 255, "--B\r\nContent-Disposition: form-data; name=\"k\"\r\n\r\nv\r\n--B--\r\n"},
	}

	for _, sh := range shapes {
		if *only != "" && !strings.Contains(sh.name, *only) {
			continue
		}
		conn, err := tls.Dial("tcp", *host, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}})
		if err != nil {
			fmt.Printf("%-14s dial %v\n", sh.name, err)
			continue
		}
		conn.SetDeadline(time.Now().Add(15 * time.Second))
		if _, err := conn.Write([]byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")); err != nil {
			fmt.Printf("%-14s preface %v\n", sh.name, err)
			conn.Close()
			continue
		}
		settings := []byte{}
		for _, kv := range [][2]uint16{{0x3, 12}, {0x4, 65535}, {0x5, 16384}} {
			var b [4]byte
			binary.BigEndian.PutUint16(b[0:2], kv[0])
			binary.BigEndian.PutUint16(b[2:4], kv[1])
			settings = append(settings, b[:]...)
		}
		if _, err := conn.Write(frame(0x4, 0, 0, settings)); err != nil {
			fmt.Printf("%-14s settings %v\n", sh.name, err)
			conn.Close()
			continue
		}

		block := []byte{}
		for _, kv := range sh.headers {
			block = append(block, lit(kv[0], kv[1])...)
		}
		chunk := sh.chunk
		if chunk <= 0 || chunk > len(block) {
			chunk = len(block)
		}
		rest := block
		first := true
		ok := true
		for len(rest) > 0 {
			n := len(rest)
			if n > chunk {
				n = chunk
			}
			part := rest[:n]
			rest = rest[n:]
			typ := byte(0x1)
			var flags byte
			if !first {
				typ = 0x9
			}
			if len(rest) == 0 {
				flags |= 0x4
			}
			if _, err := conn.Write(frame(typ, flags, 1, part)); err != nil {
				fmt.Printf("%-14s headers %v\n", sh.name, err)
				ok = false
				break
			}
			first = false
		}
		if ok && sh.body != "" {
			body := []byte(sh.body)
			var flags byte
			if sh.pad > 0 {
				flags |= 0x8
				body = append([]byte{byte(sh.pad)}, body...)
				body = append(body, make([]byte, sh.pad)...)
			}
			flags |= 0x1
			if _, err := conn.Write(frame(0x0, flags, 1, body)); err != nil {
				fmt.Printf("%-14s data %v\n", sh.name, err)
				ok = false
			}
		}
		if !ok {
			conn.Close()
			continue
		}

		br := bufio.NewReader(conn)
		got := []string{}
		total := 0
		for len(got) < 6 {
			h := make([]byte, 9)
			if _, err := io.ReadFull(br, h); err != nil {
				got = append(got, "eof:"+err.Error())
				break
			}
			n := int(h[0])<<16 | int(h[1])<<8 | int(h[2])
			typ, flags := h[3], h[4]
			p := make([]byte, n)
			if n > 0 {
				if _, err := io.ReadFull(br, p); err != nil {
					got = append(got, "partial")
					break
				}
			}
			switch typ {
			case 0x0:
				total += n
			case 0x1, 0x9:
				got = append(got, fmt.Sprintf("hdr(%d,%#x)", n, flags))
			case 0x3:
				code := 0
				if n >= 4 {
					code = int(binary.BigEndian.Uint32(p[:4]))
				}
				got = append(got, fmt.Sprintf("RST=%d", code))
			case 0x7:
				code := 0
				if n >= 4 {
					code = int(binary.BigEndian.Uint32(p[:4]))
				}
				got = append(got, fmt.Sprintf("GOAWAY=%d", code))
			default:
				got = append(got, fmt.Sprintf("t%d(%d)", typ, n))
			}
			if typ == 0x0 && flags&0x1 != 0 {
				break
			}
		}
		conn.Close()
		fmt.Printf("%-14s %v bytes=%d\n", sh.name, got, total)
	}
}
