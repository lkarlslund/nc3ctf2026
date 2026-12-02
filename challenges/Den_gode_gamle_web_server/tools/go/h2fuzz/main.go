// h2fuzz speaks raw HTTP/2 to the old web server so a single HEADERS frame can
// carry oversized or split header blocks. That is where Apache's h2 module and
// libphp.so parse request data, so a fixed-size buffer shows up as a reset, a
// 500, or a changed body length.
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

// Frame types used here.
const (
	fData         = 0x0
	fHeaders      = 0x1
	fContinuation = 0x9
	fSettings     = 0x4
)

// hpackLit encodes one header field as literal, never-indexed name and value.
func hpackLit(name, value string) []byte {
	out := []byte{0x00}
	out = append(out, hpackStr(name)...)
	out = append(out, hpackStr(value)...)
	return out
}

// hpackStr writes an HPACK string with a 7-bit prefix integer length.
func hpackStr(s string) []byte {
	b := []byte{}
	n := len(s)
	for n >= 0x7f {
		b = append(b, 0x7f)
		n -= 0x7f
	}
	b = append(b, byte(n))
	return append(b, s...)
}

type frame struct {
	typ   byte
	flags byte
	body  []byte
}

func writeFrame(w io.Writer, streamID uint32, f frame) error {
	h := make([]byte, 9)
	h[0] = byte(len(f.body) >> 16)
	h[1] = byte(len(f.body) >> 8)
	h[2] = byte(len(f.body))
	h[3] = f.typ
	h[4] = f.flags
	binary.BigEndian.PutUint32(h[5:], streamID)
	if _, err := w.Write(h); err != nil {
		return err
	}
	_, err := w.Write(f.body)
	return err
}

// request sends one HEADERS block (optionally followed by CONTINUATION frames)
// and returns the response status line plus the body length.
func request(host string, hdrs [][2]string, split int, body string, pad int) (string, int, error) {
	conn, err := tls.Dial("tcp", host, &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{"h2"},
	})
	if err != nil {
		return "", 0, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(20 * time.Second))

	if _, err := conn.Write([]byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")); err != nil {
		return "", 0, err
	}
	settings := make([]byte, 0, 24)
	settings = binary.BigEndian.AppendUint16(settings, 0x3) // MAX_CONCURRENT_STREAMS
	settings = binary.BigEndian.AppendUint16(settings, 10)
	settings = binary.BigEndian.AppendUint16(settings, 0x5) // SETTINGS_MAX_FRAME_SIZE
	settings = binary.BigEndian.AppendUint16(settings, 16384)
	if err := writeFrame(conn, 0, frame{typ: fSettings, body: settings}); err != nil {
		return "", 0, err
	}

	block := []byte{}
	for _, kv := range hdrs {
		block = append(block, hpackLit(kv[0], kv[1])...)
	}

	// Split the header block across CONTINUATION frames when asked.
	chunk := len(block)
	if split > 0 && split < len(block) {
		chunk = split
	}
	first := true
	for len(block) > 0 || first {
		n := chunk
		if n > len(block) {
			n = len(block)
		}
		part := block[:n]
		block = block[n:]
		f := frame{body: part}
		if first {
			f.typ = fHeaders
			first = false
		} else {
			f.typ = fContinuation
		}
		if len(block) == 0 {
			f.flags |= 0x4 // END_HEADERS
		}
		if err := writeFrame(conn, 1, f); err != nil {
			return "", 0, err
		}
		if len(block) == 0 {
			break
		}
	}

	if body != "" {
		padded := []byte(body)
		if pad > 0 {
			padded = append(padded, byte(pad))
			padded = append(padded, make([]byte, pad)...)
			if err := writeFrame(conn, 1, frame{typ: fData, flags: 0x8, body: padded}); err != nil {
				return "", 0, err
			}
		} else if err := writeFrame(conn, 1, frame{typ: fData, flags: 0x1, body: padded}); err != nil {
			return "", 0, err
		}
	}

	// Read until the stream ends or the connection closes.
	status := ""
	total := 0
	br := bufio.NewReader(conn)
	for {
		h := make([]byte, 9)
		if _, err := io.ReadFull(br, h); err != nil {
			if status == "" {
				return "", 0, err
			}
			return status, total, nil
		}
		n := int(h[0])<<16 | int(h[1])<<8 | int(h[2])
		typ, flags := h[4], h[5]
		p := make([]byte, n)
		if n > 0 {
			if _, err := io.ReadFull(br, p); err != nil {
				if status == "" {
					return "", 0, err
				}
				return status, total, nil
			}
		}
		switch typ {
		case fHeaders, fContinuation:
			if status == "" {
				status = hpackPeek(p)
			}
			if flags&0x4 != 0 && total > 0 {
				return status, total, nil
			}
		case fData:
			total += n
			if pad > 0 && n > 0 {
				padLen := int(p[n-1])
				if padLen <= n-1 {
					total -= padLen + 1
				}
			}
			if flags&0x1 != 0 {
				return status, total, nil
			}
		}
	}
}

// hpackPeek pulls :status out of a header block encoded with literal fields,
// which is all the server echoes back. It falls back to a printable summary.
func hpackPeek(p []byte) string {
	for i := 0; i < len(p); {
		if p[i] != 0x00 {
			break
		}
		i++
		n, adv := hpackInt(p[i:])
		i += adv
		if i+n > len(p) {
			break
		}
		name := string(p[i : i+n])
		i += n
		if i >= len(p) {
			break
		}
		if p[i] != 0x00 {
			break
		}
		i++
		v, adv := hpackInt(p[i:])
		i += adv
		if i+v > len(p) {
			break
		}
		val := string(p[i : i+v])
		i += v
		if name == ":status" {
			return "HTTP/2 " + val
		}
	}
	return "?"
}

func hpackInt(p []byte) (int, int) {
	n := int(p[0] & 0x7f)
	i := 1
	if n == 0x7f {
		shift := 0
		for {
			b := p[i]
			i++
			n += int(b&0x7f) << shift
			shift += 7
			if b&0x80 == 0 {
				break
			}
		}
	}
	return n, i
}

func main() {
	host := flag.String("host", "", "host:port of the h2 service")
	only := flag.String("only", "", "only cases whose name contains this")
	flag.Parse()
	if *host == "" {
		fmt.Fprintln(os.Stderr, "usage: h2fuzz -host h:1337 [-only big]")
		os.Exit(2)
	}

	cases := []struct {
		name  string
		hdrs  [][2]string
		split int
		body  string
		pad   int
	}{
		{"baseline", [][2]string{{":method", "GET"}, {":path", "/index.php"}, {":scheme", "https"}, {":authority", "h"}}, 0, "", 0},
		{"big-path", [][2]string{{":method", "GET"}, {":path", "/index.php?" + strings.Repeat("a", 8000)}, {":scheme", "https"}, {":authority", "h"}}, 0, "", 0},
		{"big-header", [][2]string{{":method", "GET"}, {":path", "/index.php"}, {":scheme", "https"}, {":authority", "h"}, {"x-nisse", strings.Repeat("a", 4000)}}, 0, "", 0},
		{"big-cookie", [][2]string{{":method", "GET"}, {":path", "/index.php"}, {":scheme", "https"}, {":authority", "h"}, {"cookie", strings.Repeat("a", 4000) + "=1"}}, 0, "", 0},
		{"many-headers", [][2]string{{":method", "GET"}, {":path", "/index.php"}, {":scheme", "https"}, {":authority", "h"}, {"x-a", strings.Repeat("a", 200)}, {"x-b", strings.Repeat("b", 200)}, {"x-c", strings.Repeat("c", 200)}, {"x-d", strings.Repeat("d", 200)}, {"x-e", strings.Repeat("e", 200)}, {"x-f", strings.Repeat("f", 200)}}, 0, "", 0},
		{"continuation", [][2]string{{":method", "GET"}, {":path", "/index.php"}, {":scheme", "https"}, {":authority", "h"}, {"x-nisse", strings.Repeat("a", 900)}}, 64, "", 0},
		{"continuation-big", [][2]string{{":method", "GET"}, {":path", "/index.php"}, {":scheme", "https"}, {":authority", "h"}, {"x-nisse", strings.Repeat("a", 9000)}}, 2000, "", 0},
		{"post-body", [][2]string{{":method", "POST"}, {":path", "/index.php"}, {":scheme", "https"}, {":authority", "h"}, {"content-type", "application/x-www-form-urlencoded"}, {"content-length", "100"}}, 0, strings.Repeat("k", 100) + "=1", 0},
		{"post-padded", [][2]string{{":method", "POST"}, {":path", "/index.php"}, {":scheme", "https"}, {":authority", "h"}, {"content-type", "multipart/form-data; boundary=B"}, {"content-length", "60"}}, 0, "--B\r\nContent-Disposition: form-data; name=\"k\"\r\n\r\nv\r\n--B--\r\n", 7},
		{"post-padded-big", [][2]string{{":method", "POST"}, {":path", "/index.php"}, {":scheme", "https"}, {":authority", "h"}, {"content-type", "multipart/form-data; boundary=B"}, {"content-length", "600"}}, 0, "--B\r\nContent-Disposition: form-data; name=\"" + strings.Repeat("k", 500) + "\"\r\n\r\nv\r\n--B--\r\n", 63},
		{"dup-authority", [][2]string{{":method", "GET"}, {":path", "/index.php"}, {":scheme", "https"}, {":authority", "h"}, {":authority", strings.Repeat("z", 300)}}, 0, "", 0},
	}

	for _, c := range cases {
		if *only != "" && !strings.Contains(c.name, *only) {
			continue
		}
		status, n, err := request(*host, c.hdrs, c.split, c.body, c.pad)
		if err != nil {
			fmt.Printf("%-20s ERR   %v\n", c.name, shortErr(err))
			continue
		}
		fmt.Printf("%-20s %s body=%d\n", c.name, status, n)
	}
}

func shortErr(err error) string {
	s := err.Error()
	if len(s) > 80 {
		return s[:80]
	}
	return s
}
