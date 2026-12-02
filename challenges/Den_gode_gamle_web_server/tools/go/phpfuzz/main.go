// Command phpfuzz sweeps the shapes PHP's request parsers see and prints only
// responses that differ from the baseline (200 with a 3431-byte body).
package main

import (
	"bufio"
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

var (
	host    = flag.String("host", "", "host:port")
	family  = flag.String("family", "all", "mp,post,cookie,uri or all")
	repeats = flag.Int("repeats", 2, "how many times to resend an anomalous shape")
)

const baseline = "HTTP/1.1 200 OK"

type req struct {
	name string
	raw  string
}

func padByte(n int, c byte) string { return strings.Repeat(string(c), n) }

func post(contentType, body string, extra ...string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "POST /index.php HTTP/1.1\r\nHost: x\r\nUser-Agent: pf/1.0\r\n")
	for i := 0; i+1 < len(extra); i += 2 {
		fmt.Fprintf(&b, "%s: %s\r\n", extra[i], extra[i+1])
	}
	if contentType != "" {
		fmt.Fprintf(&b, "Content-Type: %s\r\n", contentType)
	}
	fmt.Fprintf(&b, "Content-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
	return b.String()
}

func part(headers, body string) string {
	return headers + "\r\n" + body + "\r\n"
}

// multipart builds a form with one part whose header block is a filler header of
// fillLen bytes followed by a Content-Disposition carrying nameLen/fnameLen and
// an extra header of extraLen, with a body of bodyLen bytes.
func multipart(bdry string, fillLen, nameLen, fnameLen, extraLen, bodyLen int) string {
	var b strings.Builder
	b.WriteString("--" + bdry + "\r\n")
	if fillLen > 0 {
		b.WriteString("X-Filler: " + padByte(fillLen, 'f') + "\r\n")
	}
	if extraLen > 0 {
		b.WriteString("X-Extra: " + padByte(extraLen, 'e') + "\r\n")
	}
	disp := "Content-Disposition: form-data"
	if nameLen > 0 {
		disp += "; name=\"" + padByte(nameLen, 'n') + "\""
	}
	if fnameLen > 0 {
		disp += "; filename=\"" + padByte(fnameLen, 'z') + ".dat\""
	}
	b.WriteString(disp + "\r\n")
	b.WriteString("Content-Type: application/octet-stream\r\n")

	if bodyLen > 0 {
		b.WriteString(padByte(bodyLen, 'b'))
	}
	b.WriteString("\r\n--" + bdry + "--\r\n")
	return b.String()
}

func shapes() []req {
	var out []req
	lens := []int{1, 8, 16, 31, 32, 63, 64, 127, 128, 250, 255, 256, 257, 500, 511, 512, 513,
		1000, 1023, 1024, 1025, 1300, 1400, 1407, 1408, 1500, 2000, 2047, 2048, 2049, 3000,
		4000, 4095, 4096, 4097, 5000, 5120, 6000, 8000, 8190}

	// Multipart axis: one knob at a time at buffer-relevant lengths.
	for _, n := range lens {
		out = append(out, req{fmt.Sprintf("mp_fill_%d", n), post("multipart/form-data; boundary=B", multipart("B", n, 4, 4, 0, 16))})
		out = append(out, req{fmt.Sprintf("mp_name_%d", n), post("multipart/form-data; boundary=B", multipart("B", 0, n, 4, 0, 16))})
		out = append(out, req{fmt.Sprintf("mp_fname_%d", n), post("multipart/form-data; boundary=B", multipart("B", 0, 4, n, 0, 16))})
		out = append(out, req{fmt.Sprintf("mp_extra_%d", n), post("multipart/form-data; boundary=B", multipart("B", 0, 4, 4, n, 16))})
		out = append(out, req{fmt.Sprintf("mp_body_%d", n), post("multipart/form-data; boundary=B", multipart("B", 0, 4, 4, 0, n))})
	}
	// Combined filler + extra so a long header straddles the internal buffer.
	for _, f := range []int{1300, 1400, 1500, 2000, 4000} {
		for _, e := range []int{8, 100, 600, 1100} {
			out = append(out, req{fmt.Sprintf("mp_mix_%d_%d", f, e), post("multipart/form-data; boundary=B", multipart("B", f, 4, 4, e, 100))})
		}
	}
	// Boundary lengths.
	for _, n := range []int{1, 8, 70, 71, 100, 255, 256, 1000, 4000, 8000} {
		bd := padByte(n, 'B')
		out = append(out, req{fmt.Sprintf("mp_bdry_%d", n), post("multipart/form-data; boundary="+bd, multipart(bd, 0, 4, 4, 0, 16))})
	}

	// urlencoded axis.
	for _, n := range lens {
		out = append(out, req{fmt.Sprintf("post_name_%d", n), post("application/x-www-form-urlencoded", padByte(n, 'n')+"=1")})
		out = append(out, req{fmt.Sprintf("post_val_%d", n), post("application/x-www-form-urlencoded", "k="+padByte(n, 'v'))})
		out = append(out, req{fmt.Sprintf("post_brk_%d", n), post("application/x-www-form-urlencoded", "k"+strings.Repeat("[a]", n/3+1)+"=1")})
		out = append(out, req{fmt.Sprintf("post_pct_%d", n), post("application/x-www-form-urlencoded", "k="+strings.Repeat("%41", n/3+1))})
	}

	// Cookie axis.
	for _, n := range lens {
		out = append(out, req{fmt.Sprintf("ck_sess_%d", n), post("application/x-www-form-urlencoded", "a=1", "Cookie", "PHPSESSID="+padByte(n, 's'))})
		out = append(out, req{fmt.Sprintf("ck_name_%d", n), post("application/x-www-form-urlencoded", "a=1", "Cookie", padByte(n, 'k')+"=1")})
		out = append(out, req{fmt.Sprintf("ck_multi_%d", n), post("application/x-www-form-urlencoded", "a=1", "Cookie", strings.Repeat("a=1; ", n/5+1))})
	}

	// URI axis.
	for _, n := range lens {
		out = append(out, req{fmt.Sprintf("uri_q_%d", n), fmt.Sprintf("GET /index.php?%s=1 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", padByte(n, 'q'))})
		out = append(out, req{fmt.Sprintf("uri_path_%d", n), fmt.Sprintf("GET /index.php/%s HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", padByte(n, 'p'))})
	}
	return out
}

func sendOnce(r *bufio.Reader, w io.Writer, s req) (string, int, error) {
	if _, err := io.WriteString(w, s.raw); err != nil {
		return "", 0, err
	}
	head, err := r.ReadString('\n')
	if err != nil {
		return "", 0, err
	}
	n, _ := io.Copy(io.Discard, r)
	return strings.TrimSpace(head), int(n), nil
}

func main() {
	flag.Parse()
	if *host == "" {
		fmt.Fprintln(os.Stderr, "usage: phpfuzz -host host:port [-family mp] [-repeats 2]")
		os.Exit(2)
	}
	tlsCfg := &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}}
	for _, s := range shapes() {
		if *family != "all" && !strings.HasPrefix(s.name, *family) {
			continue
		}
		conn, err := tls.Dial("tcp", *host, tlsCfg)
		if err != nil {
			fmt.Printf("%-18s dial %v\n", s.name, err)
			continue
		}
		conn.SetDeadline(time.Now().Add(30 * time.Second))
		br := bufio.NewReader(conn)
		h, n, err := sendOnce(br, conn, s)
		if err != nil {
			fmt.Printf("%-18s io %v\n", s.name, err)
			conn.Close()
			continue
		}
		conn.Close()
		if h == baseline && n == 3632 {
			continue
		}
		// Confirm: repeat on fresh connections to rule out a one-off worker.
		ok := 0
		for i := 0; i < *repeats; i++ {
			c2, err := tls.Dial("tcp", *host, tlsCfg)
			if err != nil {
				break
			}
			c2.SetDeadline(time.Now().Add(30 * time.Second))
			br2 := bufio.NewReader(c2)
			h2, n2, err := sendOnce(br2, c2, s)
			c2.Close()
			if err == nil && h2 == h && n2 == n {
				ok++
			}
		}
		fmt.Printf("%-18s %s %d (repeatsed %d/%d)\n", s.name, h, n, ok, *repeats)
	}
}
