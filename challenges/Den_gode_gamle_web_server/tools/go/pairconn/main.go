// Command pairconn sends a producer request followed by consumer requests on one
// TLS connection so they are handled by the same Apache worker.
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
	host = flag.String("host", "", "host:port")
	mode = flag.String("only", "", "comma list of producer/consumer pairs to run")
	n    = flag.Int("repeat", 1, "consumer repetitions after the producer")
)

type msg struct {
	name string
	raw  string
}

func pad(s string, n int, p byte) string {
	switch p {
	case 'a':
		return strings.Repeat("a", n)
	case 'q':
		return strings.Repeat("'\"", n/2+n%2)[:n]
	case 'e':
		return strings.Repeat("é", n/2)[:n]
	}
	return strings.Repeat(string(p), n)
}

func req(method, path, ctype string, body string, extra ...string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: pairconn/1.0\r\nAccept: */*\r\n", method, path, *host)
	if len(extra)%2 == 1 {
		extra = append(extra, "")
	}
	for i := 0; i < len(extra); i += 2 {
		if extra[i+1] != "" {
			fmt.Fprintf(&b, "%s: %s\r\n", extra[i], extra[i+1])
		}
	}
	if ctype != "" {
		fmt.Fprintf(&b, "Content-Type: %s\r\n", ctype)
	}
	fmt.Fprintf(&b, "Content-Length: %d\r\nConnection: keep-alive\r\n\r\n%s", len(body), body)
	return b.String()
}

func producers() []msg {
	deep := strings.Repeat("a[b]", 40) + "=x"
	bigVal := "k=" + pad("a", 8<<20, 'a')
	many := strings.Builder{}
	for i := 0; i < 100000; i++ {
		fmt.Fprintf(&many, "f%d=%s&", i, pad("v", 20, 'a'))
	}
	mp := func(parts int) string {
		var b strings.Builder
		for i := 0; i < parts; i++ {
			b.WriteString("--B\r\nContent-Disposition: form-data; name=\"file" + fmt.Sprint(i) + "\"; filename=\"f" + fmt.Sprint(i) + ".txt\"\r\nContent-Type: text/plain\r\n\r\n")
			b.WriteString(pad("a", 4096, 'a'))
			b.WriteString("\r\n")
		}
		b.WriteString("--B--\r\n")
		return b.String()
	}
	// Upload-progress producers: multipart that carries the session progress
	// field plus many file parts, so the RFC1867 handler and session module run
	// together in the producer request.
	upload := func(parts, progLen int) string {
		var b strings.Builder
		b.WriteString("--B\r\nContent-Disposition: form-data; name=\"PHP_SESSION_UPLOAD_PROGRESS\"\r\n\r\n")
		b.WriteString(pad("p", progLen, 'a'))
		b.WriteString("\r\n")
		for i := 0; i < parts; i++ {
			b.WriteString("--B\r\nContent-Disposition: form-data; name=\"file" + fmt.Sprint(i) + "\"; filename=\"u" + fmt.Sprint(i) + ".dat\"\r\nContent-Type: application/octet-stream\r\n\r\n")
			b.WriteString(pad("z", 512, 'a'))
			b.WriteString("\r\n")
		}
		b.WriteString("--B--\r\n")
		return b.String()
	}
	return []msg{
		{"oom_bigvalue", req("POST", "/index.php", "application/x-www-form-urlencoded", bigVal)},
		{"oom_manyfields", req("POST", "/index.php", "application/x-www-form-urlencoded", many.String())},
		{"oom_deep", req("POST", "/index.php", "application/x-www-form-urlencoded", deep)},
		{"oom_multipart", req("POST", "/index.php", "multipart/form-data; boundary=B", mp(400))},
		{"hdr_big", req("GET", "/index.php", "", "", "X-Pad", pad("a", 8190, 'a'))},
		{"cookie_big", req("GET", "/index.php", "", "", "Cookie", "PHPSESSID=sess1; "+pad("c", 4000, 'a')+"=1")},
		{"upload_2k", req("POST", "/index.php", "multipart/form-data; boundary=B", upload(2000, 200), "Cookie", "PHPSESSID=prod1")},
		{"upload_8k", req("POST", "/index.php", "multipart/form-data; boundary=B", upload(8000, 2000), "Cookie", "PHPSESSID=prod2")},
		{"huge_body", req("POST", "/index.php", "application/x-www-form-urlencoded", "k="+pad("a", 300<<20, 'a'))},
	}
}

func consumers() []msg {
	prog := func(vlen int) string {
		return "--B\r\nContent-Disposition: form-data; name=\"PHP_SESSION_UPLOAD_PROGRESS\"\r\n\r\n" +
			pad("p", vlen, 'a') +
			"\r\n--B\r\nContent-Disposition: form-data; name=\"upl\"; filename=\"x.txt\"\r\nContent-Type: text/plain\r\n\r\n" +
			pad("z", 2048, 'a') + "\r\n--B--\r\n"
	}
	return []msg{
		{"get_plain", req("GET", "/index.php", "", "")},
		{"get_session", req("GET", "/index.php", "", "", "Cookie", "PHPSESSID=sess1")},
		{"post_progress", req("POST", "/index.php", "multipart/form-data; boundary=B", prog(64), "Cookie", "PHPSESSID=sess1")},
		{"post_progress_big", req("POST", "/index.php", "multipart/form-data; boundary=B", prog(2000), "Cookie", "PHPSESSID=sess1")},
		{"post_session", req("POST", "/index.php", "application/x-www-form-urlencoded", "a=1", "Cookie", "PHPSESSID=sess1")},
	}
}

func readOne(r *bufio.Reader) (string, int, error) {
	c, err := r.Peek(15)
	if err != nil {
		return "", 0, err
	}
	head := ""
	if strings.HasPrefix(string(c), "HTTP/1.1 200") {
		head = "HTTP/1.1 200 OK"
	} else if strings.HasPrefix(string(c), "HTTP/1.1 414") {
		head = "HTTP/1.1 414"
	} else if strings.HasPrefix(string(c), "HTTP/1.1 400") {
		head = "HTTP/1.1 400"
	} else {
		line, err := r.ReadString('\n')
		if err != nil {
			return "", 0, err
		}
		head = strings.TrimSpace(line)
	}
	hdr, err := r.ReadString('\n')
	if err != nil {
		return head, 0, err
	}
	for !strings.HasSuffix(hdr, "\r\n\r\n") && !strings.HasSuffix(hdr, "\n\n") {
		nxt, err := r.ReadString('\n')
		if err != nil {
			return head, 0, err
		}
		hdr += nxt
	}
	cl := 0
	body := 0
	chunked := false
	for _, l := range strings.Split(hdr, "\n") {
		ml := strings.ToLower(strings.TrimSpace(l))
		if v, ok := strings.CutPrefix(ml, "content-length:"); ok {
			fmt.Sscanf(strings.TrimSpace(v), "%d", &cl)
		}
		if strings.HasPrefix(ml, "transfer-encoding:") && strings.Contains(ml, "chunked") {
			chunked = true
		}
	}
	if chunked {
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return head, body, err
			}
			size := 0
			if _, err := fmt.Sscanf(strings.TrimSpace(line), "%x", &size); err != nil {
				return head, body, fmt.Errorf("chunk size: %w", err)
			}
			if size == 0 {
				r.ReadString('\n')
				break
			}
			_, err = io.CopyN(io.Discard, r, int64(size)+2)
			body += size
			if err != nil {
				return head, body, err
			}
		}
		return head, body, nil
	}
	if cl > 0 {
		n, err := io.CopyN(io.Discard, r, int64(cl))
		body = int(n)
		if err != nil {
			return head, body, err
		}
	}
	return head, body, nil
}

func runPair(p, c msg) {
	conn, err := tls.Dial("tcp", *host, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		fmt.Printf("dial: %v\n", err)
		return
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(40 * time.Second))
	br := bufio.NewReader(conn)
	if _, err := io.WriteString(conn, p.raw); err != nil {
		fmt.Printf("%-14s -> %-16s write: %v\n", p.name, "PRODUCER", err)
		return
	}
	ph, pb, err := readOne(br)
	if err != nil {
		fmt.Printf("%-14s -> %-16s read: %v\n", p.name, "PRODUCER", err)
		return
	}
	fmt.Printf("%-14s -> %-16s %s %d\n", p.name, "PRODUCER", ph, pb)
	for i := 0; i < *n; i++ {
		if _, err := io.WriteString(conn, c.raw); err != nil {
			fmt.Printf("%-14s -> %-16s write: %v\n", p.name, c.name, err)
			return
		}
		h, b, err := readOne(br)
		if err != nil {
			fmt.Printf("%-14s -> %-16s read: %v\n", p.name, c.name, err)
			return
		}
		if h != "HTTP/1.1 200 OK" || b != 3431 || i == 0 {
			fmt.Printf("%-14s -> %-16s %s %d\n", p.name, c.name, h, b)
		}
	}
}

func main() {
	flag.Parse()
	if *host == "" {
		fmt.Fprintln(os.Stderr, "usage: pairconn -host host:port [-only prod,cons] [-repeat N]")
		os.Exit(2)
	}
	ps, cs := producers(), consumers()
	if *mode != "" {
		want := map[string]bool{}
		for _, w := range strings.Split(*mode, ",") {
			want[w] = true
		}
		var fp, fc []msg
		for _, m := range ps {
			if want[m.name] {
				fp = append(fp, m)
			}
		}
		for _, m := range cs {
			if want[m.name] {
				fc = append(fc, m)
			}
		}
		if len(fp) > 0 {
			ps = fp
		}
		if len(fc) > 0 {
			cs = fc
		}
	}
	for _, p := range ps {
		for _, c := range cs {
			runPair(p, c)
		}
	}
}
