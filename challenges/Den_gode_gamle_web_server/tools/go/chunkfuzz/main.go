// Command chunkfuzz sends hand-built HTTP/1.1 request shapes over TLS and prints
// the status line and body length for each.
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
	only = flag.String("only", "", "comma list of shape names to run")
)

type shape struct {
	name string
	raw  string
}

func pad(n int) string { return strings.Repeat("a", n) }

func shapes() []shape {
	var out []shape
	add := func(name, raw string) { out = append(out, shape{name, raw}) }

	mk := func(body string, extra ...string) string {
		var b strings.Builder
		b.WriteString("POST /index.php HTTP/1.1\r\nHost: x\r\nUser-Agent: cf/1.0\r\nAccept: */*\r\n")
		for i := 0; i+1 < len(extra); i += 2 {
			fmt.Fprintf(&b, "%s: %s\r\n", extra[i], extra[i+1])
		}
		fmt.Fprintf(&b, "Content-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
		return b.String()
	}
	get := func(extra ...string) string {
		var b strings.Builder
		b.WriteString("GET /index.php HTTP/1.1\r\nHost: x\r\nUser-Agent: cf/1.0\r\nAccept: */*\r\n")
		for i := 0; i+1 < len(extra); i += 2 {
			fmt.Fprintf(&b, "%s: %s\r\n", extra[i], extra[i+1])
		}
		b.WriteString("Connection: close\r\n\r\n")
		return b.String()
	}

	// Chunked bodies with extensions and trailers.
	for _, n := range []int{8, 100, 1000, 4000, 8000, 8100, 8190} {
		add(fmt.Sprintf("ck_ext_%d", n), "POST /index.php HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-www-form-urlencoded\r\nTransfer-Encoding: chunked;ext="+pad(n)+"\r\nConnection: close\r\n\r\n4\r\na=1\r\n0\r\n\r\n")
		add(fmt.Sprintf("ck_trailer_%d", n), "POST /index.php HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-www-form-urlencoded\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n4\r\na=1\r\n0\r\nTrailer: "+pad(n)+"\r\n\r\n")
		add(fmt.Sprintf("ck_multi_%d", n), "POST /index.php HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-www-form-urlencoded\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"+fmt.Sprintf("%x\r\n%s\r\n", n, pad(n))+"0\r\n\r\n")
		add(fmt.Sprintf("hdr_%d", n), get("X-Pad", pad(n)))
		add(fmt.Sprintf("cookie_%d", n), get("Cookie", "PHPSESSID=sess1; "+pad(n)+"=1"))
	}

	// Pipelined requests on one connection.
	for _, k := range []int{2, 4, 12} {
		var b strings.Builder
		for i := 0; i < k; i++ {
			b.WriteString("GET /index.php HTTP/1.1\r\nHost: x\r\nConnection: keep-alive\r\n\r\n")
		}
		add(fmt.Sprintf("pipe_%d", k), b.String())
	}

	// Duplicate and oddly shaped cookies.
	add("cookie_dup", get("Cookie", "PHPSESSID=aaa\r\nCookie: PHPSESSID="+pad(4000)))
	add("cookie_semi", get("Cookie", ";;;;PHPSESSID="+pad(200)+";;;;"))
	add("cookie_eq", get("Cookie", "="+pad(300)+"="+pad(300)))
	add("cookie_noeq", get("Cookie", pad(3000)))

	// Long single POST field name / value.
	add("post_longname", mk(pad(8000)+"=1"))
	add("post_longval", mk("k="+pad(8000)))
	add("post_noname", mk("="+pad(4000)))
	add("post_noeq", mk(pad(4000)))

	// Multipart oddities: no trailing boundary, missing headers, duplicate.
	mp := func(inner string) string {
		return "POST /index.php HTTP/1.1\r\nHost: x\r\nContent-Type: multipart/form-data; boundary=B\r\nConnection: close\r\n\r\n" + inner
	}
	add("mp_noend", mp("--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n"))
	add("mp_notheader", mp("--B\r\n\r\n1\r\n--B--\r\n"))
	add("mp_dupdisp", mp("--B\r\nContent-Disposition: form-data; name=\"a\"\r\nContent-Disposition: form-data; name=\"b\"; filename=\"x\"\r\n\r\n1\r\n--B--\r\n"))
	add("mp_unquoted", mp("--B\r\nContent-Disposition: form-data; name=a; filename=x.txt\r\n\r\n1\r\n--B--\r\n"))
	add("mp_emptybdry", mp("----\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n----\r\n"))
	add("mp_bare_lf", "--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B--\r\n")
	for _, n := range []int{500, 1000, 2000, 2047, 2048, 4000, 4095, 4096, 5120, 8190} {
		add(fmt.Sprintf("mp_hdrname_%d", n), mp("--B\r\nX-"+pad(n)+": 1\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B--\r\n"))
		add(fmt.Sprintf("mp_hdrval_%d", n), mp("--B\r\nContent-Disposition: form-data; name=\"a\"; x=\""+pad(n)+"\"\r\n\r\n1\r\n--B--\r\n"))
		add(fmt.Sprintf("mp_fname_%d", n), mp("--B\r\nContent-Disposition: form-data; name=\"a\"; filename=\""+pad(n)+".txt\"\r\n\r\n1\r\n--B--\r\n"))
		add(fmt.Sprintf("mp_bdry_%d", n), "--B"+pad(n)+"\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B"+pad(n)+"--\r\n")
	}
	return out
}

func send(s shape) {
	conn, err := tls.Dial("tcp", *host, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
	if err != nil {
		fmt.Printf("%-20s dial: %v\n", s.name, err)
		return
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(25 * time.Second))
	if _, err := io.WriteString(conn, s.raw); err != nil {
		fmt.Printf("%-20s write: %v\n", s.name, err)
		return
	}
	br := bufio.NewReader(conn)
	head, err := br.ReadString('\n')
	if err != nil {
		fmt.Printf("%-20s read: %v\n", s.name, err)
		return
	}
	n, _ := io.Copy(io.Discard, br)
	fmt.Printf("%-20s %s %d\n", s.name, strings.TrimSpace(head), n)
}

func main() {
	flag.Parse()
	if *host == "" {
		fmt.Fprintln(os.Stderr, "usage: chunkfuzz -host host:port [-only name,...]")
		os.Exit(2)
	}
	want := map[string]bool{}
	if *only != "" {
		for _, w := range strings.Split(*only, ",") {
			want[w] = true
		}
	}
	for _, s := range shapes() {
		if len(want) > 0 && !want[s.name] {
			continue
		}
		send(s)
	}
}
