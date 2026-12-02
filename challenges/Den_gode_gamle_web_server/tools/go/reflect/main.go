// Command reflect shows what the app echoes back, so a consumer response can
// be compared against the baseline byte for byte. It prints the status, body
// length, a body hash and the body itself for one request.
package main

import (
	"bufio"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

func main() {
	host := flag.String("host", "", "host:port")
	path := flag.String("path", "/", "request path")
	mode := flag.String("mode", "get", "get|urlenc|multipart|progress|fields")
	size := flag.Int("size", 1024, "payload size in bytes")
	field := flag.String("field", "note", "field name")
	marker := flag.String("marker", "MARKER", "value marker")
	nfields := flag.Int("fields", 1, "field count for fields mode")
	flag.Parse()
	if *host == "" {
		fmt.Fprintln(os.Stderr, "usage: reflect -host host:port [-mode m] [-size n]")
		os.Exit(2)
	}
	var body io.Reader
	var ctype string
	body = strings.NewReader("")
	switch *mode {
	case "get":
	default:
		pad := strings.Repeat("x", *size)
		switch *mode {
		case "urlenc":
			ctype = "application/x-www-form-urlencoded"
			body = strings.NewReader(*field + "=" + pad + "&marker=" + *marker)
		case "fields":
			var b strings.Builder
			for i := 0; i < *nfields; i++ {
				fmt.Fprintf(&b, "f%d=%s&", i, pad)
			}
			fmt.Fprintf(&b, "marker=%s", *marker)
			ctype = "application/x-www-form-urlencoded"
			body = strings.NewReader(b.String())
		case "multipart":
			bnd := "ROBUSTBOUNDARY"
			ctype = "multipart/form-data; boundary=" + bnd
			body = strings.NewReader(fmt.Sprintf("--%s\r\nContent-Disposition: form-data; name=\"%s\"\r\n\r\n%s\r\nmarker=%s\r\n--%s--\r\n", bnd, *field, pad, *marker, bnd))
		case "progress":
			bnd := "ROBUSTBOUNDARY"
			ctype = "multipart/form-data; boundary=" + bnd
			body = strings.NewReader(fmt.Sprintf("--%s\r\nContent-Disposition: form-data; name=\"PHP_SESSION_UPLOAD_PROGRESS\"\r\n\r\n%s\r\n--%s\r\nContent-Disposition: form-data; name=\"%s\"; filename=\"f.txt\"\r\nContent-Type: text/plain\r\n\r\n%s\r\n--%s--\r\n", bnd, *marker, bnd, *field, pad, bnd))
		}
	}
	conn, err := tls.Dial("tcp", *host, &tls.Config{InsecureSkipVerify: true, ServerName: strings.SplitN(*host, ":", 2)[0]})
	if err != nil {
		fmt.Fprintln(os.Stderr, "dial:", err)
		os.Exit(1)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(60 * time.Second))
	fmt.Fprintf(conn, "%s %s HTTP/1.1\r\nHost: x\r\nUser-Agent: x\r\nConnection: close\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n",
		map[bool]string{true: "GET", false: "POST"}[*mode == "get"], *path, ctype, payloadLen(body))
	if _, err = io.Copy(conn, body); err != nil {
		fmt.Fprintln(os.Stderr, "write:", err)
		os.Exit(1)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		fmt.Fprintln(os.Stderr, "read:", err)
		os.Exit(1)
	}
	b, _ := io.ReadAll(resp.Body)
	sum := sha256.Sum256(b)
	fmt.Printf("%d len=%d sha=%s\n", resp.StatusCode, len(b), hex.EncodeToString(sum[:8]))
	fmt.Println(string(b))
}

func payloadLen(r io.Reader) int {
	if s, ok := r.(*strings.Reader); ok {
		n, _ := s.Seek(0, io.SeekEnd)
		_, _ = s.Seek(0, io.SeekStart)
		return int(n)
	}
	return 0
}
