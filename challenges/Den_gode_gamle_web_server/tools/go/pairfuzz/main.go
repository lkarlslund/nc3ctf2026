// Command pairfuzz sends a producer request followed by a consumer request over
// one keep-alive connection, so both land on the same Apache worker. PHP 8.5.11
// keeps request-owned state in worker globals when an operation is abandoned, and
// the consumer reads that stale state before normal initialization resets it, so a
// pair that misbehaves shows up as a status change, a reset, or a new size.
package main

import (
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

type req struct {
	name   string
	method string
	path   string
	body   string
	ctype  string
	head   map[string]string
}

func producers() []req {
	deep := strings.Repeat("a[", 100) + "1" + strings.Repeat("]", 100)
	many := strings.Builder{}
	for i := 0; i < 1100; i++ {
		if i > 0 {
			many.WriteString("&")
		}
		fmt.Fprintf(&many, "k%d=v%d", i, i)
	}
	mpMany := &strings.Builder{}
	for i := 0; i < 40; i++ {
		fmt.Fprintf(mpMany, "--B\r\nContent-Disposition: form-data; name=\"f%d\"; filename=\"n%d.txt\"\r\nContent-Type: text/plain\r\n\r\npayload%d\r\n", i, i, i)
	}
	mpMany.WriteString("--B--\r\n")
	mpOne := "--B\r\nContent-Disposition: form-data; name=\"k\"; filename=\"n.txt\"\r\nContent-Type: text/plain\r\n\r\nx\r\n--B--\r\n"

	return []req{
		{"deep", "POST", "/index.php", deep, "application/x-www-form-urlencoded", nil},
		{"many", "POST", "/index.php", many.String(), "application/x-www-form-urlencoded", nil},
		{"mp40", "POST", "/index.php", mpMany.String(), "multipart/form-data; boundary=B", nil},
		{"mp1", "POST", "/index.php", mpOne, "multipart/form-data; boundary=B", nil},
		{"cookies", "GET", "/index.php", "", "", map[string]string{"Cookie": strings.Repeat("a=1; b=2; ", 200)}},
		{"sess", "GET", "/index.php", "", "", map[string]string{"Cookie": "PHPSESSID=producer" + strings.Repeat("p", 60)}},
		{"query", "GET", "/index.php?" + many.String(), "", "", nil},
		{"longname", "POST", "/index.php", strings.Repeat("n", 900) + "=1", "application/x-www-form-urlencoded", nil},
		{"plain", "GET", "/index.php", "", "", nil},
	}
}

func consumers() []req {
	progress := "--B\r\nContent-Disposition: form-data; name=\"PHP_SESSION_UPLOAD_PROGRESS\"\r\n\r\nmarker\r\n--B\r\nContent-Disposition: form-data; name=\"k\"; filename=\"n.txt\"\r\nContent-Type: text/plain\r\n\r\nx\r\n--B--\r\n"
	return []req{
		{"get", "GET", "/index.php", "", "", nil},
		{"sess-get", "GET", "/index.php", "", "", map[string]string{"Cookie": "PHPSESSID=producer" + strings.Repeat("p", 60)}},
		{"progress", "POST", "/index.php", progress, "multipart/form-data; boundary=B", map[string]string{"Cookie": "PHPSESSID=producer" + strings.Repeat("p", 60)}},
		{"progress-short", "POST", "/index.php", progress, "multipart/form-data; boundary=B", map[string]string{"Cookie": "PHPSESSID=producer"}},
		{"sess-long", "GET", "/index.php", "", "", map[string]string{"Cookie": "PHPSESSID=" + strings.Repeat("q", 200)}},
		{"newsess", "GET", "/index.php", "", "", map[string]string{"Cookie": "PHPSESSID=consumer" + strings.Repeat("c", 20)}},
	}
}

func main() {
	base := flag.String("url", "", "base URL, e.g. https://host:1337")
	flag.Parse()
	if *base == "" {
		fmt.Fprintln(os.Stderr, "usage: pairfuzz -url https://host:1337")
		os.Exit(2)
	}
	client := &http.Client{
		Timeout: 25 * time.Second,
		Transport: &http.Transport{
			MaxIdleConnsPerHost: 4,
			TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
			TLSNextProto:        map[string]func(string, *tls.Conn) http.RoundTripper{},
		},
	}

	do := func(r req) (int, int, error) {
		httpReq, err := http.NewRequest(r.method, *base+r.path, strings.NewReader(r.body))
		if err != nil {
			return 0, 0, err
		}
		if r.ctype != "" {
			httpReq.Header.Set("Content-Type", r.ctype)
		}
		for k, v := range r.head {
			httpReq.Header.Set(k, v)
		}
		resp, err := client.Do(httpReq)
		if err != nil {
			return 0, 0, err
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp.StatusCode, len(b), nil
	}

	for _, p := range producers() {
		for _, c := range consumers() {
			// Repeat a few times: a worker must actually be reused for the pair.
			for round := 0; round < 3; round++ {
				if _, _, err := do(p); err != nil {
					fmt.Printf("%-9s -> %-14s r%d producer ERR %v\n", p.name, c.name, round, shortErr(err))
					continue
				}
				code, n, err := do(c)
				if err != nil {
					fmt.Printf("%-9s -> %-14s r%d consumer ERR %v\n", p.name, c.name, round, shortErr(err))
					continue
				}
				if code != 200 || n != 3431 {
					fmt.Printf("%-9s -> %-14s r%d %d %d\n", p.name, c.name, round, code, n)
				}
			}
		}
	}
}

func shortErr(err error) string {
	s := err.Error()
	if len(s) > 70 {
		return s[:70]
	}
	return s
}
