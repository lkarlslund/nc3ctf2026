// gamesweep sends handcrafted HTTP/1.1 requests over TLS to the old web server
// and reports anything that is not the normal 200 / 3431-byte index page, so a
// fixed-size buffer in libphp.so shows up as a status change or a reset.
package main

import (
	"bufio"
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"
)

// fill replaces every "#" in the template with n copies of the pad rune.
func fill(tmpl string, n int, pad string) string {
	return strings.ReplaceAll(tmpl, "#", strings.Repeat(pad, n))
}

type probe struct {
	name string
	tmpl string
}

func probes() []probe {
	var out []probe
	add := func(name, tmpl string) {
		out = append(out, probe{name: name, tmpl: tmpl})
	}

	add("hdr-value", "GET /index.php HTTP/1.1\r\nHost: h\r\nX-Nisse: #\r\nConnection: close\r\n\r\n")
	add("hdr-token", "GET /index.php HTTP/1.1\r\nHost: h\r\nX-#; v: 1\r\nConnection: close\r\n\r\n")
	add("cookie-name", "GET /index.php HTTP/1.1\r\nHost: h\r\nCookie: #=1\r\nConnection: close\r\n\r\n")
	add("cookie-pair", "GET /index.php HTTP/1.1\r\nHost: h\r\nCookie: a=#; b=2\r\nConnection: close\r\n\r\n")
	add("phpsessid", "GET /index.php HTTP/1.1\r\nHost: h\r\nCookie: PHPSESSID=#\r\nConnection: close\r\n\r\n")
	add("auth", "GET /index.php HTTP/1.1\r\nHost: h\r\nAuthorization: Basic #\r\nConnection: close\r\n\r\n")
	add("contenttype", "POST /index.php HTTP/1.1\r\nHost: h\r\nContent-Type: #/x-www-form-urlencoded\r\nContent-Length: 3\r\nConnection: close\r\n\r\nk=1")
	add("mp-boundary", "POST /index.php HTTP/1.1\r\nHost: h\r\nContent-Type: multipart/form-data; boundary=#\r\nContent-Length: 400\r\nConnection: close\r\n\r\n--#\r\nContent-Disposition: form-data; name=\"k\"\r\n\r\nv\r\n--#--\r\n")
	add("mp-name", "POST /index.php HTTP/1.1\r\nHost: h\r\nContent-Type: multipart/form-data; boundary=B\r\nContent-Length: 100000\r\nConnection: close\r\n\r\n--B\r\nContent-Disposition: form-data; name=\"#\"\r\n\r\nv\r\n--B--\r\n")
	add("mp-filename", "POST /index.php HTTP/1.1\r\nHost: h\r\nContent-Type: multipart/form-data; boundary=B\r\nContent-Length: 100000\r\nConnection: close\r\n\r\n--B\r\nContent-Disposition: form-data; name=\"k\"; filename=\"#\"\r\n\r\nv\r\n--B--\r\n")
	add("mp-disp", "POST /index.php HTTP/1.1\r\nHost: h\r\nContent-Type: multipart/form-data; boundary=B\r\nContent-Length: 100000\r\nConnection: close\r\n\r\n--B\r\nContent-Disposition: form-data; #=1\r\n\r\nv\r\n--B--\r\n")
	add("urlenc-key", "POST /index.php HTTP/1.1\r\nHost: h\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 100000\r\nConnection: close\r\n\r\n#=1")
	add("urlenc-brackets", "POST /index.php HTTP/1.1\r\nHost: h\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 100000\r\nConnection: close\r\n\r\na[#=1")
	add("query", "GET /index.php?# HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n")
	add("uri", "GET /# HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n")
	add("uri-enc", "GET /%23#.php HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n")
	add("chunked", "POST /index.php HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n#\r\nk=1\r\n0\r\n\r\n")
	add("method", "#GET /index.php HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n")
	add("accept", "GET /index.php HTTP/1.1\r\nHost: h\r\nAccept: #\r\nConnection: close\r\n\r\n")
	add("mp-extrahdr", "POST /index.php HTTP/1.1\r\nHost: h\r\nContent-Type: multipart/form-data; boundary=B\r\nContent-Length: 100000\r\nConnection: close\r\n\r\n--B\r\nContent-Disposition: form-data; name=\"k\"\r\nX-Extra: #\r\n\r\nv\r\n--B--\r\n")
	add("mp-ctype", "POST /index.php HTTP/1.1\r\nHost: h\r\nContent-Type: multipart/form-data; boundary=B\r\nContent-Length: 100000\r\nConnection: close\r\n\r\n--B\r\nContent-Disposition: form-data; name=\"k\"\r\nContent-Type: text/#; charset=utf-8\r\n\r\nv\r\n--B--\r\n")
	add("mp-fold", "POST /index.php HTTP/1.1\r\nHost: h\r\nContent-Type: multipart/form-data; boundary=B\r\nContent-Length: 100000\r\nConnection: close\r\n\r\n--B\r\nContent-Disposition: form-data;\r\n name=\"#\"\r\n\r\nv\r\n--B--\r\n")
	add("mp-many", "POST /index.php HTTP/1.1\r\nHost: h\r\nContent-Type: multipart/form-data; boundary=B\r\nContent-Length: 100000\r\nConnection: close\r\n\r\n--B\r\nContent-Disposition: form-data; name=\"k\"; filename=\"#\"; x=\"#\"\r\n\r\nv\r\n--B--\r\n")
	add("mp-value", "POST /index.php HTTP/1.1\r\nHost: h\r\nContent-Type: multipart/form-data; boundary=B\r\nContent-Length: 100000\r\nConnection: close\r\n\r\n--B\r\nContent-Disposition: form-data; name=\"k\"\r\n\r\n#\r\n--B--\r\n")
	add("encodings", "GET /index.php HTTP/1.1\r\nHost: h\r\nAccept-Encoding: #\r\nConnection: close\r\n\r\n")
	return out
}

func main() {
	host := flag.String("host", "", "host:port of the TLS service")
	only := flag.String("only", "", "only probes whose name contains this")
	pad := flag.String("pad", "", "use only this pad string")
	big := flag.Bool("big", false, "use the oversized length list")
	flag.Parse()
	if *host == "" {
		fmt.Fprintln(os.Stderr, "usage: gamesweep -host h:1337 [-only mp-name] [-pad a]")
		os.Exit(2)
	}
	sizes := []int{16, 64, 128, 256, 512, 1024, 4095}
	if *big {
		sizes = []int{4096, 5000, 5118, 5119, 5120, 5121, 5122, 5200, 6000, 8190, 12000, 20000}
	}
	pads := []string{"a", `"'`, "%22", "&;", "\u00e9", "%00"}
	if *pad != "" {
		pads = []string{*pad}
	}

	dialer := &net.Dialer{Timeout: 15 * time.Second}
	for _, p := range probes() {
		if *only != "" && !strings.Contains(p.name, *only) {
			continue
		}
		for _, pad := range pads {
			for _, n := range sizes {
				tmpl := fill(p.tmpl, n, pad)
				conn, err := tls.DialWithDialer(dialer, "tcp", *host, &tls.Config{InsecureSkipVerify: true})
				if err != nil {
					fmt.Printf("%-16s %-5s %-6d DIAL %v\n", p.name, pad, n, err)
					continue
				}
				conn.SetDeadline(time.Now().Add(20 * time.Second))
				if _, err := conn.Write([]byte(tmpl)); err != nil {
					fmt.Printf("%-16s %-5s %-6d WRITE %v\n", p.name, pad, n, err)
					conn.Close()
					continue
				}
				br := bufio.NewReader(conn)
				status, err := br.ReadString('\n')
				if err != nil {
					fmt.Printf("%-16s %-5s %-6d RESET (%v)\n", p.name, pad, n, err)
					conn.Close()
					continue
				}
				body, _ := io.ReadAll(br)
				conn.Close()
				code := strings.TrimSpace(status)
				if code != "HTTP/1.1 200 OK" || len(body) != 3632 {
					fmt.Printf("%-16s %-5s %-6d %s %d\n", p.name, pad, n, code, len(body))
				}
			}
		}
	}
}
