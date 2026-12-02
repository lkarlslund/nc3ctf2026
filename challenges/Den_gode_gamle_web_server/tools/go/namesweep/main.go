// Command namesweep sends one named header at several values lengths to the old
// web server. Apache parses a short list of header names specially, so a planted
// fixed-size buffer usually only misbehaves for one of them.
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

var names = []string{
	"Host", "User-Agent", "Referer", "Cookie", "Accept", "Accept-Language",
	"Accept-Encoding", "Accept-Charset", "Connection", "Keep-Alive",
	"Content-Type", "Content-Length", "Content-Encoding", "Content-Language",
	"Content-Location", "Content-MD5", "Content-Range", "Date", "Expect",
	"From", "If-Match", "If-Modified-Since", "If-None-Match", "If-Range",
	"If-Unmodified-Since", "Max-Forwards", "Pragma", "Range", "TE", "Upgrade",
	"Via", "Warning", "Authorization", "Proxy-Authorization", "Proxy-Connection",
	"Location", "Server", "Set-Cookie", "Allow", "Cache-Control", "Vary",
	"Destination", "Link", "Prefer", "Profile", "Slug", "TCN", "Want-Digest",
	"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Real-IP",
	"X-Http-Method-Override", "X-Original-Url", "X-Rewritten-Url", "X-Uid",
	"DNT", "Save-Data", "Purpose", "Sec-Fetch-Mode", "Negotiate", "Alt-Svc",
	"Service-Worker-Allowed", "Digest", "Expires", "Last-Modified", "ETag",
	"Retry-After", "Transfer-Encoding", "MIME-Version", "Accept-Ranges",
}

func main() {
	host := flag.String("host", "", "host:port")
	value := flag.String("value", "a", "pad string")
	flag.Parse()
	if *host == "" {
		fmt.Fprintln(os.Stderr, "usage: namesweep -host h:1337 [-value a]")
		os.Exit(2)
	}
	sizes := []int{32, 127, 128, 255, 256, 511, 512, 1023, 1024, 2048, 3000, 4000, 8190}

	dialer := &net.Dialer{Timeout: 15 * time.Second}
	for _, name := range names {
		for _, n := range sizes {
			req := "GET /index.php HTTP/1.1\r\nHost: h\r\n" + name + ": " +
				strings.Repeat(*value, n) + "\r\nConnection: close\r\n\r\n"
			conn, err := tls.DialWithDialer(dialer, "tcp", *host, &tls.Config{InsecureSkipVerify: true})
			if err != nil {
				fmt.Printf("%-24s %-6d DIAL %v\n", name, n, err)
				continue
			}
			conn.SetDeadline(time.Now().Add(20 * time.Second))
			if _, err := conn.Write([]byte(req)); err != nil {
				fmt.Printf("%-24s %-6d WRITE %v\n", name, n, err)
				conn.Close()
				continue
			}
			br := bufio.NewReader(conn)
			status, err := br.ReadString('\n')
			if err != nil {
				fmt.Printf("%-24s %-6d RESET %v\n", name, n, err)
				conn.Close()
				continue
			}
			body, _ := io.ReadAll(br)
			conn.Close()
			code := strings.TrimSpace(status)
			if code != "HTTP/1.1 200 OK" || len(body) != 3632 {
				fmt.Printf("%-24s %-6d %s %d\n", name, n, code, len(body))
			}
		}
	}
}
