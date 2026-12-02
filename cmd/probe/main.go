// Command probe is a small parallel HTTP path scanner for CTF targets.
//
// Usage: probe -url http://host:port -words <file> [-c 16] [-timeout 12] [-show all]
package main

import (
	"bufio"
	"crypto/tls"
	"flag"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

func main() {
	base := flag.String("url", "http://localhost", "base URL, no trailing slash")
	words := flag.String("words", "", "wordlist file, one path per line")
	c := flag.Int("c", 16, "concurrency")
	secs := flag.Int("timeout", 12, "per-request timeout in seconds")
	show := flag.String("show", "all", "all, or the first status code to keep")
	flag.Parse()

	f, err := os.Open(*words)
	if err != nil {
		fmt.Fprintln(os.Stderr, "wordlist:", err)
		os.Exit(1)
	}
	defer f.Close()

	var paths []string
	s := bufio.NewScanner(f)
	for s.Scan() {
		p := strings.TrimSpace(s.Text())
		if p == "" || strings.HasPrefix(p, "#") {
			continue
		}
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		paths = append(paths, p)
	}

	client := &http.Client{
		Timeout: time.Duration(*secs) * time.Second,
		// Empty TLSNextProto keeps net/http on HTTP/1.1 even over TLS,
		// which the old servers in these challenges expect.
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			TLSNextProto:    map[string]func(authority string, c *tls.Conn) http.RoundTripper{},
		},
	}
	jobs := make(chan string)
	var out sync.Map
	var wg sync.WaitGroup
	for i := 0; i < *c; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range jobs {
				req, err := http.NewRequest("GET", *base+p, nil)
				if err != nil {
					continue
				}
				resp, err := client.Do(req)
				if err != nil {
					out.Store(p, fmt.Sprintf("ERR %v", err))
					continue
				}
				ctype := resp.Header.Get("Content-Type")
				size := resp.Header.Get("Content-Length")
				resp.Body.Close()
				out.Store(p, fmt.Sprintf("%d %s %s", resp.StatusCode, size, ctype))
			}
		}()
	}
	for _, p := range paths {
		jobs <- p
	}
	close(jobs)
	wg.Wait()

	for _, p := range paths {
		v, ok := out.Load(p)
		if !ok {
			continue
		}
		line := v.(string)
		if *show != "all" && !strings.HasPrefix(line, *show) {
			continue
		}
		fmt.Printf("%-30s %s\n", p, line)
	}
}
