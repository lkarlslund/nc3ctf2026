// Command dlprobe2 replays the accepted Juleklip gate (Mac user agent +
// search-host referer + a fresh PHPSESSID only) against a list of paths and
// reports the licence code and offered download file for each.
package main

import (
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
)

var (
	nc3Re  = regexp.MustCompile(`NC3\{[^}]*\}`)
	fileRe = regexp.MustCompile(`[A-Za-z0-9_.-]+\.(?:exe|bin|pkg|dmg|zip|gz)`)
	h1Re   = regexp.MustCompile(`(?s)<h1>(.*?)</h1>`)
)

func main() {
	blog := flag.String("blog", "", "blog origin, e.g. https://blog-<flight>.challs.challenges-nc3ctf.dk")
	search := flag.String("search", "", "search origin (referer host)")
	paths := flag.String("paths", "download.php", "comma separated paths under /julegavekort/")
	q := flag.String("q", "gavekort", "search query used for the referer")
	uas := flag.String("uas", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Polarulv/2412", "comma separated user agents")
	verbose := flag.Bool("v", false, "also print the h1 of each page")
	flag.Parse()

	client := &http.Client{Transport: &http.Transport{
		TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{},
	}}

	for _, ua := range strings.Split(*uas, ",") {
		ua = strings.TrimSpace(ua)
		for _, p := range strings.Split(*paths, ",") {
			p = strings.TrimSpace(p)
			sess := seed(client, *blog, *search, *q)
			url := fmt.Sprintf("%s/julegavekort/%s", *blog, p)
			req, _ := http.NewRequest("GET", url, nil)
			req.Header.Set("User-Agent", ua)
			req.Header.Set("Referer", fmt.Sprintf("%s/?q=%s", *search, *q))
			req.Header.Set("Cookie", "PHPSESSID="+sess)
			resp, err := client.Do(req)
			if err != nil {
				fmt.Printf("%-24s ERR %v\n", p, err)
				continue
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			fmt.Printf("%-10.10s %-24s %3d %6d", shortUA(ua), p, resp.StatusCode, len(body))
			if m := nc3Re.Find(body); m != nil {
				fmt.Printf("  licence=%s", m)
			}
			if m := fileRe.Find(body); m != nil {
				fmt.Printf("  file=%s", m)
			}
			if *verbose {
				if m := h1Re.FindSubmatch(body); m != nil {
					fmt.Printf("  h1=%q", strings.TrimSpace(string(m[1])))
				}
			}
			fmt.Println()
		}
	}
}

func shortUA(ua string) string {
	if i := strings.IndexByte(ua, '('); i >= 0 && i+9 < len(ua) {
		return ua[i+1 : i+9]
	}
	return ua
}

// seed opens the licence page once so the blog issues a session cookie.
func seed(client *http.Client, blog, search, q string) string {
	req, _ := http.NewRequest("GET", blog+"/julegavekort/", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Polarulv/2412")
	req.Header.Set("Referer", search+"/?q="+q)
	resp, err := client.Do(req)
	if err != nil {
		return "deadbeef"
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
	for _, c := range resp.Cookies() {
		if c.Name == "PHPSESSID" {
			return c.Value
		}
	}
	return "deadbeef"
}
