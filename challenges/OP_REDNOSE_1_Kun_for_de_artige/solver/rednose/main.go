// Command rednose crawls the OP REDNOSE search front end breadth-first: each
// result title and snippet seeds new queries until no unseen URL appears.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"html"
	"io"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
)

type result struct {
	url     string
	title   string
	snippet string
}

// parseResults extracts the <article class="result"> blocks: site name, link
// with title, and snippet paragraph.
func parseResults(body string) []result {
	var out []result
	for _, block := range articleRe.FindAllStringSubmatch(body, -1) {
		var r result
		if m := hrefRe.FindStringSubmatch(block[1]); m != nil {
			r.url = html.UnescapeString(m[1])
		}
		if m := titleRe.FindStringSubmatch(block[1]); m != nil {
			r.title = strings.Join(strings.Fields(html.UnescapeString(m[1])), " ")
		}
		if m := snipRe.FindStringSubmatch(block[1]); m != nil {
			r.snippet = strings.Join(strings.Fields(html.UnescapeString(m[1])), " ")
		}
		if r.url != "" {
			out = append(out, r)
		}
	}
	return out
}

var (
	articleRe = regexp.MustCompile(`(?s)<article[^>]*class="result"[^>]*>(.*?)</article>`)
	hrefRe    = regexp.MustCompile(`(?s)<a[^>]*href="([^"]*)"`)
	titleRe   = regexp.MustCompile(`(?s)<a[^>]*>(.*?)</a>`)
	snipRe    = regexp.MustCompile(`(?s)<p>\s*(.*?)\s*</p>\s*$`)
)

func words(s string) []string {
	s = strings.ToLower(s)
	fields := strings.FieldsFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == 'æ' || r == 'ø' || r == 'å')
	})
	var out []string
	for _, f := range fields {
		if len(f) >= 4 {
			out = append(out, f)
		}
	}
	return out
}

func main() {
	host := flag.String("host", "", "search host base URL")
	seeds := flag.String("seeds", "julegavekort skabelon,gavekort,skabelon,nice,julemanden,papirstjerner,pebernødder,sikkerhed", "comma separated queries")
	maxQueries := flag.Int("max", 250, "maximum queries")
	dump := flag.String("dump", "", "optional TSV output path")
	flag.Parse()

	client := &http.Client{Timeout: 25 * time.Second}
	seenQuery := map[string]bool{}
	seenURL := map[string]result{}
	queue := []string{}
	for _, s := range strings.Split(*seeds, ",") {
		if s = strings.TrimSpace(s); s != "" && !seenQuery[s] {
			seenQuery[s] = true
			queue = append(queue, s)
		}
	}

	queries := 0
	for len(queue) > 0 && queries < *maxQueries {
		q := queue[0]
		queue = queue[1:]
		queries++
		resp, err := client.Get(*host + "/?q=" + strings.ReplaceAll(q, " ", "+"))
		if err != nil {
			fmt.Fprintf(os.Stderr, "query %q: %v\n", q, err)
			continue
		}
		bodyBytes, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			continue
		}
		results := parseResults(string(bodyBytes))
		fresh := 0
		for _, r := range results {
			if _, ok := seenURL[r.url]; !ok {
				seenURL[r.url] = r
				fresh++
			}
			for _, w := range words(r.title + " " + r.snippet) {
				if !seenQuery[w] {
					seenQuery[w] = true
					queue = append(queue, w)
				}
			}
		}
		fmt.Printf("%-28s hits=%d new=%d\n", q, len(results), fresh)
	}

	urls := make([]result, 0, len(seenURL))
	for _, r := range seenURL {
		urls = append(urls, r)
	}
	sort.Slice(urls, func(i, j int) bool { return urls[i].url < urls[j].url })

	w := bufio.NewWriter(os.Stdout)
	defer w.Flush()
	out := io.MultiWriter(w)
	if *dump != "" {
		f, err := os.Create(*dump)
		if err == nil {
			defer f.Close()
			out = io.MultiWriter(w, f)
		}
	}
	fmt.Fprintf(out, "\n== %d unique URLs after %d queries ==\n", len(urls), queries)
	for _, r := range urls {
		fmt.Fprintf(out, "%s\t%s\t%s\n", r.url, r.title, r.snippet)
	}
}
