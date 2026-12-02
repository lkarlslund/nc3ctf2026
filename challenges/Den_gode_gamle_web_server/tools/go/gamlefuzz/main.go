// gamlefuzz sends shaped requests to the old Apache/PHP server and prints the
// response signature, so an input that changes the answer or kills the worker
// stands out from the usual 200 / 3431 bytes.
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

type testCase struct {
	name   string
	method string
	body   string
	ctype  string
	head   map[string]string
}

func cases() []testCase {
	sizes := []int{1, 16, 64, 127, 128, 129, 255, 256, 257, 511, 512, 513, 1024, 4095}
	var out []testCase
	for _, n := range sizes {
		pad := strings.Repeat("a", n)
		out = append(out,
			testCase{fmt.Sprintf("urlkey%d", n), "POST", pad + "=1", "application/x-www-form-urlencoded", nil},
			testCase{fmt.Sprintf("urlval%d", n), "POST", "k=" + pad, "application/x-www-form-urlencoded", nil},
			testCase{fmt.Sprintf("nest%d", n), "POST", strings.Repeat("a[", n) + "1" + strings.Repeat("]", n), "application/x-www-form-urlencoded", nil},
			testCase{fmt.Sprintf("mpname%d", n), "POST",
				"--B\r\nContent-Disposition: form-data; name=\"" + pad + "\"\r\n\r\nv\r\n--B--\r\n",
				"multipart/form-data; boundary=B", nil},
			testCase{fmt.Sprintf("mpval%d", n), "POST",
				"--B\r\nContent-Disposition: form-data; name=\"k\"\r\n\r\n" + pad + "\r\n--B--\r\n",
				"multipart/form-data; boundary=B", nil},
			testCase{fmt.Sprintf("mpfile%d", n), "POST",
				"--B\r\nContent-Disposition: form-data; name=\"k\"; filename=\"" + pad + ".php\"\r\nContent-Type: text/plain\r\n\r\nx\r\n--B--\r\n",
				"multipart/form-data; boundary=B", nil},
			testCase{fmt.Sprintf("mpstar%d", n), "POST",
				"--B\r\nContent-Disposition: form-data; name=\"k\"; filename*=UTF-8''" + pad + "\r\nContent-Type: text/plain\r\n\r\nx\r\n--B--\r\n",
				"multipart/form-data; boundary=B", nil},
			testCase{fmt.Sprintf("sess%d", n), "GET", "", "", map[string]string{"Cookie": "PHPSESSID=" + pad}},
			testCase{fmt.Sprintf("multi%d", n), "GET", "", "", map[string]string{"Cookie": strings.Repeat("a=1; b=2; ", n)}},
			testCase{fmt.Sprintf("agent%d", n), "GET", "", "", map[string]string{"User-Agent": pad}},
			testCase{fmt.Sprintf("lang%d", n), "GET", "", "", map[string]string{"Accept-Language": pad}},
			testCase{fmt.Sprintf("range%d", n), "GET", "", "", map[string]string{"Range": "bytes=" + pad}},
			testCase{fmt.Sprintf("utf%d", n), "GET", "", "", map[string]string{"X-Nisse": strings.Repeat("é", n)}},
			testCase{fmt.Sprintf("ctype%d", n), "POST", "k=1", "application/x-www-form-urlencoded; charset=" + pad, nil},
		)
	}
	out = append(out,
		testCase{"manyheaders", "GET", "", "", headersN(120)},
		testCase{"manyheaders2", "GET", "", "", headersN(260)},
	)
	return out
}

func headersN(n int) map[string]string {
	h := map[string]string{}
	for i := 0; i < n; i++ {
		h[fmt.Sprintf("X-H%d", i)] = fmt.Sprintf("v%d", i)
	}
	return h
}

func main() {
	base := flag.String("url", "", "target URL, e.g. https://host:1337/index.php")
	only := flag.String("only", "", "only cases whose name contains this")
	flag.Parse()
	if *base == "" {
		fmt.Fprintln(os.Stderr, "usage: gamlefuzz -url https://host:1337/index.php [-only mpname]")
		os.Exit(2)
	}

	client := &http.Client{
		Timeout: 25 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			TLSNextProto:    map[string]func(string, *tls.Conn) http.RoundTripper{},
		},
	}

	for _, tc := range cases() {
		if *only != "" && !strings.Contains(tc.name, *only) {
			continue
		}
		req, err := http.NewRequest(tc.method, *base, strings.NewReader(tc.body))
		if err != nil {
			fmt.Printf("%-16s request: %v\n", tc.name, err)
			continue
		}
		if tc.ctype != "" {
			req.Header.Set("Content-Type", tc.ctype)
		}
		for k, v := range tc.head {
			req.Header.Set(k, v)
		}
		start := time.Now()
		resp, err := client.Do(req)
		if err != nil {
			fmt.Printf("%-16s ERR  %.1fs %v\n", tc.name, time.Since(start).Seconds(), err)
			continue
		}
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		fmt.Printf("%-16s %d %d %.1fs\n", tc.name, resp.StatusCode, len(raw), time.Since(start).Seconds())
	}
}
