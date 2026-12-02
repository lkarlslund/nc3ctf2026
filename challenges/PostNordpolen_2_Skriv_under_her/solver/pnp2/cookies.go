package main

// Netscape cookie jar persistence so separate runs of the tool keep the
// server-side attempt state.

import (
	"bufio"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
)

func saveJar(jar http.CookieJar, base, path string) {
	u, err := url.Parse(base)
	check(err)
	f, err := os.Create(path)
	check(err)
	defer f.Close()
	w := bufio.NewWriter(f)
	defer w.Flush()
	for _, c := range jar.Cookies(u) {
		exp := "0"
		if !c.Expires.IsZero() {
			exp = strconv.FormatInt(c.Expires.Unix(), 10)
		}
		domain := u.Host
		tail := ""
		if strings.HasPrefix(c.Domain, ".") {
			domain = c.Domain
			tail = "TRUE"
		} else {
			tail = "FALSE"
		}
		secure := "FALSE"
		if c.Secure {
			secure = "TRUE"
		}
		w.WriteString("#HttpOnly_" + domain + "\t" + tail + "\t" + c.Path + "\t" + secure + "\t" + exp + "\t" + c.Name + "\t" + c.Value + "\n")
	}
}

func loadJar(jar http.CookieJar, base, path string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	u, err := url.Parse(base)
	check(err)
	var cs []*http.Cookie
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "# ") {
			continue
		}
		line = strings.TrimPrefix(line, "#HttpOnly_")
		p := strings.Split(line, "\t")
		if len(p) < 7 {
			continue
		}
		cs = append(cs, &http.Cookie{Name: p[5], Value: p[6], Path: p[2], Domain: p[0]})
	}
	check(sc.Err())
	jar.SetCookies(u, cs)
}
