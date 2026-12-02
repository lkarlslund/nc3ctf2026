// Command pathsweep requests many paths over one keep-alive connection so all
// of them land on the same Apache worker, and reports status, length and
// content type per path. Paths that emit a PHP warning with display_errors
// on differ in length from the 3431-byte baseline, which is the consumer
// signal for the INI-diagnostics use-after-free.
package main

import (
	"bufio"
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

var paths = []string{
	"/", "/index.php", "/index.html", "/info.php", "/phpinfo.php",
	"/admin.php", "/login.php", "/config.php", "/setup.php", "/status.php",
	"/flag.php", "/secret.php", "/backup.php", "/test.php", "/api.php",
	"/upload.php", "/files.php", "/note.php", "/notes.php", "/guestbook.php",
	"/nl.php", "/wish.php", "/wp.php", "/.htaccess", "/.htpasswd",
	"/server-status", "/server-info", "/robots.txt", "/favicon.ico",
	"/style.css", "/styles.css", "/main.css", "/app.js", "/script.js",
	"/README.md", "/readme.html", "/CHANGELOG.md", "/LICENSE",
	"/php.ini", "/composer.json", "/package.json", "/.git/HEAD",
	"/.gitignore", "/Dockerfile", "/docker-compose.yml", "/flags.txt",
	"/flag", "/flag.txt", "/nc3.txt", "/about.php", "/contact.php",
	"/search.php", "/download.php", "/file.php", "/source.php",
	"/.env", "/logs", "/log", "/uploads/", "/images/", "/css/", "/js/",
}

func main() {
	host := flag.String("host", "", "host:port")
	flag.Parse()
	if *host == "" {
		fmt.Fprintln(os.Stderr, "usage: pathsweep -host host:port")
		os.Exit(2)
	}
	conn, err := tls.Dial("tcp", *host, &tls.Config{InsecureSkipVerify: true, ServerName: strings.SplitN(*host, ":", 2)[0]})
	if err != nil {
		fmt.Fprintln(os.Stderr, "dial:", err)
		os.Exit(1)
	}
	defer conn.Close()
	br := bufio.NewReader(conn)
	for _, p := range paths {
		_ = conn.SetDeadline(time.Now().Add(25 * time.Second))
		req := "GET " + p + " HTTP/1.1\r\nHost: x\r\nUser-Agent: x\r\nAccept: */*\r\nConnection: keep-alive\r\n\r\n"
		if _, err = io.WriteString(conn, req); err != nil {
			fmt.Printf("write: %v\n", err)
			return
		}
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			fmt.Printf("%s read: %v\n", p, err)
			return
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		fmt.Printf("%-22s %d %6d %-16s\n", p, resp.StatusCode, len(b), resp.Header.Get("Content-Type"))
	}
}
