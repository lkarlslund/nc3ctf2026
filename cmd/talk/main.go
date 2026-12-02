// Command talk drives a TLS line protocol: it sends the given lines one at a
// time, pausing until the server goes quiet, and prints the transcript.
//
// Usage: talk <host> <port> [line ...]
package main

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"os"
	"time"
)

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: talk <host> <port> [line ...]")
		os.Exit(1)
	}
	host, port := os.Args[1], os.Args[2]
	conn, err := tls.Dial("tcp", host+":"+port, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		fmt.Fprintln(os.Stderr, "dial:", err)
		os.Exit(1)
	}
	defer conn.Close()

	reader := bufio.NewReader(conn)
	drain := func(label string) {
		if label != "" {
			fmt.Printf("\n--- %s\n", label)
		}
		_ = conn.SetReadDeadline(time.Now().Add(1200 * time.Millisecond))
		for {
			line, err := reader.ReadString('\n')
			if line != "" {
				fmt.Print(stripANSI(line))
			}
			if err != nil {
				if err != io.EOF {
					return
				}
				return
			}
			_ = conn.SetReadDeadline(time.Now().Add(1200 * time.Millisecond))
		}
	}

	drain("greeting")
	for _, line := range os.Args[3:] {
		if _, err := io.WriteString(conn, line+"\n"); err != nil {
			fmt.Fprintln(os.Stderr, "write:", err)
			return
		}
		drain("> " + line)
	}
}

// stripANSI removes SGR escape sequences so the transcript stays greppable.
func stripANSI(s string) string {
	out := make([]rune, 0, len(s))
	rs := []rune(s)
	for i := 0; i < len(rs); i++ {
		if rs[i] == 0x1b && i+1 < len(rs) && rs[i+1] == '[' {
			j := i + 2
			for j < len(rs) && (rs[j] == ';' || (rs[j] >= '0' && rs[j] <= '9')) {
				j++
			}
			if j < len(rs) {
				i = j
				continue
			}
		}
		out = append(out, rs[i])
	}
	return string(out)
}
