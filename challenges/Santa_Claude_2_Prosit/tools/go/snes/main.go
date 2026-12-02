// Command snes probes the Santa Claude pod's sshd for the "sneeze" overflow.
//
// It speaks only the SSH version exchange, an optional SSH_MSG_SERVICE_REQUEST
// and a raw KEXINIT, so oversized fields can be tested without a crypto
// library. The reply size tells which fields sshd tolerates at which length.
package main

import (
	"flag"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

func main() {
	host := flag.String("host", "127.0.0.1", "ssh host")
	port := flag.Int("port", 22, "ssh port")
	mode := flag.String("mode", "banner", "banner|lines|service|algs")
	from := flag.Int("from", 100, "first length to try")
	to := flag.Int("to", 2000, "last length to try")
	step := flag.Int("step", 100, "length step")
	pad := flag.String("pad", "A", "filler byte string")
	verbose := flag.Bool("v", false, "print the reply head")
	flag.Parse()

	for n := *from; n <= *to; n += *step {
		filler := strings.Repeat(*pad, n/len(*pad)+1)[:n]
		out, err := probe(*host, fmt.Sprint(*port), *mode, filler)
		if err != nil {
			fmt.Printf("%-6d fejl   %v\n", n, err)
			continue
		}
		head := ""
		if *verbose && len(out) > 0 {
			head = " " + strings.ReplaceAll(out[:min(len(out), 30)], "\n", "|")
		}
		fmt.Printf("%-6d %d byte%s%s\n", n, len(out), replyKind(out), head)
	}
}

// replyKind labels the reply so a change of behaviour stands out.
func replyKind(out string) string {
	switch {
	case out == "":
		return " (ingen svar)"
	case strings.HasPrefix(out, "SSH-"):
		return " (banner)"
	default:
		return " (binær)"
	}
}

// probe opens one connection, sends the mode's packets and reads until quiet.
// The length under test is the length of filler.
func probe(host, port, mode, filler string) (string, error) {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, fmt.Sprint(port)), 5*time.Second)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(6 * time.Second))

	var banner string
	switch mode {
	case "banner":
		banner = "SSH-2.0-" + filler + "\r\n"
	case "lines":
		banner = "SSH-2.0-" + filler + "\r\nSSH-2.0-anden\r\n"
	case "service", "algs":
		banner = "SSH-2.0-probe\r\n"
	default:
		return "", fmt.Errorf("ukendt mode %q", mode)
	}
	if _, err := io.WriteString(conn, banner); err != nil {
		return "", err
	}
	switch mode {
	case "service":
		if _, err := conn.Write(packet(5, str(filler))); err != nil {
			return "", err
		}
	case "algs":
		if _, err := conn.Write(kexinit(filler)); err != nil {
			return "", err
		}
	}
	return drain(conn)
}

// drain reads whatever the server sends before the connection goes quiet.
func drain(conn net.Conn) (string, error) {
	var got []byte
	buf := make([]byte, 4096)
	for {
		conn.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
		n, err := conn.Read(buf)
		got = append(got, buf[:n]...)
		if err != nil || n == 0 || len(got) > 8192 {
			break
		}
	}
	return string(got), nil
}

// kexinit builds an SSH_MSG_KEXINIT with filler in the first name list.
func kexinit(filler string) []byte {
	algs := []string{
		filler,
		"ssh-ed25519,rsa-sha2-512",
		"chacha20-poly1305@openssh.com,aes256-gcm@openssh.com",
		"chacha20-poly1305@openssh.com,aes256-gcm@openssh.com",
		"umac-128-etm@openssh.com,hmac-sha2-256-etm@openssh.com",
		"umac-128-etm@openssh.com,hmac-sha2-256-etm@openssh.com",
		"none", "none", "", "",
	}
	var body []byte
	body = append(body, make([]byte, 16)...)
	for _, a := range algs {
		body = append(body, str(a)...)
	}
	body = append(body, 0, 0, 0, 0, 0)
	return packet(20, body)
}

// packet frames a payload as an unencrypted SSH packet.
func packet(typ byte, payload []byte) []byte {
	body := append([]byte{typ}, payload...)
	padLen := (8 - (len(body)+4)%8) % 8
	if padLen < 4 {
		padLen += 8
	}
	total := len(body) + padLen + 1
	pkt := make([]byte, 0, total+4)
	pkt = append(pkt, byte(total>>16), byte(total>>8), byte(total), byte(padLen))
	pkt = append(pkt, body...)
	return append(pkt, make([]byte, padLen)...)
}

// str encodes one SSH string with its length prefix.
func str(s string) []byte {
	b := make([]byte, 4, 4+len(s))
	b[0], b[1], b[2], b[3] = byte(len(s)>>24), byte(len(s)>>16), byte(len(s)>>8), byte(len(s))
	return append(b, s...)
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
