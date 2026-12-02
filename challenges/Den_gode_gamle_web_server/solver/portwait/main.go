// Command portwait blocks until a TCP port accepts a connection, so lab lanes do not
// race the httpd they just started. Exit status is 0 on success and 1 on timeout.
//
//	bin/portwait 127.0.0.1:8613 5s
package main

import (
	"flag"
	"fmt"
	"net"
	"os"
	"time"
)

func main() {
	flag.Parse()
	if flag.NArg() < 1 {
		fmt.Fprintln(os.Stderr, "usage: portwait <host:port> [timeout]")
		os.Exit(2)
	}
	addr := flag.Arg(0)
	timeout := 10 * time.Second
	if flag.NArg() > 1 {
		d, err := time.ParseDuration(flag.Arg(1))
		if err != nil {
			fmt.Fprintf(os.Stderr, "bad timeout %q: %v\n", flag.Arg(1), err)
			os.Exit(2)
		}
		timeout = d
	}
	deadline := time.Now().Add(timeout)
	for {
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err == nil {
			c.Close()
			return
		}
		if time.Now().After(deadline) {
			fmt.Fprintf(os.Stderr, "portwait %s: %v\n", addr, err)
			os.Exit(1)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
