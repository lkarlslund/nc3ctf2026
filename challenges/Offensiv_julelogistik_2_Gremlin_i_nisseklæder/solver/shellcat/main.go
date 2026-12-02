// Command shellcat relays one accepted connection to its own stdin and stdout,
// so the reverse shell from the Offensiv julelogistik server can be driven
// through an exec session.
//
// Usage: shellcat [-listen 127.0.0.1:4445]
package main

import (
	"flag"
	"fmt"
	"io"
	"net"
	"os"
)

func main() {
	addr := flag.String("listen", "127.0.0.1:4445", "where to listen")
	once := flag.Bool("once", true, "serve a single connection then exit")
	flag.Parse()

	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "listen:", err)
		os.Exit(1)
	}
	fmt.Fprintln(os.Stderr, "listening on", *addr)
	for {
		c, err := ln.Accept()
		if err != nil {
			fmt.Fprintln(os.Stderr, "accept:", err)
			os.Exit(1)
		}
		fmt.Fprintln(os.Stderr, "peer", c.RemoteAddr())
		done := make(chan struct{})
		go func() {
			_, _ = io.Copy(os.Stdout, c)
			close(done)
		}()
		_, _ = io.Copy(c, os.Stdin)
		c.Close()
		if *once {
			return
		}
		<-done
	}
}
