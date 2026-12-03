package main

// State probe: print what the locker shows after every single post, so the
// nonce bookkeeping (when does the locker mint a new session id?) is visible
// instead of guessed.

import (
	"crypto/elliptic"
	"flag"
	"fmt"
	"math/big"
	"sort"
	"strconv"
	"strings"
)

var p3Map = flag.Int("p3map", 0, "walk N locker steps printing session id and revealed r each time")
var p3SeqSpec = flag.String("p3seq", "", "actions: r=resend, b=bogus code (reveals the index), cN=post our code with nonce f^(j+N)")
var p3Fresh = flag.Bool("p3fresh", false, "start from a brand new locker session before a sequence")

// p3SeqRun replays a hand written action list so the pair/nonce alignment can
// be tested directly instead of guessed. j is the nonce index of the pair the
// last reveal spoke about.
func p3SeqRun(f *flow, dhex, k0hex, seq string) {
	n := elliptic.P256().Params().N
	k0 := mustInt(k0hex)
	j := -1
	slipSid := ""
	slipParcel, slipCode := "", ""
	for _, tok := range strings.Split(seq, ",") {
		tok = strings.TrimSpace(tok)
		switch {
		case tok == "n":
			f.get("/")
			f.submit("start", nil)
			parcel, code := f.slip()
			f.submit("parcel", map[string]string{"parcel": parcel})
			slipSid = f.session()
			slipParcel, slipCode = parcel, code
			f.submit("code", map[string]string{"code": code})
			fmt.Printf("new parcel  : heading=%q sid=%s slipsid=%s slip=%s/%s\n", f.heading(), p3Short(f.session()), p3Short(slipSid), parcel, code)
		case tok == "r":
			f.submit("resend", nil)
			fmt.Printf("resend      : heading=%q sid=%s\n", f.heading(), p3Short(f.session()))
		case tok == "b":
			f.submit("", map[string]string{"verification_code": p3Bogus})
			der := f.revealed()
			if der == "" {
				fmt.Printf("bogus       : heading=%q no reveal\n", f.heading())
				continue
			}
			j = p3IndexOfR(k0, n, decode(der).R, 2000)
			fmt.Printf("bogus       : heading=%q sid=%s index=%d\n", f.heading(), p3Short(f.session()), j)
		case strings.HasPrefix(tok, "d"):
			abs, err := strconv.Atoi(strings.TrimPrefix(tok, "d"))
			if err != nil {
				check(fmt.Errorf("bad absolute index %q", tok))
			}
			sid := f.session()
			cand := p3Advance(k0, n, abs)
			code := forgeWithNonce(dhex, sid, fmt.Sprintf("%064x", cand))
			f.submit("", map[string]string{"verification_code": code})
			fmt.Printf("code f^%-3d : heading=%q sid=%s\n", abs, f.heading(), p3Short(sid))
			if strings.Contains(f.last, "NC3{") {
				fmt.Println(strings.TrimSpace(stripTags(f.last)))
				return
			}
		case tok == "h":
			fmt.Println("---- page ----")
			fmt.Println(f.last)
			fmt.Println("---- end ----")
		case tok == "w":
			v := f.hidden()
			keys := make([]string, 0, len(v))
			for k := range v {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			parts := make([]string, 0, len(keys))
			for _, k := range keys {
				parts = append(parts, k+"="+v.Get(k))
			}
			fmt.Printf("form        : heading=%q %s\n", f.heading(), strings.Join(parts, " "))
		case tok == "y":
			// replay the revealed code using this page's own hidden fields,
			// without a GET in between that could mint another pair
			want := f.revealed()
			if want == "" {
				fmt.Println("rawreplay   : page reveals nothing, run b first")
				continue
			}
			v := f.hidden()
			v.Set("verification_code", want)
			f.post("/", v)
			fmt.Printf("rawreplay   : heading=%q sid=%s want=%s\n", f.heading(), p3Short(f.session()), p3Short(want))
			if strings.Contains(f.last, "NC3{") {
				fmt.Println(strings.TrimSpace(stripTags(f.last)))
				return
			}
		case strings.HasPrefix(tok, "z"):
			// post our own code for this page's session id with an absolute
			// nonce index, again with no GET in between
			abs, err := strconv.Atoi(strings.TrimPrefix(tok, "z"))
			if err != nil {
				check(fmt.Errorf("bad absolute index %q", tok))
			}
			sid := f.session()
			cand := p3Advance(k0, n, abs)
			v := f.hidden()
			v.Set("verification_code", forgeWithNonce(dhex, sid, fmt.Sprintf("%064x", cand)))
			f.post("/", v)
			fmt.Printf("rawcode f^%-2d: heading=%q sid=%s\n", abs, f.heading(), p3Short(sid))
			if strings.Contains(f.last, "NC3{") {
				fmt.Println(strings.TrimSpace(stripTags(f.last)))
				return
			}
		case tok == "x":
			// post exactly the code this page reveals, with no render in between
			want := f.revealed()
			if want == "" {
				fmt.Println("replay      : page reveals nothing, run b first")
				continue
			}
			f.submit("", map[string]string{"verification_code": want})
			fmt.Printf("replay      : heading=%q sid=%s want=%s\n", f.heading(), p3Short(f.session()), p3Short(want))
			if strings.Contains(f.last, "NC3{") {
				fmt.Println(strings.TrimSpace(stripTags(f.last)))
				return
			}
		case strings.HasPrefix(tok, "Z"):
			// answer the pair the current page shows with a window of nonce
			// exponents, reusing the page's own hidden fields so no extra GET
			// can mint another pair in between. Append /r to resend first.
			body := strings.TrimPrefix(tok, "Z")
			resend := strings.HasSuffix(body, "/r")
			body = strings.TrimSuffix(body, "/r")
			rng := strings.SplitN(body, "-", 2)
			lo, err := strconv.Atoi(rng[0])
			check(err)
			hi := lo
			if len(rng) == 2 {
				hi, err = strconv.Atoi(rng[1])
				check(err)
			}
			for i := lo; i <= hi; i++ {
				if resend || i == lo {
					rv := f.hidden()
					rv.Set("step", "resend")
					f.post("/", rv)
				}
				sid := f.session()
				cand := p3Advance(k0, n, i)
				v := f.hidden()
				v.Set("verification_code", forgeWithNonce(dhex, sid, fmt.Sprintf("%064x", cand)))
				f.post("/", v)
				head := f.heading()
				if !strings.Contains(head, "afvist") || strings.Contains(f.last, "NC3{") {
					fmt.Printf("HIT f^%-4d: heading=%q sid=%s\n", i, head, p3Short(sid))
					fmt.Println(strings.TrimSpace(stripTags(f.last)))
					return
				}
			}
			fmt.Printf("zwindow    : f^%d..%d no hit (resend=%v)\n", lo, hi, resend)
		case strings.HasPrefix(tok, "S"):
			// adaptive: measure which exponent the locker actually verified
			// from the code it reveals after each rejection, learn the step the
			// chain takes per attempt, then answer that exponent for the
			// session id the current page carries.
			rounds, err := strconv.Atoi(strings.TrimPrefix(tok, "S"))
			check(err)
			f.submit("", map[string]string{"verification_code": p3Bogus})
			e := p3IndexOfR(k0, n, decode(f.revealed()).R, 4000)
			inc := 1
			fmt.Printf("seed        : exponent=%d sid=%s\n", e, p3Short(f.session()))
			for o := 0; o < rounds; o++ {
				f.submit("resend", nil)
				sid := f.session()
				cand := p3Advance(k0, n, e+inc)
				code := forgeWithNonce(dhex, sid, fmt.Sprintf("%064x", cand))
				f.submit("", map[string]string{"verification_code": code})
				head := f.heading()
				der := f.revealed()
				fmt.Printf("attempt %d   : wanted f^%-4d (f^%d+%d) sid=%s heading=%q\n", o, e+inc, e, inc, p3Short(sid), head)
				if !strings.Contains(head, "afvist") || strings.Contains(f.last, "NC3{") {
					fmt.Println(strings.TrimSpace(stripTags(f.last)))
					return
				}
				g := p3IndexOfR(k0, n, decode(der).R, 4000)
				if g < 0 {
					fmt.Println("              : no reveal to measure from")
					continue
				}
				if g != e+inc {
					fmt.Printf("              : locker was at f^%d, step is %d\n", g, g-e)
					inc = g - e
				}
				e = g
			}
		case strings.HasPrefix(tok, "V"):
			// try alternative hashed messages: the locker may sign more than
			// the bare session id. Format V<variant>@<from>-<to>.
			at := strings.Index(tok, "@")
			if at < 0 {
				check(fmt.Errorf("bad variant %q", tok))
			}
			variant, err := strconv.Atoi(tok[len("V"):at])
			check(err)
			rng := strings.SplitN(tok[at+1:], "-", 2)
			lo, err := strconv.Atoi(rng[0])
			check(err)
			hi := lo
			if len(rng) == 2 {
				hi, err = strconv.Atoi(rng[1])
				check(err)
			}
			sid := f.session()
			attempt := f.hidden().Get("attempt_id")
			msg := p3Message(variant, sid, attempt, slipParcel, slipCode)
			for i := lo; i <= hi; i++ {
				cand := p3Advance(k0, n, i)
				code := forgeWithNonce(dhex, msg, fmt.Sprintf("%064x", cand))
				f.submit("", map[string]string{"verification_code": code})
				if h := f.heading(); h != "Verifikationskode afvist" || strings.Contains(f.last, "NC3{") {
					fmt.Printf("HIT V%d f^%-3d: heading=%q msg=%q\n", variant, i, h, msg)
					fmt.Println(strings.TrimSpace(stripTags(f.last)))
					return
				}
			}
			fmt.Printf("variant %-2d  : no hit, msg=%q\n", variant, msg)
		case strings.HasPrefix(tok, "A"):
			// sweep a window of absolute nonce indices against the session id
			// the page currently carries; the pair is fixed per attempt id, so
			// every candidate is checked against the same stored code.
			rng := strings.SplitN(strings.TrimPrefix(tok, "A"), "-", 2)
			if len(rng) != 2 {
				check(fmt.Errorf("bad range %q", tok))
			}
			lo, err := strconv.Atoi(rng[0])
			check(err)
			hi, err := strconv.Atoi(rng[1])
			check(err)
			sid := f.session()
			for i := lo; i <= hi; i++ {
				cand := p3Advance(k0, n, i)
				code := forgeWithNonce(dhex, sid, fmt.Sprintf("%064x", cand))
				f.submit("", map[string]string{"verification_code": code})
				if h := f.heading(); h != "Verifikationskode afvist" || strings.Contains(f.last, "NC3{") {
					fmt.Printf("HIT f^%-3d : heading=%q sid=%s\n", i, h, p3Short(sid))
					fmt.Println(strings.TrimSpace(stripTags(f.last)))
					return
				}
			}
			fmt.Printf("sweep f^%d..%d: no hit for sid=%s\n", lo, hi, p3Short(sid))
		case strings.HasPrefix(tok, "q"):
			abs, err := strconv.Atoi(strings.TrimPrefix(tok, "q"))
			if err != nil {
				check(fmt.Errorf("bad absolute index %q", tok))
			}
			if slipSid == "" {
				fmt.Println("slipsid     : run n first")
				continue
			}
			cand := p3Advance(k0, n, abs)
			code := forgeWithNonce(dhex, slipSid, fmt.Sprintf("%064x", cand))
			f.submit("", map[string]string{"verification_code": code})
			fmt.Printf("slipcode f^%-2d: heading=%q sid=%s\n", abs, f.heading(), p3Short(slipSid))
			if strings.Contains(f.last, "NC3{") {
				fmt.Println(strings.TrimSpace(stripTags(f.last)))
				return
			}
		case strings.HasPrefix(tok, "c"):
			if j < 0 {
				fmt.Println("code        : no calibration yet, run b first")
				continue
			}
			off, err := strconv.Atoi(strings.TrimPrefix(tok, "c"))
			if err != nil {
				check(fmt.Errorf("bad offset %q", tok))
			}
			sid := f.session()
			cand := p3Advance(k0, n, j+off)
			code := forgeWithNonce(dhex, sid, fmt.Sprintf("%064x", cand))
			f.submit("", map[string]string{"verification_code": code})
			head := f.heading()
			fmt.Printf("code j%+d     : heading=%q sid=%s\n", off, head, p3Short(sid))
			if strings.Contains(f.last, "NC3{") {
				fmt.Println(strings.TrimSpace(stripTags(f.last)))
				return
			}
		default:
			check(fmt.Errorf("unknown action %q", tok))
		}
	}
}

// p3DumpLine prints the state the locker left us in.
func p3DumpLine(f *flow, label string, k0 *big.Int) {
	n := elliptic.P256().Params().N
	sid := f.session()
	hidden := f.hidden().Get("session_id")
	der := f.revealed()
	step := f.hidden().Get("step")
	line := fmt.Sprintf("%-22s step=%-10s heading=%-24q sid=%s hidden=%s",
		label, step, f.heading(), p3Short(sid), p3Short(hidden))
	if der != "" {
		sig := decode(der)
		line += fmt.Sprintf(" r=%.10x", sig.R)
		if k0 != nil {
			// Which recurrence step produced this r?
			k := new(big.Int).Set(k0)
			for t := 0; t < 400; t++ {
				x, _ := elliptic.P256().ScalarBaseMult(k.Bytes())
				if new(big.Int).Mod(x, n).Cmp(sig.R) == 0 {
					line += fmt.Sprintf(" = f^%d(k0)", t)
					break
				}
				k = p3Next(k, n)
			}
		}
	}
	fmt.Println(line)
}

func p3Short(s string) string {
	if len(s) > 16 {
		return s[:16]
	}
	return s
}

// p3MapRun walks the flow and then alternates resend / reject, printing state.
func p3MapRun(f *flow, rounds int, k0hex string) {
	var k0 *big.Int
	if k0hex != "" {
		v, ok := new(big.Int).SetString(k0hex, 16)
		if !ok {
			check(fmt.Errorf("bad nonce %q", k0hex))
		}
		k0 = v
	}
	p3DumpLine(f, "after code page", k0)
	for i := 0; i < rounds; i++ {
		f.submit("resend", nil)
		p3DumpLine(f, fmt.Sprintf("round %d resend", i), k0)
		f.submit("", map[string]string{"verification_code": p3Bogus})
		p3DumpLine(f, fmt.Sprintf("round %d reject", i), k0)
	}
}

// p3Message builds one of the candidate strings the locker could have hashed
// into its verification code.
func p3Message(variant int, sid, attempt, parcel, code string) string {
	switch variant {
	case 0:
		return sid
	case 1:
		return attempt
	case 2:
		return attempt + sid
	case 3:
		return sid + attempt
	case 4:
		return parcel + sid
	case 5:
		return sid + parcel
	case 6:
		return parcel
	case 7:
		return code
	case 8:
		return parcel + code
	case 9:
		return code + sid
	case 10:
		return attempt + ":" + sid
	case 11:
		return sid + ":" + attempt
	case 12:
		return attempt + ":" + sid + ":" + parcel
	case 13:
		return parcel + ":" + code + ":" + sid
	}
	check(fmt.Errorf("unknown message variant %d", variant))
	return ""
}

// p3AnswerRun turns what the locker shows into what it wants. Pass the code it
// just revealed together with the session id shown beside it: the rejection
// mints the next pair, so the answer is our signature for that session id one
// chain step further. Candidates for a step of 0, 1 and 2 are printed because
// the number of renders between the reveal and the next post varies.
func p3AnswerRun(dhex, khex, spec string) {
	n := elliptic.P256().Params().N
	parts := strings.Split(spec, ":")
	if len(parts) < 2 || len(parts) > 3 {
		check(fmt.Errorf("expected '<revealed b64>:<session id>[:extra]', got %q", spec))
	}
	sig := decode(parts[0])
	sid := parts[1]
	extra := 0
	if len(parts) == 3 {
		var err error
		extra, err = strconv.Atoi(parts[2])
		check(err)
	}
	base := mustInt(khex)
	j := p3IndexOfR(base, n, sig.R, 4000)
	if j < 0 {
		check(fmt.Errorf("revealed code is not on the chain from %x", base))
	}
	fmt.Printf("revealed code sits at f^%d; type this for session id %s\n", j, sid)
	for _, step := range []int{1 + extra, extra, 2 + extra} {
		cand := p3Advance(base, n, j+step)
		fmt.Printf("step %+d: %s\n", step, forgeWithNonce(dhex, sid, fmt.Sprintf("%064x", cand)))
	}
}
