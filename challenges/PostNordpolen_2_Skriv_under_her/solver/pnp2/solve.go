package main

// Full locker flow: walk start -> parcel -> code, harvest signature samples
// by rejecting resends, recover the fixed-nonce key and forge the final code.

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"fmt"
	"math/big"
	"mime/multipart"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"unicode/utf8"
)

type flow struct {
	c         *http.Client
	base      string
	last      string
	multipart bool
	charset   string
	status    string
}

var (
	reInputAll = regexp.MustCompile(`(?s)<input[^>]*>`)
	reStep     = regexp.MustCompile(`<h1>([^<]*)</h1>`)
	reSlip     = regexp.MustCompile(`(?s)<aside class="slip".*?</aside>`)
	reDD       = regexp.MustCompile(`<dd>([^<]*)</dd>`)
	reSession  = regexp.MustCompile(`(?s)<div class="session">.*?<code>([^<]*)</code>`)
	reRevealed = regexp.MustCompile(`class="verification-value">([^<]*)<`)
)

func newFlow(base, jar string) *flow {
	j, err := cookiejar.New(nil)
	check(err)
	f := &flow{c: &http.Client{Jar: j}, base: strings.TrimRight(base, "/")}
	if jar != "" {
		loadJar(j, f.base+"/", jar)
	}
	return f
}

func (f *flow) save(jar string) {
	if jar != "" {
		saveJar(f.c.Jar, f.base+"/", jar)
	}
}

func (f *flow) get(path string) string {
	return f.send("GET", path, nil)
}

func (f *flow) post(path string, v url.Values) string {
	return f.send("POST", path, &v)
}

func (f *flow) send(method, path string, v *url.Values) string {
	u := f.base + "/" + strings.TrimLeft(path, "/")
	var body *strings.Reader
	if v != nil {
		body = strings.NewReader(v.Encode())
	} else {
		body = strings.NewReader("")
	}
	var req *http.Request
	var err error
	if v != nil && f.multipart {
		var buf bytes.Buffer
		w := multipart.NewWriter(&buf)
		for k, vs := range *v {
			for _, x := range vs {
				_ = w.WriteField(k, x)
			}
		}
		_ = w.Close()
		req, err = http.NewRequest("POST", u, &buf)
		req.Header.Set("Content-Type", w.FormDataContentType())
	} else {
		req, err = http.NewRequest(method, u, body)
		if v != nil {
			if f.charset != "" {
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset="+f.charset)
			} else {
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			}
		}
	}
	check(err)
	resp, err := f.c.Do(req)
	check(err)
	defer resp.Body.Close()
	b := make([]byte, 0, 4096)
	buf := make([]byte, 4096)
	for {
		n, err := resp.Body.Read(buf)
		b = append(b, buf[:n]...)
		if err != nil {
			break
		}
	}
	f.last = string(b)
	f.status = resp.Status
	return f.last
}

// hidden returns the name=value pairs of every input on the last page.
func (f *flow) hidden() url.Values {
	v := url.Values{}
	for _, in := range reInputAll.FindAllString(f.last, -1) {
		n := reName.FindStringSubmatch(in)
		if n == nil {
			continue
		}
		val := reValue.FindStringSubmatch(in)
		if val == nil {
			continue
		}
		v.Set(n[1], val[1])
	}
	return v
}

func (f *flow) submit(step string, extra map[string]string) string {
	v := f.hidden()
	if step != "" {
		v.Set("step", step)
	}
	for k, val := range extra {
		v.Set(k, val)
	}
	// verification_code is never a hidden field, so it must be supplied.
	delete(v, "verification_code")
	return f.post("/", v)
}

func (f *flow) heading() string {
	m := reStep.FindStringSubmatch(f.last)
	if m == nil {
		return "?"
	}
	return m[1]
}

func (f *flow) session() string {
	m := reSession.FindStringSubmatch(f.last)
	if m == nil {
		return ""
	}
	return strings.TrimSpace(m[1])
}

func (f *flow) revealed() string {
	m := reRevealed.FindStringSubmatch(f.last)
	if m == nil {
		return ""
	}
	return strings.TrimSpace(m[1])
}

func (f *flow) slip() (parcel, code string) {
	m := reSlip.FindString(f.last)
	if m == "" {
		return "", ""
	}
	dd := reDD.FindAllStringSubmatch(m, -1)
	if len(dd) >= 2 {
		return dd[0][1], dd[1][1]
	}
	return "", ""
}

func solve(base, jar string, samples int) {
	f := newFlow(base, jar)
	f.get("/")
	parcel, code := f.slip()
	if parcel == "" || code == "" {
		f.submit("start", nil)
		parcel, code = f.slip()
	}
	fmt.Printf("slip: parcel=%s code=%s\n", parcel, code)
	f.submit("start", nil)
	fmt.Printf("step=%s heading=%s\n", f.hidden().Get("step"), f.heading())
	f.submit("", map[string]string{"parcel": parcel})
	fmt.Printf("step=%s heading=%s\n", f.hidden().Get("step"), f.heading())
	f.submit("", map[string]string{"code": code})
	fmt.Printf("step=%s heading=%s session=%s\n", f.hidden().Get("step"), f.heading(), f.session())

	if *seedKey != "" {
		lastKey = *seedKey
		if *seedK != "" {
			lastNonce = *seedK
		}
	}
	type pair struct{ msg, sig string }
	var got []pair
	if *seedKey == "" {
		for len(got) < samples {
			f.submit("resend", nil)
			sid := f.session()
			if sid == "" {
				fmt.Println("no session on resend page:", f.heading())
				return
			}
			f.submit("", map[string]string{"verification_code": "MEQCIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="})
			sig := f.revealed()
			if sig == "" {
				fmt.Println("no revealed code for session", sid, "heading", f.heading())
				return
			}
			fmt.Printf("sample %d: %s : %s\n", len(got)+1, sid, sig)
			got = append(got, pair{sid, sig})
		}
		spec := got[0].msg + ":" + got[0].sig + "," + got[1].msg + ":" + got[1].sig
		doRecover(spec)
	}

	// Sign the session the server is currently waiting for. The accepted
	// submission comes from a page that has already been rejected once, so
	// burn the requested number of codes before asking for the last one.
	for i := 0; i < *preBurn; i++ {
		f.submit("", map[string]string{"verification_code": "MEQCIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="})
	}
	if *useSID == "" {
		f.submit("resend", nil)
	}
	sid := f.session()
	if *useSID != "" {
		sid = *useSID
	}
	out, usedK := forgeClean(lastKey, sid)
	if lastNonce != "" {
		out = forgeWithNonce(lastKey, sid, lastNonce)
		usedK = lastNonce
	}
	if *useK != "" {
		out = forgeWithNonce(lastKey, sid, *useK)
		usedK = *useK
	}
	fmt.Printf("forging for session %s with k=%s -> %s\n", sid, usedK, out)
	f.submit("", map[string]string{"verification_code": out})
	fmt.Printf("heading=%s\n", f.heading())
	if got := f.revealed(); got != "" {
		fmt.Printf("expected  = %s\n", got)
	}
	fmt.Println(strip(f.last))
	f.save(jar)
}

func strip(h string) string {
	var b strings.Builder
	in := false
	for _, r := range h {
		switch r {
		case '<':
			in = true
			b.WriteByte('\n')
		case '>':
			in = false
		default:
			if !in {
				b.WriteRune(r)
			}
		}
	}
	var lines []string
	for _, l := range strings.Split(b.String(), "\n") {
		l = strings.TrimSpace(l)
		if l != "" {
			lines = append(lines, l)
		}
	}
	return strings.Join(lines, "\n")
}

// replay walks to the signature step, burns one code, then submits the
// revealed code back a few ways to see which the locker accepts.
func replay(base, jar string) {
	f := newFlow(base, jar)
	f.get("/")
	parcel, code := f.slip()
	f.submit("start", nil)
	f.submit("", map[string]string{"parcel": parcel})
	f.submit("", map[string]string{"code": code})
	fmt.Printf("at signature: heading=%s session=%s\n", f.heading(), f.session())
	f.submit("", map[string]string{"verification_code": "MEQCIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="})
	sid, c := f.session(), f.revealed()
	fmt.Printf("burned: heading=%s session=%s reveal=%s\n", f.heading(), sid, c)
	tries := []map[string]string{
		{"step": "signature", "session_id": sid, "verification_code": c},
		{"session_id": sid, "verification_code": c},
		{"step": "verify", "session_id": sid, "verification_code": c},
		{"step": "check", "session_id": sid, "verification_code": c},
	}
	for i, t := range tries {
		f.submit("", t)
		fmt.Printf("try %d (%v): heading=%s session=%s reveal=%s\n", i+1, t["step"], f.heading(), f.session(), f.revealed())
		if !strings.Contains(f.heading(), "afvist") {
			fmt.Println(strip(f.last))
			return
		}
	}
}

// trace walks the flow and prints the exact form body, the response cookie and
// the session/code the locker shows, for every request.
func trace(base, jar string) {
	f := newFlow(base, jar)
	steps := []map[string]string{nil, {"step": "start"}, {"step": "parcel", "parcel": "PNP-241200002412"},
		{"step": "code", "code": "024126"},
		{"step": "signature", "verification_code": "MEQCIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="},
		{"step": "signature", "verification_code": "MEQCIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}}
	for i, st := range steps {
		var body string
		if st == nil {
			body = "(GET)"
			f.get("/")
		} else {
			v := f.hidden()
			for k, val := range st {
				v.Set(k, val)
			}
			delete(v, "verification_code")
			if c, ok := st["verification_code"]; ok {
				v.Set("verification_code", c)
			}
			body = v.Encode()
			f.post("/", v)
		}
		fmt.Printf("[%d] body=%s\n    -> heading=%s session=%s reveal=%s\n", i, body, f.heading(), f.session(), f.revealed())
		if cj := f.c.Jar.Cookies(mustURL(base)); len(cj) > 0 {
			fmt.Printf("    cookie=%s\n", cj[0].Value)
		}
	}
}

func mustURL(s string) *url.URL {
	u, err := url.Parse(strings.TrimRight(s, "/") + "/")
	check(err)
	return u
}

// burns walks to the signature step and rejects the code n times, printing the
// session id and expected code each time to reveal what varies.
func burns(base, jar string, n int) {
	f := newFlow(base, jar)
	f.get("/")
	parcel, code := f.slip()
	f.submit("start", nil)
	f.submit("", map[string]string{"parcel": parcel})
	f.submit("", map[string]string{"code": code})
	fmt.Printf("shown: session=%s\n", f.session())
	for i := 0; i < n; i++ {
		f.submit("", map[string]string{"verification_code": "MEQCIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="})
		fmt.Printf("burn %d: heading=%s session=%s reveal=%s\n", i+1, f.heading(), f.session(), f.revealed())
	}
}

// multipartMode walks the flow and submits the final code as
// multipart/form-data instead of urlencoded, to rule out + handling.
func multipartMode(base, jar string) {
	f := newFlow(base, jar)
	f.multipart = true
	f.get("/")
	parcel, code := f.slip()
	f.submit("start", nil)
	f.submit("", map[string]string{"parcel": parcel})
	f.submit("", map[string]string{"code": code})
	if !f.harvest() {
		fmt.Println("harvest failed:", f.heading())
		return
	}
	sid := f.session()
	out, usedK := forgeClean(lastKey, sid)
	if *useK != "" {
		out, usedK = forgeWithNonce(lastKey, sid, *useK), *useK
	}
	fmt.Printf("multipart submit session=%s k=%s code=%s\n", sid, usedK, out)
	f.submit("", map[string]string{"verification_code": out})
	fmt.Printf("heading=%s reveal=%s\n", f.heading(), f.revealed())
	if *useK == "" {
		// The locker accepts any valid signature, so try the canonical
		// fixed-nonce code too if the first try was rejected.
		f.submit("resend", nil)
		sid = f.session()
		out = forgeWithNonce(lastKey, sid, lastNonce)
		fmt.Printf("multipart resubmit session=%s code=%s\n", sid, out)
		f.submit("", map[string]string{"verification_code": out})
		fmt.Printf("heading=%s reveal=%s\n", f.heading(), f.revealed())
	}
}

// aliasNames submits the correct code under several plausible field names, to
// find the one the locker handler actually reads.
func aliasNames(base, jar string) {
	f := newFlow(base, jar)
	f.get("/")
	parcel, code := f.slip()
	f.submit("start", nil)
	f.submit("", map[string]string{"parcel": parcel})
	f.submit("", map[string]string{"code": code})
	if !f.harvest() {
		fmt.Println("harvest failed:", f.heading())
		return
	}
	sid := f.session()
	out := forgeWithNonce(lastKey, sid, lastNonce)
	fmt.Printf("session=%s k=%s code=%s\n", sid, lastNonce, out)
	f.submit("", map[string]string{
		"verification_code": out,
		"verifikationskode": out,
		"verification":      out,
		"kode":              out,
		"signature":         out,
		"session":           sid,
		"sid":               sid,
		"session_id":        sid,
	})
	fmt.Printf("heading=%s reveal=%s\n", f.heading(), f.revealed())
	fmt.Println(strip(f.last))
}

// harvest burns codes on this flow until lastKey and lastNonce are known.
func (f *flow) harvest() bool {
	if *seedKey != "" {
		lastKey = *seedKey
		if *seedK != "" {
			lastNonce = *seedK
		}
		return true
	}
	var msg, sig string
	for i := 0; i < 2; i++ {
		f.submit("resend", nil)
		sid := f.session()
		if sid == "" {
			return false
		}
		f.submit("", map[string]string{"verification_code": "MEQCIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="})
		c := f.revealed()
		if c == "" {
			return false
		}
		if i == 0 {
			msg, sig = sid, c
		} else {
			doRecover(msg + ":" + sig + "," + sid + ":" + c)
		}
	}
	return lastKey != ""
}

// evolve walks the flow, then repeatedly submits the code the locker last
// revealed (or our fixed-nonce forge for the shown session), printing how the
// session id and the signature's r change per request.
func evolve(base, jar string, rounds int) {
	f := newFlow(base, jar)
	f.get("/")
	parcel, code := f.slip()
	f.submit("start", nil)
	f.submit("", map[string]string{"parcel": parcel})
	f.submit("", map[string]string{"code": code})
	if !f.harvest() {
		fmt.Println("harvest failed:", f.heading())
		return
	}
	for i := 0; i < rounds; i++ {
		sid := f.session()
		rev := f.revealed()
		submit := rev
		if submit == "" {
			submit = forgeWithNonce(lastKey, sid, lastNonce)
		}
		label := "forge"
		if rev != "" {
			label = "reveal"
		}
		f.submit("", map[string]string{"verification_code": submit})
		fmt.Printf("round %d sent(%s) sent_r=%s sent_for_sid=%s -> heading=%q page_sid=%s reveal_r=%s reveal=%s\n",
			i, label, short(submit), sid, f.heading(), sid, short(f.revealed()), f.revealed())
	}
}

func short(b64 string) string {
	if b64 == "" {
		return "-"
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(raw) < 8 {
		return "?"
	}
	// DER: 30 len 02 len r...
	if raw[2] == 0x02 {
		rl := int(raw[3])
		if 4+rl <= len(raw) {
			return fmt.Sprintf("%x", raw[4:4+rl])[:12]
		}
	}
	return "?"
}

// compare checks which string the revealed signature is actually valid over:
// the displayed Session-ID, the hidden form field, or the attempt id.
func compare(base, jar string) {
	f := newFlow(base, jar)
	f.get("/")
	parcel, code := f.slip()
	f.submit("start", nil)
	f.submit("", map[string]string{"parcel": parcel})
	f.submit("", map[string]string{"code": code})
	if !f.harvest() {
		fmt.Println("harvest failed:", f.heading())
		return
	}
	for i := 0; i < 3; i++ {
		f.submit("resend", nil)
		shown := f.session()
		hidden := f.hidden().Get("session_id")
		attempt := f.hidden().Get("attempt_id")
		f.submit("", map[string]string{"verification_code": "MEQCIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="})
		rev := f.revealed()
		fmt.Printf("round %d shown=%s hidden=%s attempt=%s\n", i, shown, hidden, attempt)
		fmt.Printf("   reveal=%s\n", rev)
		for name, msg := range map[string]string{"shown": shown, "hidden": hidden, "attempt": attempt, "shown+hidden": shown + hidden} {
			fmt.Printf("   verify over %-13s = %v\n", name, verifyKey(lastKey, msg, rev))
		}
	}
}

// verifyKey reports whether b64 is a valid signature of msg under key dhex.
func verifyKey(dhex, msg, b64 string) bool {
	if dhex == "" || b64 == "" {
		return false
	}
	d, ok := new(big.Int).SetString(dhex, 16)
	if !ok {
		return false
	}
	c := elliptic.P256().Params()
	pub := &ecdsa.PublicKey{Curve: elliptic.P256()}
	pub.X, pub.Y = c.ScalarBaseMult(d.Bytes())
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return false
	}
	h := sha256.Sum256([]byte(msg))
	return ecdsa.VerifyASN1(pub, h[:], raw)
}

// dumpStep walks the flow and prints every input and code element per page.
func dumpStep(base, jar string) {
	f := newFlow(base, jar)
	show := func(tag string) {
		fmt.Printf("== %s | heading=%s\n", tag, f.heading())
		for _, in := range inputTags(f.last) {
			fmt.Println("   ", in)
		}
		for _, c := range codeTags(f.last) {
			fmt.Println("   <code>", c)
		}
		for _, s := range sectionTags(f.last) {
			fmt.Println("   <section>", s)
		}
	}
	show("GET /")
	f.submit("start", nil)
	show("start")
	parcel, code := f.slip()
	f.submit("", map[string]string{"parcel": parcel})
	show("parcel")
	f.submit("", map[string]string{"code": code})
	show("code")
	if !f.harvest() {
		fmt.Println("harvest failed")
		return
	}
	f.submit("resend", nil)
	show("resend")
	f.submit("", map[string]string{"verification_code": "MEQCIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="})
	show("rejected")
	fmt.Println("== raw tail of rejected page")
	fmt.Println(strip(f.last))
}

func inputTags(h string) []string {
	var out []string
	for _, m := range findAll(h, `<input[^>]*>`) {
		out = append(out, m)
	}
	return out
}

func codeTags(h string) []string {
	var out []string
	for _, m := range findAll(h, `<code[^>]*>[^<]*</code>`) {
		out = append(out, m)
	}
	return out
}

func sectionTags(h string) []string {
	var out []string
	for _, m := range findAll(h, `<(section|button|textarea|select)[^>]*>`) {
		out = append(out, m)
	}
	return out
}

func findAll(h, re string) []string {
	out := []string{}
	start := 0
	tag := re[:7]
	for {
		i := strings.Index(h[start:], tag)
		if i < 0 {
			break
		}
		i += start
		end := strings.Index(h[i:], ">")
		if end < 0 {
			break
		}
		end += i
		out = append(out, h[i:end+1])
		start = end + 1
	}
	return out
}

// steps walks to the signature page once per candidate step value, so an
// unknown step resetting the attempt does not hide the later candidates.
func steps(base, jar string, names []string) {
	if *seedKey != "" {
		lastKey = *seedKey
		if *seedK != "" {
			lastNonce = *seedK
		}
	}
	for _, s := range names {
		f := newFlow(base, jar)
		f.get("/")
		parcel, code := f.slip()
		f.submit("start", nil)
		f.submit("", map[string]string{"parcel": parcel})
		f.submit("", map[string]string{"code": code})
		f.submit(s, nil)
		fmt.Printf("%-12s heading=%-28s session=%s reveal=%s\n", s, f.heading(), f.session(), short(f.revealed()))
	}
	fmt.Println("--- with a valid signature posted on the same step")
	for _, s := range names {
		f := newFlow(base, jar)
		f.get("/")
		parcel, code := f.slip()
		f.submit("start", nil)
		f.submit("", map[string]string{"parcel": parcel})
		f.submit("", map[string]string{"code": code})
		if !f.harvest() {
			fmt.Println("harvest failed")
			return
		}
		f.submit("resend", nil)
		sid := f.session()
		good := forgeWithNonce(lastKey, sid, lastNonce)
		f.submit(s, map[string]string{"verification_code": good})
		fmt.Printf("%-12s heading=%-28s session=%s reveal=%s\n", s, f.heading(), f.session(), short(f.revealed()))
	}
}

// matrix harvests n (session, code) pairs with resends, then submits every
// cross pairing to find the combination the locker accepts.
func matrix(base, jar string, n int) {
	f := newFlow(base, jar)
	f.get("/")
	parcel, code := f.slip()
	f.submit("start", nil)
	f.submit("", map[string]string{"parcel": parcel})
	f.submit("", map[string]string{"code": code})
	if !f.harvest() {
		fmt.Println("harvest failed")
		return
	}
	type pair struct{ sid, code string }
	var ps []pair
	for i := 0; i < n; i++ {
		f.submit("resend", nil)
		sid := f.session()
		if sid == "" {
			fmt.Println("no session:", f.heading())
			return
		}
		ps = append(ps, pair{sid, forgeWithNonce(lastKey, sid, lastNonce)})
	}
	for i, p := range ps {
		fmt.Printf("pair %d: %s %s\n", i, p.sid, p.code)
	}
	for i, psid := range ps {
		for j, pcode := range ps {
			f.submit("signature", map[string]string{"session_id": psid.sid, "verification_code": pcode.code})
			if h := f.heading(); h != "Verifikationskode afvist" {
				fmt.Printf("ACCEPTED row=%d col=%d heading=%q session=%s\n", i, j, h, f.session())
				fmt.Println(strip(f.last))
				return
			}
		}
		fmt.Printf("row %d: all %d columns rejected\n", i, len(ps))
	}
}

// reversedPair exploits the argument order of the supplied verify(): it calls
// verify_key.verify(signature, session_id, sigdecode=sigdecode_der), so the
// session_id string is parsed as the DER signature over the decoded code.
// Post a code we choose plus the DER of its signature as the session id.
func reversedPair(base, jar string) {
	f := newFlow(base, jar)
	f.get("/")
	parcel, code := f.slip()
	f.submit("start", nil)
	f.submit("", map[string]string{"parcel": parcel})
	f.submit("", map[string]string{"code": code})
	if !f.harvest() {
		fmt.Println("harvest failed")
		return
	}
	tried := 0
	for n := 0; n < 200000 && tried < 12; n++ {
		msg := fmt.Sprintf("pakke-%d", n)
		der := derBytes(lastKey, msg, lastNonce)
		if !utf8.Valid(der) || len(der) > 158 {
			continue
		}
		tried++
		f.submit("signature", map[string]string{"session_id": string(der), "verification_code": base64.StdEncoding.EncodeToString([]byte(msg))})
		h := f.heading()
		fmt.Printf("msg=%-16s der=%x -> heading=%q\n", msg, der, h)
		if h != "Verifikationskode afvist" {
			fmt.Println(strip(f.last))
			f.save(jar)
			return
		}
	}
	fmt.Printf("no acceptance after %d tries\n", tried)
}

// derBytes signs msg under dhex with nonce khex and returns the DER signature.
func derBytes(dhex, msg, khex string) []byte {
	out := forgeWithNonce(dhex, msg, khex)
	raw, err := base64.StdEncoding.DecodeString(out)
	check(err)
	return raw
}

// signDER signs msg with an explicit nonce and returns the DER signature.
func signDER(dhex, msg string, k *big.Int) []byte {
	d, ok := new(big.Int).SetString(dhex, 16)
	if !ok {
		panic("bad key")
	}
	c := elliptic.P256().Params()
	n := c.N
	k = new(big.Int).Mod(k, n)
	if k.Sign() == 0 {
		k = big.NewInt(1)
	}
	rx, _ := c.ScalarBaseMult(k.Bytes())
	r := new(big.Int).Mod(rx, n)
	z := hashInt(msg)
	kinv := new(big.Int).ModInverse(k, n)
	s := new(big.Int).Mul(kinv, new(big.Int).Add(z, new(big.Int).Mul(r, d)))
	s.Mod(s, n)
	if s.Sign() == 0 {
		return nil
	}
	der, err := asn1.Marshal(struct{ R, S *big.Int }{r, s})
	check(err)
	return der
}

// utf8RoundTrip reports whether b survives being sent as a form field and
// re-encoded to UTF-8 by the server.
func utf8RoundTrip(b []byte) bool {
	return utf8.Valid(b) && string([]byte(string(b))) == string(b)
}

// pairMode posts a DER-shaped session id with the code it signs.
func pairMode(base, jar string) {
	f := newFlow(base, jar)
	f.get("/")
	parcel, code := f.slip()
	f.submit("start", nil)
	f.submit("", map[string]string{"parcel": parcel})
	f.submit("", map[string]string{"code": code})
	if !f.harvest() {
		fmt.Println("harvest failed")
		return
	}
	msg := "pakke"
	found := 0
	for i := 0; i < 400000 && found < 8; i++ {
		k := new(big.Int).SetUint64(uint64(i) * 1000003)
		der := signDER(lastKey, msg, k)
		if len(der) == 0 || len(der) > 158 || !utf8RoundTrip(der) {
			continue
		}
		found++
		f.submit("signature", map[string]string{"session_id": string(der), "verification_code": base64.StdEncoding.EncodeToString([]byte(msg))})
		h := f.heading()
		fmt.Printf("try %d der=%q -> heading=%q\n", found, string(der), h)
		if h != "Verifikationskode afvist" {
			fmt.Println(strip(f.last))
			f.save(jar)
			return
		}
	}
	fmt.Printf("no acceptance (found %d candidates)\n", found)
}

// ownMode posts our own session id with a signature whose base64 has no +, /
// or = padding, so no transport mangling can explain a rejection.
func ownMode(base, jar string, mp bool) {
	f := newFlow(base, jar)
	f.multipart = mp
	f.get("/")
	parcel, code := f.slip()
	f.submit("start", nil)
	f.submit("", map[string]string{"parcel": parcel})
	f.submit("", map[string]string{"code": code})
	if !f.harvest() {
		fmt.Println("harvest failed:", f.heading())
		return
	}
	d, ok := new(big.Int).SetString(lastKey, 16)
	if !ok {
		panic("bad key")
	}
	_ = d
	cands := []string{"0123456789abcdef0123456789abcdef", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", f.session()}
	for _, sid := range cands {
		var good string
		for i := 1; i < 2000000 && good == ""; i++ {
			out := forgeWithNonce(lastKey, sid, fmt.Sprintf("%x", i))
			if !strings.ContainsAny(out, "+/=") {
				good = out
			}
		}
		if good == "" {
			fmt.Printf("sid=%s no clean signature found\n", sid)
			continue
		}
		f.submit("signature", map[string]string{"session_id": sid, "verification_code": good})
		h := f.heading()
		fmt.Printf("multipart=%v sid=%s code=%s -> heading=%q page_session=%s reveal=%s\n", mp, sid, good, h, f.session(), f.revealed())
		if h != "Verifikationskode afvist" {
			fmt.Println(strip(f.last))
			f.save(jar)
			return
		}
	}
}

// guessMode posts codes signed with the fixed nonce over candidate messages,
// while keeping the session_id field at the value the page shows.
func guessMode(base, jar string) {
	f := newFlow(base, jar)
	f.get("/")
	parcel, slip := f.slip()
	f.submit("start", nil)
	f.submit("", map[string]string{"parcel": parcel})
	f.submit("", map[string]string{"code": slip})
	if !f.harvest() {
		fmt.Println("harvest failed:", f.heading())
		return
	}
	sid := f.session()
	attempt := f.hidden().Get("attempt_id")
	fmt.Printf("sid=%s attempt=%s parcel=%s slip=%s\n", sid, attempt, parcel, slip)
	msgs := []string{
		sid, attempt, parcel, slip,
		sid + attempt, attempt + sid,
		sid + "." + attempt, attempt + "." + sid,
		sid + "|" + attempt, attempt + "|" + sid,
		sid + ":" + attempt,
		sid + parcel, parcel + sid,
		sid + slip, slip + sid,
		sid + attempt + parcel, parcel + attempt + sid,
		sid + "|" + parcel + "|" + slip,
		"session:" + sid,
		sid + "\n",
		strings.ToUpper(sid),
		sid + slip + attempt,
		attempt + parcel,
		parcel + "|" + slip,
		sid + "|" + slip,
		sid + " " + attempt,
	}
	for _, m := range msgs {
		code := forgeWithNonce(lastKey, m, lastNonce)
		f.submit("signature", map[string]string{"session_id": sid, "verification_code": code})
		h := f.heading()
		if h != "Verifikationskode afvist" {
			fmt.Printf("ACCEPTED msg=%q code=%s heading=%q\n", m, code, h)
			fmt.Println(strip(f.last))
			f.save(jar)
			return
		}
		fmt.Printf("rejected msg=%q\n", m)
	}
	// Also try posting older session ids as the session_id field.
	for _, x := range []string{sid, attempt, "0123456789abcdef0123456789abcdef"} {
		code := forgeWithNonce(lastKey, x, lastNonce)
		f.submit("signature", map[string]string{"session_id": x, "verification_code": code})
		if h := f.heading(); h != "Verifikationskode afvist" {
			fmt.Printf("ACCEPTED sid=%q code=%s heading=%q\n", x, code, h)
			fmt.Println(strip(f.last))
			f.save(jar)
			return
		}
		fmt.Printf("rejected sid=%q\n", x)
	}
}

// hunt searches nonces in parallel for a signature whose DER survives a
// UTF-8 form round trip, then posts it with the code it signs.
func hunt(base, jar string, workers int, budget int64) {
	f := newFlow(base, jar)
	f.get("/")
	parcel, slip := f.slip()
	f.submit("start", nil)
	f.submit("", map[string]string{"parcel": parcel})
	f.submit("", map[string]string{"code": slip})
	if !f.harvest() {
		fmt.Println("harvest failed:", f.heading())
		return
	}
	msg := "pakke"
	code := base64.StdEncoding.EncodeToString([]byte(msg))
	type cand struct {
		k   *big.Int
		der []byte
	}
	out := make(chan cand, 16)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			c := elliptic.P256().Params()
			n := c.N
			d, ok := new(big.Int).SetString(lastKey, 16)
			if !ok {
				return
			}
			z := hashInt(msg)
			for i := int64(w); i < budget; i += int64(workers) {
				k := new(big.Int).SetInt64(i + 1)
				rx, _ := c.ScalarBaseMult(k.Bytes())
				r := new(big.Int).Mod(rx, n)
				if r.Sign() == 0 {
					continue
				}
				s := new(big.Int).Mul(new(big.Int).ModInverse(k, n), new(big.Int).Add(z, new(big.Int).Mul(r, d)))
				s.Mod(s, n)
				if s.Sign() == 0 {
					continue
				}
				der, err := asn1.Marshal(struct{ R, S *big.Int }{r, s})
				if err != nil {
					continue
				}
				if utf8.Valid(der) && len(der) <= 158 {
					out <- cand{k: k, der: der}
					return
				}
			}
		}(w)
	}
	go func() { wg.Wait(); close(out) }()

	got := 0
	for c := range out {
		got++
		f.submit("signature", map[string]string{"session_id": string(c.der), "verification_code": code})
		h := f.heading()
		fmt.Printf("candidate %d k=%s der=%q -> heading=%q\n", got, c.k.Text(16), string(c.der), h)
		if h != "Verifikationskode afvist" {
			fmt.Println(strip(f.last))
			f.save(jar)
			return
		}
		if got >= 4 {
			return
		}
	}
	fmt.Printf("no UTF-8-safe DER found in budget %d x %d\n", workers, budget)
}

// swap posts the revealed DER as raw bytes in session_id and the session id
// string base64'd in verification_code, which is the pair the reversed
// verify_key.verify(data, signature) argument order accepts.
func swap(base, jar, charset string) {
	f := newFlow(base, jar)
	f.charset = charset
	f.get("/")
	parcel, slip := f.slip()
	f.submit("start", nil)
	f.submit("", map[string]string{"parcel": parcel})
	f.submit("", map[string]string{"code": slip})
	f.submit("", map[string]string{"verification_code": "MEQCIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="})
	sid := f.session()
	rev := f.revealed()
	if sid == "" || rev == "" {
		fmt.Println("no pair:", f.heading())
		return
	}
	raw, err := base64.StdEncoding.DecodeString(rev)
	check(err)
	fmt.Printf("charset=%-8s burned pair sid=%s der=%x\n", charset, sid, raw)
	f.submit("signature", map[string]string{
		"session_id":        string(raw),
		"verification_code": base64.StdEncoding.EncodeToString([]byte(sid)),
	})
	fmt.Printf("charset=%-8s -> status=%s heading=%q shown=%s reveal=%s\n",
		charset, f.status, f.heading(), f.session(), short(f.revealed()))
	if f.heading() != "Verifikationskode afvist" {
		fmt.Println(strip(f.last))
		f.save(jar)
	}
}

// probe posts a table of (session_id, code) shapes and reports the status line,
// heading and whether the reveal block appears.
func probe(base, jar string) {
	f := newFlow(base, jar)
	f.get("/")
	parcel, slip := f.slip()
	f.submit("start", nil)
	f.submit("", map[string]string{"parcel": parcel})
	f.submit("", map[string]string{"code": slip})
	sid := f.session()
	fmt.Printf("page sid=%s step=%s\n", sid, f.hidden().Get("step"))
	der := "0lUCIQDwRDFh"
	cases := [][2]string{
		{sid, "MEQCIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="},
		{sid, "%%%bad"},
		{sid, "AAAA"},
		{sid, ""},
		{"zzz", "MEQCIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="},
		{"", "MEQCIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="},
		{der, "cGFra2U="},
		{der + "==", "cGFraw=="},
		{sid + " ", "MEQCIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="},
		{" " + sid, "MEQCIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="},
	}
	for _, c := range cases {
		f.submit("signature", map[string]string{"session_id": c[0], "verification_code": c[1]})
		fmt.Printf("sid=%-36q code=%-46q -> %s heading=%q reveal=%v\n",
			c[0], c[1], f.status, f.heading(), f.revealed() != "")
	}
}

// combos burns one pair, then posts it in the shapes the two possible argument
// orders accept, base64 or raw in either field. One attempt answers all of them.
func combos(base, jar string) {
	f := newFlow(base, jar)
	f.get("/")
	parcel, slip := f.slip()
	f.submit("start", nil)
	f.submit("", map[string]string{"parcel": parcel})
	f.submit("", map[string]string{"code": slip})
	f.submit("", map[string]string{"verification_code": "MEQCIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="})
	sid := f.session()
	rev := f.revealed()
	if sid == "" || rev == "" {
		fmt.Println("no pair:", f.heading())
		return
	}
	raw, err := base64.StdEncoding.DecodeString(rev)
	check(err)
	b64sid := base64.StdEncoding.EncodeToString([]byte(sid))
	b64der := base64.StdEncoding.EncodeToString(raw)
	shapes := []struct {
		name              string
		sidField, codeFld string
	}{
		{"A sid=rawDER code=b64(sid)", string(raw), b64sid},
		{"B sid=b64DER  code=b64(sid)", b64der, b64sid},
		{"C sid=rawDER code=sid", string(raw), sid},
		{"D sid=b64DER  code=sid", b64der, sid},
		{"E sid=b64DER  code=b64DER", b64der, b64der},
		{"F sid=sid     code=b64DER", sid, b64der},
	}
	for _, sh := range shapes {
		f.submit("signature", map[string]string{
			"session_id":        sh.sidField,
			"verification_code": sh.codeFld,
		})
		head := f.heading()
		flag := strings.Contains(f.last, "NC3{")
		fmt.Printf("%-26s -> %s %-26s reveal=%s flag=%v\n",
			sh.name, f.status, head, short(f.revealed()), flag)
		if head != "Verifikationskode afvist" || flag {
			fmt.Println("  BODY:", strip(f.last))
			f.save(jar)
			return
		}
	}
	f.save(jar)
}

// nest burns one pair and posts the revealed code base64-wrapped n times, in
// case the handler decodes the field more than once.
func nest(base, jar string, depth int) {
	f := newFlow(base, jar)
	f.get("/")
	parcel, slip := f.slip()
	f.submit("start", nil)
	f.submit("", map[string]string{"parcel": parcel})
	f.submit("", map[string]string{"code": slip})
	f.submit("", map[string]string{"verification_code": "MEQCIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="})
	sid := f.session()
	rev := f.revealed()
	if sid == "" || rev == "" {
		fmt.Println("no pair:", f.heading())
		return
	}
	fmt.Println("sid", sid)
	code := rev
	for i := 1; i <= depth; i++ {
		f.submit("signature", map[string]string{"session_id": sid, "verification_code": code})
		head := f.heading()
		fmt.Printf("b64^%-2d len=%-3d -> %s %-26s reveal=%s\n",
			i, len(code), f.status, head, short(f.revealed()))
		if head != "Verifikationskode afvist" || strings.Contains(f.last, "NC3{") {
			fmt.Println("  BODY:", strip(f.last))
			f.save(jar)
			return
		}
		code = base64.StdEncoding.EncodeToString([]byte(code))
	}
	f.save(jar)
}

// html walks to the signature step and writes every page verbatim, so the raw
// markup (labels, help text, notes) can be read.
func html(base, jar, dir string) {
	f := newFlow(base, jar)
	write := func(name string) {
		if f.last == "" {
			return
		}
		p := fmt.Sprintf("%s/%s.html", dir, name)
		check(os.WriteFile(p, []byte(f.last), 0o644))
		fmt.Println("wrote", p, len(f.last), "bytes heading=", f.heading())
	}
	f.get("/")
	write("0-home")
	parcel, slip := f.slip()
	f.submit("start", nil)
	write("1-start")
	f.submit("", map[string]string{"parcel": parcel})
	write("2-parcel")
	f.submit("", map[string]string{"code": slip})
	write("3-code")
	f.submit("", map[string]string{"verification_code": "MEQCIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="})
	write("4-signature")
	f.save(jar)
}

// offset walks the flow, then in each round posts the code revealed for the
// *previous* session id against the session id currently on the page. It tests
// whether the locker reveals the code belonging to the next session instead of
// the one just burned.
func offset(base, jar string, rounds int) {
	f := newFlow(base, jar)
	f.get("/")
	parcel, code := f.slip()
	f.submit("start", nil)
	f.submit("", map[string]string{"parcel": parcel})
	f.submit("", map[string]string{"code": code})
	prevCode := "MEQCIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	prevSid := ""
	for i := 0; i < rounds; i++ {
		sid := f.session()
		rev := f.revealed()
		fmt.Printf("round %d page_sid=%s reveal_on_page=%s\n", i, sid, short(rev))
		// Post the code the locker revealed for the previous session.
		f.submit("", map[string]string{"verification_code": prevCode, "session_id": prevSid})
		fmt.Printf("   posted prev_r=%s (for sid %s) -> heading=%q page_sid=%s reveal_r=%s\n",
			short(prevCode), prevSid, f.heading(), f.session(), short(f.revealed()))
		if strings.Contains(f.heading(), "Godkend") {
			fmt.Printf("   ACCEPTED code=%s sid=%s\n", prevCode, prevSid)
			fmt.Println("--- page ---")
			fmt.Println(f.last)
			return
		}
		prevCode = f.revealed()
		prevSid = f.session()
		if prevCode == "" {
			fmt.Println("   no reveal on page, burning a code")
			f.submit("", map[string]string{"verification_code": "MEQCIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="})
			prevCode = f.revealed()
			prevSid = f.session()
		}
		f.submit("resend", nil)
	}
}

// queue tests whether the code the locker reveals for one session is accepted
// by a session dist steps later: the app may pre-generate the next codes.
// Each round posts the reveal from dist rounds back (a bogus code while the
// queue is still filling), records that session's reveal, then resends.
func queue(base, jar string, dist, rounds int) {
	f := newFlow(base, jar)
	f.get("/")
	parcel, code := f.slip()
	f.submit("start", nil)
	f.submit("", map[string]string{"parcel": parcel})
	f.submit("", map[string]string{"code": code})
	var q []string
	bogus := "MEQCIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	for i := 0; i < rounds; i++ {
		cand := bogus
		label := "bogus"
		if len(q) > dist {
			cand = q[len(q)-1-dist]
			label = fmt.Sprintf("reveal[%d]", len(q)-1-dist)
		}
		sidBefore := f.session()
		f.submit("", map[string]string{"verification_code": cand})
		head := f.heading()
		fmt.Printf("round %d sid=%s posted=%s r=%s -> heading=%q reveal=%s\n",
			i, sidBefore, label, short(cand), head, short(f.revealed()))
		if strings.Contains(f.last, "NC3{") {
			fmt.Printf("ACCEPTED dist=%d code=%s\n", dist, cand)
			fmt.Println(strip(f.last))
			return
		}
		rev := f.revealed()
		if rev == "" {
			f.submit("", map[string]string{"verification_code": bogus})
			rev = f.revealed()
		}
		if rev == "" {
			fmt.Println("no reveal, stopping")
			return
		}
		q = append(q, rev)
		f.submit("resend", nil)
	}
}

// queuesweep tests many queue offsets in one pass: round i posts the reveal
// recorded i sessions back, so a pre-generated pool of codes is covered for
// every offset in the same number of sessions a single offset would need.
func queuesweep(base, jar string, rounds int) {
	f := newFlow(base, jar)
	f.get("/")
	parcel, code := f.slip()
	f.submit("start", nil)
	f.submit("", map[string]string{"parcel": parcel})
	f.submit("", map[string]string{"code": code})
	var q []string
	bogus := "MEQCIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	for i := 0; i < rounds; i++ {
		cand := bogus
		label := "bogus"
		if i > 0 && len(q) > i {
			cand = q[len(q)-1-i]
			label = fmt.Sprintf("offset %d", i)
		}
		sidBefore := f.session()
		f.submit("", map[string]string{"verification_code": cand})
		head := f.heading()
		fmt.Printf("round %d sid=%s posted=%s r=%s -> heading=%q reveal=%s\n",
			i, sidBefore, label, short(cand), head, short(f.revealed()))
		if strings.Contains(f.last, "NC3{") {
			fmt.Printf("ACCEPTED offset=%d code=%s\n", i, cand)
			fmt.Println(strip(f.last))
			return
		}
		rev := f.revealed()
		if rev == "" {
			f.submit("", map[string]string{"verification_code": bogus})
			rev = f.revealed()
		}
		if rev == "" {
			fmt.Println("no reveal, stopping")
			return
		}
		q = append(q, rev)
		f.submit("resend", nil)
	}
}

// degen posts degenerate or unusual code shapes against a fresh session and
// prints the heading plus the full page after each step, so the state machine
// of the locker is visible.
func degen(base, jar string) {
	f := newFlow(base, jar)
	f.get("/")
	parcel, code := f.slip()
	f.submit("start", nil)
	f.submit("", map[string]string{"parcel": parcel})
	f.submit("", map[string]string{"code": code})
	shapes := []struct {
		name, sid, val string
	}{
		{"zero-r no s", "", "MEQCIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="},
		{"zero-r with s", "", "MEQCIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAgIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="},
		{"zero r,s page sid", "", ""},
	}
	for _, sh := range shapes {
		val := sh.val
		if val == "" {
			val = "MEUCIQDwRDFhAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
		}
		f.submit("resend", nil)
		pageSid := f.session()
		sid := sh.sid
		if sid == "page" {
			sid = pageSid
		}
		f.submit("", map[string]string{"verification_code": val, "session_id": sid})
		fmt.Printf("%-20s page_sid=%s posted_sid=%s -> status=%s heading=%q reveal=%s\n", sh.name, pageSid, sid, f.status, f.heading(), short(f.revealed()))
		body := f.last
		if i := strings.Index(body, "NC3{"); i >= 0 {
			end := min(i+60, len(body))
			fmt.Printf("   FLAG: %s\n", body[i:end])
		}
		// Follow up with a plain GET to see whether the flag only shows later.
		f.get("/")
		fmt.Printf("   after GET heading=%q reveal=%s\n", f.heading(), short(f.revealed()))
		if i := strings.Index(f.last, "NC3{"); i >= 0 {
			end := min(i+60, len(f.last))
			fmt.Printf("   FLAG after GET: %s\n", f.last[i:end])
		}
	}
}

// oracle posts a list of chosen session ids and prints the code the locker
// reveals for each, so we can see whether the signed message follows the
// session id we send.
func oracle(base, jar, sids string) {
	f := newFlow(base, jar)
	f.get("/")
	parcel, code := f.slip()
	f.submit("start", nil)
	f.submit("", map[string]string{"parcel": parcel})
	f.submit("", map[string]string{"code": code})
	for _, sid := range strings.Split(sids, ",") {
		f.submit("resend", nil)
		f.submit("", map[string]string{"verification_code": "AAAA", "session_id": sid})
		rev := f.revealed()
		fmt.Printf("sent sid=%s page_sid=%s heading=%q reveal_r=%s reveal=%s\n", sid, f.session(), f.heading(), short(rev), rev)
	}
}

// mangle burns one code, then reposts the revealed signature with a different
// s (and other small variations) to see which parts of the code the locker
// actually checks.
func mangle(base, jar string) {
	f := newFlow(base, jar)
	f.get("/")
	parcel, code := f.slip()
	f.submit("start", nil)
	f.submit("", map[string]string{"parcel": parcel})
	f.submit("", map[string]string{"code": code})
	f.submit("", map[string]string{"verification_code": "AAAA"})
	rev := f.revealed()
	sid := f.session()
	if rev == "" {
		fmt.Println("no reveal:", f.heading())
		return
	}
	fmt.Printf("session=%s reveal=%s\n", sid, rev)
	n := elliptic.P256().Params().N
	d := decode(rev)
	variants := []struct {
		name string
		r, s *big.Int
	}{
		{"same", d.R, d.S},
		{"s=1", d.R, big.NewInt(1)},
		{"s=2", d.R, big.NewInt(2)},
		{"s=n-s", d.R, new(big.Int).Sub(n, d.S)},
		{"s+1", d.R, new(big.Int).Add(d.S, big.NewInt(1))},
		{"r=1", big.NewInt(1), d.S},
		{"r=n-r", new(big.Int).Sub(n, d.R), d.S},
		{"r=0", big.NewInt(0), d.S},
	}
	for _, v := range variants {
		raw, err := asn1.Marshal(struct{ R, S *big.Int }{v.r, v.s})
		if err != nil {
			continue
		}
		b64 := base64.StdEncoding.EncodeToString(raw)
		f.submit("", map[string]string{"verification_code": b64, "session_id": sid})
		head := f.heading()
		flag := ""
		if i := strings.Index(f.last, "NC3{"); i >= 0 {
			end := min(i+70, len(f.last))
			flag = " FLAG=" + f.last[i:end]
		}
		fmt.Printf("%-8s -> heading=%q reveal_r=%s%s\n", v.name, head, short(f.revealed()), flag)
	}
}

// reuse harvests one (session id, code) pair, then posts that exact pair in a
// fresh attempt. It shows whether the locker looks the session id up globally
// instead of only against the session the current page is waiting for.
func reuse(base string) {
	a := newFlow(base, "")
	a.get("/")
	pa, ca := a.slip()
	a.submit("start", nil)
	a.submit("", map[string]string{"parcel": pa})
	a.submit("", map[string]string{"code": ca})
	a.submit("", map[string]string{"verification_code": "AAAA"})
	sidA, codeA := a.session(), a.revealed()
	if codeA == "" {
		fmt.Println("no reveal:", a.heading())
		return
	}
	fmt.Printf("harvested sid=%s code_r=%s\n", sidA, short(codeA))

	b := newFlow(base, "")
	b.get("/")
	pb, cb := b.slip()
	b.submit("start", nil)
	b.submit("", map[string]string{"parcel": pb})
	b.submit("", map[string]string{"code": cb})
	fmt.Printf("fresh attempt page_sid=%s heading=%q\n", b.session(), b.heading())
	b.submit("", map[string]string{"verification_code": codeA, "session_id": sidA})
	head := b.heading()
	fmt.Printf("posted harvested pair -> heading=%q reveal_r=%s\n", head, short(b.revealed()))
	if i := strings.Index(b.last, `class="flag"`); i >= 0 {
		end := min(i+200, len(b.last))
		fmt.Printf("   FLAG PAGE: %s\n", strings.Join(strings.Fields(b.last[i:end]), " "))
	}
	if i := strings.Index(b.last, "NC3{"); i >= 0 {
		end := min(i+70, len(b.last))
		fmt.Printf("   FLAG: %s\n", b.last[i:end])
	}
}
