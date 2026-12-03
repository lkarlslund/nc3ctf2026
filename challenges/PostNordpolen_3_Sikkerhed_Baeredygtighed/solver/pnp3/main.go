// Command pnp2 drives the PostNordpolen 2 locker flow and, once two
// signatures are known, recovers the fixed-nonce ECDSA key to forge a
// verification code.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"net/textproto"
	"net/url"
	"os"
	"regexp"
	"strings"
)

var (
	base       = flag.String("url", "", "instance base URL")
	getPath    = flag.String("get", "", "GET this path (default /)")
	post       = flag.String("post", "", "POST form fields, comma separated k=v")
	cookie     = flag.String("cookie", "", "jar file to persist cookies in")
	recover    = flag.String("recover", "", "msg:sigB64,msg:sigB64 -> recover private key")
	forge      = flag.String("forge", "", "privkeyhex:sessionid -> base64 DER signature")
	runSolve   = flag.Bool("solve", false, "walk the whole flow, recover the key and forge the final code")
	runSamples = flag.Int("samples", 2, "signature samples to harvest for -solve")
	seedKey    = flag.String("key", "", "known private key hex, skips harvesting")
	seedK      = flag.String("k", "", "known nonce hex to sign with")
	preBurn    = flag.Int("preburn", 0, "reject n codes before the final resend")
	runHTML    = flag.String("html", "", "walk the flow and write each page into this folder")
	runNest    = flag.Int("nest", 0, "post the revealed code base64-wrapped n times")
	runCombos  = flag.Bool("combos", false, "post one pair in every base64/raw shape")
	runProbe   = flag.Bool("probe", false, "post malformed session_id and code shapes")
	runCharset = flag.String("charset", "", "Content-Type charset for the form, e.g. latin-1")
	runSwap    = flag.Bool("swap", false, "post DER in session_id and base64 session id in the code")
	runHunt    = flag.Bool("hunt", false, "search for a UTF-8-safe DER session id and post it")
	runHuntN   = flag.Int64("budget", 4000000, "nonces per worker for -hunt")
	runHuntW   = flag.Int("workers", 8, "parallel nonce searchers")
	runGuess   = flag.Bool("guess", false, "try candidate signed messages with the fixed nonce")
	runOwn     = flag.Bool("own", false, "post our own session id with a +-/ free signature")
	runPair2   = flag.Bool("pair2", false, "post a UTF-8 safe DER session id with its code")
	runPair    = flag.Bool("pair", false, "post a DER-shaped session id (reversed verify args)")
	runMtx     = flag.Int("matrix", 0, "harvest n pairs and try every cross pairing")
	runSteps   = flag.String("steps", "", "comma separated step values to try")
	runDump    = flag.Bool("dump", false, "print every input and code element per step")
	runCmp     = flag.Bool("compare", false, "check what string the revealed code signs")
	runEvo     = flag.Int("evolve", 0, "repeatedly submit the last revealed code, printing r each round")
	runAlias   = flag.Bool("alias", false, "submit the code under several field names")
	runMP      = flag.Bool("multipart", false, "send the form as multipart/form-data")
	runBurns   = flag.Int("burns", 0, "reject the code n times and print what the locker shows")
	runTrace   = flag.Bool("trace", false, "print every request body and the state it leaves")
	runReplay  = flag.Bool("replay", false, "burn one code, then replay the revealed code")
	runOffset  = flag.Int("offset", 0, "post the previous session's revealed code against the current session id n times")
	runDegen   = flag.Bool("degen", false, "post degenerate code shapes and print the locker state after each")
	runOracle  = flag.String("oracle", "", "comma separated session ids to ask the locker about")
	runMangle  = flag.Bool("mangle", false, "burn a code, then repost it with a changed s or r")
	runReuse   = flag.Bool("reuse", false, "post a harvested session id and code pair in a fresh attempt")
	queueDist  = flag.Int("queue", -1, "post the reveal from N sessions back, to test a pre-generated code queue")
	queueRnds  = flag.Int("qrounds", 30, "rounds for -queue")
	qsweep     = flag.Int("qsweep", 0, "one pass testing every queue offset up to N")
	useK       = flag.String("usek", "", "nonce to sign the final code with")
	useSID     = flag.String("sid", "", "session id to sign instead of the displayed one")
	head       = flag.Bool("head", false, "also print response headers")
)

func main() {
	flag.Parse()
	if *p3Run {
		p3Main()
		return
	}
	if *runHTML != "" {
		check(os.MkdirAll(*runHTML, 0o755))
		html(*base, *cookie, *runHTML)
		return
	}
	if *runNest > 0 {
		nest(*base, *cookie, *runNest)
		return
	}
	if *runCombos {
		combos(*base, *cookie)
		return
	}
	if *runProbe {
		if *base == "" {
			flag.Usage()
			return
		}
		probe(*base, *cookie)
		return
	}
	if *runSwap {
		if *base == "" {
			flag.Usage()
			return
		}
		swap(*base, *cookie, *runCharset)
		return
	}
	if *runHunt {
		if *base == "" {
			flag.Usage()
			return
		}
		hunt(*base, *cookie, *runHuntW, *runHuntN)
		return
	}
	if *runGuess {
		if *base == "" {
			flag.Usage()
			return
		}
		guessMode(*base, *cookie)
		return
	}
	if *runOwn {
		if *base == "" {
			flag.Usage()
			return
		}
		ownMode(*base, *cookie, *runMP)
		return
	}
	if *runPair2 {
		if *base == "" {
			flag.Usage()
			return
		}
		pairMode(*base, *cookie)
		return
	}
	if *runPair {
		if *base == "" {
			flag.Usage()
			return
		}
		reversedPair(*base, *cookie)
		return
	}
	if *runMtx > 0 {
		if *base == "" {
			flag.Usage()
			return
		}
		matrix(*base, *cookie, *runMtx)
		return
	}
	if *runSteps != "" {
		if *base == "" {
			flag.Usage()
			return
		}
		steps(*base, *cookie, strings.Split(*runSteps, ","))
		return
	}
	if *runDump {
		if *base == "" {
			flag.Usage()
			return
		}
		dumpStep(*base, *cookie)
		return
	}
	if *runCmp {
		if *base == "" {
			flag.Usage()
			return
		}
		compare(*base, *cookie)
		return
	}
	if *runEvo > 0 {
		if *base == "" {
			flag.Usage()
			return
		}
		evolve(*base, *cookie, *runEvo)
		return
	}
	if *runAlias {
		if *base == "" {
			flag.Usage()
			return
		}
		aliasNames(*base, *cookie)
		return
	}
	if *runMP {
		if *base == "" {
			flag.Usage()
			return
		}
		multipartMode(*base, *cookie)
		return
	}
	if *runBurns > 0 {
		if *base == "" {
			flag.Usage()
			return
		}
		burns(*base, *cookie, *runBurns)
		return
	}
	if *runTrace {
		if *base == "" {
			flag.Usage()
			return
		}
		trace(*base, *cookie)
		return
	}
	if *runReuse {
		if *base == "" {
			flag.Usage()
			return
		}
		reuse(*base)
		return
	}
	if *runMangle {
		if *base == "" {
			flag.Usage()
			return
		}
		mangle(*base, *cookie)
		return
	}
	if *runOracle != "" {
		if *base == "" {
			flag.Usage()
			return
		}
		oracle(*base, *cookie, *runOracle)
		return
	}
	if *runDegen {
		if *base == "" {
			flag.Usage()
			return
		}
		degen(*base, *cookie)
		return
	}
	if *qsweep > 0 {
		if *base == "" {
			fmt.Fprintln(os.Stderr, "-qsweep needs -url")
			os.Exit(1)
		}
		queuesweep(*base, *cookie, *qsweep)
		return
	}
	if *queueDist >= 0 {
		if *base == "" {
			fmt.Fprintln(os.Stderr, "-queue needs -url")
			os.Exit(1)
		}
		queue(*base, *cookie, *queueDist, *queueRnds)
		return
	}
	if *runOffset > 0 {
		if *base == "" {
			flag.Usage()
			return
		}
		offset(*base, *cookie, *runOffset)
		return
	}
	if *runReplay {
		if *base == "" {
			flag.Usage()
			return
		}
		replay(*base, *cookie)
		return
	}
	if *runSolve {
		if *base == "" {
			flag.Usage()
			return
		}
		solve(*base, *cookie, *runSamples)
		return
	}
	if *recover != "" {
		doRecover(*recover)
		return
	}
	if *forge != "" {
		doForge(*forge)
		return
	}
	if *base == "" {
		flag.Usage()
		return
	}
	jar, err := cookiejar.New(nil)
	check(err)
	c := &http.Client{Jar: jar}
	if *cookie != "" {
		loadJar(jar, *base, *cookie)
	}
	u := strings.TrimRight(*base, "/") + "/"
	if *getPath != "" {
		u = strings.TrimRight(*base, "/") + "/" + strings.TrimLeft(*getPath, "/")
	}
	var body io.Reader
	hdr := http.Header{}
	if *post != "" {
		form := url.Values{}
		for _, kv := range strings.Split(*post, ",") {
			k, v, _ := strings.Cut(kv, "=")
			form.Set(strings.TrimSpace(k), strings.TrimSpace(v))
		}
		body = strings.NewReader(form.Encode())
		hdr.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	method := "GET"
	if *post != "" {
		method = "POST"
	}
	req, err := http.NewRequest(method, u, body)
	check(err)
	for k, vs := range hdr {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	resp, err := c.Do(req)
	check(err)
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	check(err)
	if *cookie != "" {
		saveJar(jar, *base, *cookie)
	}
	fmt.Printf("status %d %s len=%d\n", resp.StatusCode, resp.Status, len(b))
	if *head {
		for k, vs := range resp.Header {
			for _, v := range vs {
				fmt.Printf("%s: %s\n", textproto.CanonicalMIMEHeaderKey(k), v)
			}
		}
	}
	fmt.Println(string(b))
	fmt.Println("--- fields ---")
	for _, f := range fields(string(b)) {
		fmt.Println(f)
	}
}

var (
	reInput = regexp.MustCompile(`(?s)<input[^>]*>`)
	reName  = regexp.MustCompile(`name="([^"]*)"`)
	reValue = regexp.MustCompile(`value="([^"]*)"`)
	reForm  = regexp.MustCompile(`(?s)<form[^>]*>.*?</form>`)
)

func fields(html string) []string {
	var out []string
	for _, form := range reForm.FindAllString(html, -1) {
		for _, in := range reInput.FindAllString(form, -1) {
			n := reName.FindStringSubmatch(in)
			if n == nil {
				continue
			}
			v := reValue.FindStringSubmatch(in)
			val := ""
			if v != nil {
				val = v[1]
			}
			out = append(out, fmt.Sprintf("%s=%s", n[1], val))
		}
	}
	return out
}

type ecdsaSig struct{ R, S *big.Int }

// lastKey and lastNonce hold the recovered key and fixed nonce as hex
// after doRecover.
var (
	lastKey   string
	lastNonce string
)

// forgeWith signs msg with the recovered key using nonce k (default 1).
func forgeWith(dhex, msg string) string {
	return forgeWithNonce(dhex, msg, "1")
}

func forgeWithNonce(dhex, msg, khex string) string {
	c := elliptic.P256().Params()
	n := c.N
	d, ok := new(big.Int).SetString(dhex, 16)
	if !ok {
		check(fmt.Errorf("bad private key %q", dhex))
	}
	k, ok := new(big.Int).SetString(khex, 16)
	if !ok {
		check(fmt.Errorf("bad nonce %q", khex))
	}
	x, _ := c.ScalarBaseMult(k.Bytes())
	r := new(big.Int).Mod(x, n)
	if r.Sign() == 0 {
		check(fmt.Errorf("degenerate nonce"))
	}
	z := hashInt(msg)
	s := new(big.Int).Add(z, new(big.Int).Mul(r, d))
	s.Mul(s, new(big.Int).ModInverse(k, n))
	s.Mod(s, n)
	der, err := asn1.Marshal(ecdsaSig{R: r, S: s})
	check(err)
	return base64.StdEncoding.EncodeToString(der)
}

func doRecover(spec string) {
	m1, s1 := parsePair(strings.Split(spec, ",")[0])
	m2, s2 := parsePair(strings.Split(spec, ",")[1])
	c := elliptic.P256().Params()
	n := c.N
	z1 := hashInt(m1)
	z2 := hashInt(m2)
	sig1 := decode(s1)
	sig2 := decode(s2)
	if sig1.R.Cmp(sig2.R) != 0 {
		fmt.Println("WARNING: r differs, nonces are not identical")
	}
	// k = (z1 - z2) / (s1 - s2) mod n
	dz := mod(z1, z2, n)
	ds := mod(sig1.S, sig2.S, n)
	k := new(big.Int).Mul(dz, new(big.Int).ModInverse(ds, n))
	k.Mod(k, n)
	// d = (s*k - z) / r mod n
	sk := new(big.Int).Mul(sig1.S, k)
	sk.Mod(sk, n)
	num := mod(sk, z1, n)
	d := new(big.Int).Mul(num, new(big.Int).ModInverse(sig1.R, n))
	d.Mod(d, n)
	out, _ := json.Marshal(map[string]string{
		"k":  k.Text(16),
		"d":  d.Text(16),
		"r":  sig1.R.Text(16),
		"s":  sig1.S.Text(16),
		"z1": z1.Text(16),
	})
	fmt.Println(string(out))
	lastKey = d.Text(16)
	lastNonce = k.Text(16)
	pub := &ecdsa.PublicKey{Curve: elliptic.P256()}
	pub.X, pub.Y = c.ScalarBaseMult(d.Bytes())
	h := sha256.Sum256([]byte(m1))
	raw, err := base64.StdEncoding.DecodeString(s1)
	check(err)
	if !ecdsa.VerifyASN1(pub, h[:], raw) {
		fmt.Println("check: signature does NOT verify with recovered key")
		return
	}
	fmt.Println("check: recovered key verifies both signatures")
}

func doForge(spec string) {
	dhex, sid, ok := strings.Cut(spec, ":")
	if !ok {
		fmt.Println("forge wants privkeyhex:sessionid")
		return
	}
	if *seedK != "" {
		*nonce = *seedK
	}
	c := elliptic.P256().Params()
	n := c.N
	d, ok := new(big.Int).SetString(dhex, 16)
	if !ok {
		fmt.Println("bad key")
		return
	}
	k, ok := new(big.Int).SetString("1", 16)
	if *nonce != "" {
		k, ok = new(big.Int).SetString(*nonce, 16)
	}
	if !ok {
		fmt.Println("bad nonce")
		return
	}
	x, _ := c.ScalarBaseMult(k.Bytes())
	r := new(big.Int).Mod(x, n)
	if r.Sign() == 0 {
		fmt.Println("degenerate nonce")
		return
	}
	z := hashInt(sid)
	kinv := new(big.Int).ModInverse(k, n)
	s := new(big.Int).Add(z, new(big.Int).Mul(r, d))
	s.Mul(s, kinv)
	s.Mod(s, n)
	der, err := asn1.Marshal(ecdsaSig{R: r, S: s})
	check(err)
	fmt.Println(base64.StdEncoding.EncodeToString(der))
}

var nonce = flag.String("nonce", "", "hex nonce for -forge (default 1)")

func parsePair(s string) (string, string) {
	m, b, _ := strings.Cut(s, ":")
	return strings.TrimSpace(m), strings.TrimSpace(b)
}

func decode(b64 string) ecdsaSig {
	raw, err := base64.StdEncoding.DecodeString(b64)
	check(err)
	var sig ecdsaSig
	_, err = asn1.Unmarshal(raw, &sig)
	check(err)
	return sig
}

func hashInt(msg string) *big.Int {
	h := sha256.Sum256([]byte(msg))
	return new(big.Int).SetBytes(h[:])
}

func mod(a, b, n *big.Int) *big.Int {
	r := new(big.Int).Sub(a, b)
	return r.Mod(r, n)
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}

// forgeClean signs msg with the recovered key, trying successive nonces until
// the base64 code contains no + or / so the form transport cannot mangle it.
func forgeClean(dhex, msg string) (string, string) {
	for i := int64(1); i < 5000; i++ {
		k := big.NewInt(i)
		code := forgeWithNonce(dhex, msg, k.Text(16))
		if !strings.ContainsAny(code, "+/") {
			return code, k.Text(16)
		}
	}
	return "", ""
}
