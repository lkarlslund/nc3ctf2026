package main

// PostNordpolen 3 keeps the pnp2 locker flow but advances the signing nonce
// through the quadratic recurrence k <- 7*k^2 + 19*k + 1337 mod n, so every
// code carries its own r and the pnp2 "same r twice" trick no longer applies.
//
// Two samples whose nonces are delta recurrence steps apart give
//
//	s1*k   = m1 + r1*d         mod n
//	s2*g(k) = m2 + r2*d        mod n      with g = f^delta
//
// and eliminating d leaves one polynomial in k of degree 2^delta:
//
//	r1*s2*g(k) - r2*s1*k + (r2*m1 - m2*r1) = 0   mod n
//
// Its roots are candidate nonces; the matching d follows from the first
// equation and is confirmed against every remaining sample with the public
// key d*G. delta is unknown because it depends on how many nonces a rejected
// attempt consumes, so the solver tries a range of them.

import (
	"crypto/elliptic"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"math/big"
	"os"
	"strings"
)

var (
	p3Run     = flag.Bool("p3", false, "pnp3: harvest, solve the nonce recurrence and forge")
	p3Samples = flag.Int("p3n", 5, "signatures to harvest from the locker")
	p3Unit    = flag.Int("p3unit", 0, "nonce steps per locker step (0 = try 1..4)")
	p3Shift   = flag.Int("p3shift", 0, "session id offset of a revealed code (0 = try -2..2)")
	p3Self    = flag.Int("p3selftest", 0, "solve N synthetic samples to prove the attack code works")
	p3Debug   = flag.Bool("p3debug", false, "print the polynomial solve attempts")
	p3ProbeN  = flag.Int("p3probe", 0, "compare our signature with the code the locker reveals for the same pair")
	p3Sweep   = flag.Bool("p3sweep", false, "calibrate with a reveal, then answer the next pair over a few nonce offsets")
	p3Rounds  = flag.Int("p3rounds", 2, "calibrations to run when sweeping")
	p3Offsets = flag.Int("p3offsets", 16, "nonce offsets to try per calibration when sweeping")
	p3KeyHex  = flag.String("p3key", "", "known private key hex, skips harvesting and solving")
	p3Nonce   = flag.String("p3nonce", "", "known nonce hex to sign with, used with -p3key")
	p3Save    = flag.String("p3save", "", "write harvested samples here as JSON lines")
	p3Load    = flag.String("p3load", "", "read harvested samples from this JSON lines file")
	p3Try     = flag.Int("p3try", 16, "successive nonces to offer when forging")
	p3Plain   = flag.Bool("p3plain", false, "walk the flow and replay the revealed code, no crypto")
	p3Answer    = flag.String("p3answer", "", "answer '<revealed DER b64>:<session id>' with the code for the pair the locker now holds")
	p3HarvestOnly = flag.Bool("p3harvestonly", false, "harvest samples and stop")
)

// p3Sample is one (session id, revealed DER signature) pair off the locker.
type p3Sample struct {
	Index int    `json:"index"`
	SID   string `json:"sid"`
	DER   string `json:"der"`
}

var (
	p3A = big.NewInt(7)
	p3B = big.NewInt(19)
	p3C = big.NewInt(1337)
)

// p3Next is the server's nonce recurrence.
func p3Next(k, n *big.Int) *big.Int {
	v := new(big.Int).Mul(p3A, new(big.Int).Mul(k, k))
	v.Add(v, new(big.Int).Mul(p3B, k))
	v.Add(v, p3C)
	return v.Mod(v, n)
}

// p3Advance applies the recurrence t times.
func p3Advance(k, n *big.Int, t int) *big.Int {
	v := new(big.Int).Set(k)
	for i := 0; i < t; i++ {
		v = p3Next(v, n)
	}
	return v
}

// p3Walk drives the locker to the code page and returns the flow.
func p3Walk(base, jar string) *flow {
	f := newFlow(base, jar)
	f.get("/")
	parcel, code := f.slip()
	if parcel == "" || code == "" {
		f.submit("start", nil)
		parcel, code = f.slip()
	}
	fmt.Printf("hentelap: parcel=%s code=%s\n", parcel, code)
	f.submit("start", nil)
	f.submit("", map[string]string{"parcel": parcel})
	f.submit("", map[string]string{"code": code})
	fmt.Printf("step=%s heading=%q session=%s\n", f.hidden().Get("step"), f.heading(), f.session())
	return f
}

const p3Bogus = "MEQCIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

// p3Harvest pulls n (session id, revealed code) pairs by rejecting resends.
func p3Harvest(n int, f *flow) []p3Sample {
	var got []p3Sample
	for len(got) < n {
		f.submit("resend", nil)
		sid := f.session()
		if sid == "" {
			check(fmt.Errorf("no Session-ID on resend page, heading %q", f.heading()))
		}
		f.submit("", map[string]string{"verification_code": p3Bogus})
		der := f.revealed()
		if der == "" {
			check(fmt.Errorf("no revealed code for session %s, heading %q", sid, f.heading()))
		}
		fmt.Printf("sample %d: sid=%s r=%x\n", len(got), sid, decode(der).R)
		got = append(got, p3Sample{Index: len(got), SID: sid, DER: der})
	}
	return got
}

func p3SaveSamples(path string, samples []p3Sample) {
	b, err := json.MarshalIndent(samples, "", "  ")
	check(err)
	check(os.WriteFile(path, append(b, '\n'), 0o644))
	fmt.Printf("wrote %d samples to %s\n", len(samples), path)
}

func p3LoadSamples(path string) []p3Sample {
	raw, err := os.ReadFile(path)
	check(err)
	var samples []p3Sample
	check(json.Unmarshal(raw, &samples))
	fmt.Printf("loaded %d samples from %s\n", len(samples), path)
	return samples
}

// p3Verify checks every sample against the public key behind d.
func p3Verify(dhex string, samples []p3Sample) int {
	return p3VerifyShift(dhex, samples, 0)
}

// p3Solve recovers the private key from ordered samples. unit is how many
// recurrence steps separate two consecutive samples; 0 means try 1..4.
// shift says which session id a revealed code really belongs to, which matters
// if the locker reveals the code of a neighbouring session; 0 means try -2..2.
func p3Solve(samples []p3Sample, unit, shift int) (dhex, khex string, index, steps, usedShift int) {
	if len(samples) < 2 {
		return "", "", 0, 0, 0
	}
	units := []int{1, 2, 3, 4}
	if unit > 0 {
		units = []int{unit}
	}
	shifts := []int{0, 1, -1, 2, -2}
	if shift != 0 {
		shifts = []int{shift}
	}
	for _, u := range units {
		for _, sh := range shifts {
			dhex, khex, index, steps = p3SolveAt(samples, u, sh)
			if dhex != "" {
				return dhex, khex, index, steps, sh
			}
		}
	}
	return "", "", 0, 0, 0
}

func p3SolveAt(samples []p3Sample, unit, shift int) (dhex, khex string, index, steps int) {
	n := elliptic.P256().Params().N
	// shifted pairs: the code of sample j signs the session id of sample j+shift.
	sid := func(j int) string {
		k := j + shift
		if k < 0 || k >= len(samples) {
			return ""
		}
		return samples[k].SID
	}
	for i := 0; i+1 < len(samples); i++ {
		sidI, sidJ := sid(i), sid(i+1)
		if sidI == "" || sidJ == "" {
			continue
		}
		s1 := decode(samples[i].DER)
		s2 := decode(samples[i+1].DER)
		m1 := hashInt(sidI)
		m2 := hashInt(sidJ)
		if s1.S.Sign() == 0 || s2.S.Sign() == 0 {
			continue
		}
		// g = f^u as a polynomial in k.
		g := p3PolyCompose(unit)
		// P(k) = r1*s2*g(k) - r2*s1*k + (r2*m1 - m2*r1)
		scale := new(big.Int).Mul(s1.R, s2.S)
		scale.Mod(scale, n)
		P := p3Scale(p3Poly(g), scale, n)
		for len(P) < 2 {
			P = append(P, new(big.Int))
		}
		cst := new(big.Int).Mul(s2.R, m1)
		cst.Sub(cst, new(big.Int).Mul(m2, s1.R))
		P[0] = new(big.Int).Add(P[0], cst)
		P[0].Mod(P[0], n)
		P[1] = new(big.Int).Sub(P[1], new(big.Int).Mul(s2.R, s1.S))
		P[1].Mod(P[1], n)
		roots := p3PolyRoots(P, n)
		if *p3Debug {
			fmt.Printf("  u=%d sh=%d i=%d deg=%d roots=%d\n", unit, shift, i, p3Deg(P), len(roots))
		}
		for _, k := range roots {
			if k.Sign() == 0 {
				continue
			}
			// d = (s1*k - m1) / r1
			t := new(big.Int).Mul(s1.S, k)
			t.Sub(t, m1)
			t.Mul(t, new(big.Int).ModInverse(s1.R, n))
			t.Mod(t, n)
			if t.Sign() == 0 {
				continue
			}
			hex := fmt.Sprintf("%064x", t)
			hits := p3VerifyShift(hex, samples, shift)
			if *p3Debug {
				fmt.Printf("    cand i=%d u=%d sh=%d k=%.16s... hits=%d/%d\n", i, unit, shift, khexOr(k), hits, len(samples))
			}
			if hits == len(samples) {
				return hex, fmt.Sprintf("%064x", k), i, unit
			}
		}
	}
	return "", "", 0, 0
}

// p3VerifyShift checks every sample against the public key behind d, pairing
// each revealed code with the session id shift places away. Verification is
// done on the curve directly: Go's ecdsa.Verify and the server's Python ecdsa
// library do not always agree on the hash-to-integer step, so the curve check
// is the one that matches the locker.
func p3VerifyShift(dhex string, samples []p3Sample, shift int) int {
	d, ok := new(big.Int).SetString(dhex, 16)
	if !ok {
		return 0
	}
	c := elliptic.P256()
	n := c.Params().N
	qx, qy := c.ScalarBaseMult(d.Bytes())
	good := 0
	for j, s := range samples {
		k := j + shift
		if k < 0 || k >= len(samples) {
			continue
		}
		sig := decode(s.DER)
		if p3VerifyPoint(c, n, qx, qy, samples[k].SID, sig.R, sig.S) {
			good++
		}
	}
	return good
}

// p3VerifyPoint runs the ECDSA check with curve arithmetic:
// X = (m/s)G + (r/s)Q must have X.x == r mod n.
func p3VerifyPoint(c elliptic.Curve, n, qx, qy *big.Int, sid string, r, s *big.Int) bool {
	if r.Sign() <= 0 || s.Sign() <= 0 || r.Cmp(n) >= 0 || s.Cmp(n) >= 0 {
		return false
	}
	w := new(big.Int).ModInverse(s, n)
	if w == nil {
		return false
	}
	m := hashInt(sid)
	u1 := new(big.Int).Mul(m, w)
	u1.Mod(u1, n)
	u2 := new(big.Int).Mul(r, w)
	u2.Mod(u2, n)
	x1, y1 := c.ScalarBaseMult(u1.Bytes())
	x2, y2 := c.ScalarMult(qx, qy, u2.Bytes())
	x3, _ := c.Add(x1, y1, x2, y2)
	if x3 == nil {
		return false
	}
	return new(big.Int).Mod(x3, n).Cmp(r) == 0
}

// p3PolyCompose returns the coefficients of f composed with itself u times,
// f(x) = 7x^2 + 19x + 1337, as a slice indexed by degree.
func p3PolyCompose(u int) []*big.Int {
	n := elliptic.P256().Params().N
	f := []*big.Int{new(big.Int).Set(p3C), new(big.Int).Set(p3B), new(big.Int).Set(p3A)}
	g := []*big.Int{new(big.Int), big.NewInt(1)} // the identity polynomial, x
	for i := 0; i < u; i++ {
		g = p3PolyComposeInto(f, g, n)
	}
	return g
}

// p3PolyComposeInto evaluates f(g(x)) mod n.
func p3PolyComposeInto(f, g []*big.Int, n *big.Int) []*big.Int {
	out := p3PolyEvalHorner(f, g, n)
	return out
}

// p3PolyEvalHorner evaluates f(g(x)) for polynomials over Z/n.
func p3PolyEvalHorner(f, g []*big.Int, n *big.Int) []*big.Int {
	acc := []*big.Int{new(big.Int)}
	for i := len(f) - 1; i >= 0; i-- {
		acc = p3PolyMul(acc, g, n)
		acc[0] = new(big.Int).Add(acc[0], f[i])
		acc[0].Mod(acc[0], n)
	}
	return acc
}

// p3PolyMul multiplies two polynomials over Z/n.
func p3PolyMul(a, b []*big.Int, n *big.Int) []*big.Int {
	out := make([]*big.Int, len(a)+len(b)-1)
	for i := range out {
		out[i] = new(big.Int)
	}
	for i, ai := range a {
		for j, bj := range b {
			t := new(big.Int).Mul(ai, bj)
			out[i+j].Add(out[i+j], t)
			out[i+j].Mod(out[i+j], n)
		}
	}
	return out
}

// p3IndexOfR finds how many recurrence steps k0 is away from the nonce whose
// x coordinate is r, i.e. the locker's pair index.
func p3IndexOfR(k0, n, r *big.Int, limit int) int {
	k := new(big.Int).Set(k0)
	for t := 0; t < limit; t++ {
		x, _ := elliptic.P256().ScalarBaseMult(k.Bytes())
		if new(big.Int).Mod(x, n).Cmp(r) == 0 {
			return t
		}
		k = p3Next(k, n)
	}
	return -1
}

// p3ForgeSmart rejects once to learn which pair index the locker is on, then
// answers the pair the rejection minted. A rejected code is spent and the
// locker mints the next pair, so both sides have to move together.
func p3ForgeSmart(f *flow, dhex, k0hex string, rounds int) bool {
	n := elliptic.P256().Params().N
	k0 := mustInt(k0hex)
	for i := 0; i < rounds; i++ {
		f.submit("resend", nil)
		f.submit("", map[string]string{"verification_code": p3Bogus})
		der := f.revealed()
		if der == "" {
			fmt.Printf("round %d: no reveal, heading %q\n", i, f.heading())
			continue
		}
		t := p3IndexOfR(k0, n, decode(der).R, 600)
		if t < 0 {
			fmt.Printf("round %d: revealed r is not in the chain from k0\n", i)
			continue
		}
		f.submit("resend", nil)
		sid := f.session()
		if sid == "" {
			fmt.Printf("round %d: no session id, heading %q\n", i, f.heading())
			continue
		}
		cand := p3Advance(k0, n, t+1)
		code := forgeWithNonce(dhex, sid, fmt.Sprintf("%064x", cand))
		f.submit("", map[string]string{"verification_code": code})
		fmt.Printf("round %d: index %d sid=%s -> %q\n", i, t+1, p3Short(sid), f.heading())
		if strings.Contains(f.last, "NC3{") {
			fmt.Println(strings.TrimSpace(stripTags(f.last)))
			return true
		}
	}
	return false
}

// p3ForgeSweep calibrates the pair index with a reveal, then answers the next
// pair with a few candidate nonce offsets, because it is not visible whether
// the render or the rejection is what mints the next pair.
func p3ForgeSweep(f *flow, dhex, k0hex string, rounds, offsets int) bool {
	n := elliptic.P256().Params().N
	k0 := mustInt(k0hex)
	for i := 0; i < rounds; i++ {
		f.submit("resend", nil)
		f.submit("", map[string]string{"verification_code": p3Bogus})
		der := f.revealed()
		if der == "" {
			fmt.Printf("sweep %d: no reveal, heading %q\n", i, f.heading())
			continue
		}
		j := p3IndexOfR(k0, n, decode(der).R, 800)
		if j < 0 {
			fmt.Printf("sweep %d: revealed r outside the chain from k0\n", i)
			continue
		}
		for off := 1; off <= offsets; off++ {
			f.submit("resend", nil)
			sid := f.session()
			if sid == "" {
				continue
			}
			cand := p3Advance(k0, n, j+off)
			code := forgeWithNonce(dhex, sid, fmt.Sprintf("%064x", cand))
			f.submit("", map[string]string{"verification_code": code})
			head := f.heading()
			fmt.Printf("sweep %d: base %d off %d sid=%s -> %q\n", i, j, off, p3Short(sid), head)
			if strings.Contains(f.last, "NC3{") {
				fmt.Println(strings.TrimSpace(stripTags(f.last)))
				return true
			}
		}
	}
	return false
}


// reveals for that same pair. A byte match rules out both the message
// convention and the nonce bookkeeping.
func p3Probe(f *flow, dhex, k0hex string, rounds int) {
	n := elliptic.P256().Params().N
	k0 := mustInt(k0hex)
	for i := 0; i < rounds; i++ {
		f.submit("resend", nil)
		sid := f.session()
		f.submit("", map[string]string{"verification_code": p3Bogus})
		want := f.revealed()
		if want == "" || sid == "" {
			fmt.Printf("probe %d: nothing revealed, heading %q\n", i, f.heading())
			continue
		}
		t := p3IndexOfR(k0, n, decode(want).R, 600)
		mine := ""
		if t >= 0 {
			mine = forgeWithNonce(dhex, sid, fmt.Sprintf("%064x", p3Advance(k0, n, t)))
		}
		fmt.Printf("probe %d: sid=%s index=%d match=%s\n", i, p3Short(sid), t, mine == want)
		if mine != want {
			fmt.Printf("   locker: %s\n   ours  : %s\n", want, mine)
			wr, ws := decode(want).R, decode(want).S
			mr, ms := decode(mine).R, decode(mine).S
			fmt.Printf("   r equal=%v s equal=%v\n", wr.Cmp(mr) == 0, ws.Cmp(ms) == 0)
		}
	}
}

// made with the recovered key, walking forward through the nonce recurrence
// until the locker stops rejecting. The session id is re-read every round
// because a rejected attempt can rotate it.
func p3ForgeFlow(f *flow, dhex, khex string, tries int) {
	f.submit("resend", nil)
	k, ok := new(big.Int).SetString(khex, 16)
	if !ok {
		check(fmt.Errorf("bad nonce %q", khex))
	}
	n := elliptic.P256().Params().N
	for t := 0; t < tries; t++ {
		sid := f.session()
		if sid == "" {
			check(fmt.Errorf("no Session-ID to forge for, heading %q", f.heading()))
		}
		cand := p3Advance(k, n, t)
		code := forgeWithNonce(dhex, sid, fmt.Sprintf("%064x", cand))
		f.submit("", map[string]string{"verification_code": code})
		fmt.Printf("t=%d sid=%s hidden=%s k=%.8s heading=%q\n", t, sid, f.hidden().Get("session_id"), khex, f.heading())
		if strings.Contains(f.last, "NC3{") {
			fmt.Println(strings.TrimSpace(stripTags(f.last)))
			return
		}
	}
	fmt.Println("locker never accepted a forged code")
}

// p3Main is the -p3 entry point: walk, harvest, solve, forge.
func p3Main() {
	if *p3Self > 0 {
		p3SelfTest(*p3Self, *p3Unit, *p3Shift)
		return
	}
	var samples []p3Sample
	var f *flow
	switch {
	case *p3Load != "":
		samples = p3LoadSamples(*p3Load)
	case *p3KeyHex != "":
		// The key is known, so no samples are needed.
	default:
		f = p3Walk(*base, *cookie)
		if *p3Plain {
			f.submit("resend", nil)
			sid := f.session()
			f.submit("", map[string]string{"verification_code": p3Bogus})
			got := f.revealed()
			fmt.Printf("plain replay: sid=%s revealed=%s\n", sid, got)
			f.submit("", map[string]string{"verification_code": got})
			fmt.Printf("heading=%q\n", f.heading())
			fmt.Println(strings.TrimSpace(stripTags(f.last)))
			f.save(*cookie)
			return
		}
		samples = p3Harvest(*p3Samples, f)
		if *p3Save != "" {
			p3SaveSamples(*p3Save, samples)
		}
	}
	if *p3HarvestOnly {
		if f != nil {
			f.save(*cookie)
		}
		return
	}
	dhex, khex := *p3KeyHex, ""
	if dhex != "" && *p3Nonce != "" {
		khex = *p3Nonce
	}
	if dhex == "" {
		var idx, unit, sh int
		dhex, khex, idx, unit, sh = p3Solve(samples, *p3Unit, *p3Shift)
		if dhex == "" {
			fmt.Println("no key recovered: try more samples or -p3unit / -p3shift")
			if f != nil {
				f.save(*cookie)
			}
			return
		}
		fmt.Printf("recovered d=%s from samples %d,%d at %d nonce steps, shift %d\n", dhex, idx, idx+1, unit, sh)
		fmt.Printf("         k=%x (nonce of sample %d)\n", mustInt(khex), idx)
		if n := p3VerifyShift(dhex, samples, sh); n != len(samples) {
			fmt.Printf("warning: key only verifies %d/%d samples\n", n, len(samples))
		} else {
			fmt.Printf("key verifies all %d samples\n", n)
		}
		// The locker pairs a session id with its own code, so a revealed code at
		// index j proves nothing about index j+sh; keep the shift for forging.
		if sh != 0 {
			khex = p3KnownNonce(samples, dhex, sh)
		}
	}
	if f == nil {
		f = p3Walk(*base, *cookie)
	}
	if *p3Answer != "" {
		p3AnswerRun(dhex, khex, *p3Answer)
		return
	}
	if *p3Map > 0 {
		p3MapRun(f, *p3Map, khex)
		f.save(*cookie)
		return
	}
	if *p3ProbeN > 0 {
		p3Probe(f, dhex, khex, *p3ProbeN)
		f.save(*cookie)
		return
	}
	if *p3SeqSpec != "" {
		p3SeqRun(f, dhex, khex, *p3SeqSpec)
		f.save(*cookie)
		return
	}
	if p3ForgeDirect(f, dhex, khex, *p3Try) {
		f.save(*cookie)
		return
	}
	if *p3Sweep {
		if p3ForgeSweep(f, dhex, khex, *p3Rounds, *p3Offsets) {
			f.save(*cookie)
			return
		}
	}
	if p3ForgeSmart(f, dhex, khex, *p3Try) {
		f.save(*cookie)
		return
	}
	p3ForgeFlow(f, dhex, khex, *p3Try)
	f.save(*cookie)
}

func mustInt(hex string) *big.Int {
	v, ok := new(big.Int).SetString(hex, 16)
	if !ok {
		check(fmt.Errorf("bad hex %q", hex))
	}
	return v
}

// p3KnownNonce returns the nonce a matched (session id, code) pair was signed
// with, given the private key: k = (m + r*d) / s.
func p3KnownNonce(samples []p3Sample, dhex string, shift int) string {
	d := mustInt(dhex)
	n := elliptic.P256().Params().N
	for j := range samples {
		k := j + shift
		if k < 0 || k >= len(samples) {
			continue
		}
		sig := decode(samples[j].DER)
		if sig.S.Sign() == 0 {
			continue
		}
		m := hashInt(samples[k].SID)
		nn := new(big.Int).Add(m, new(big.Int).Mul(sig.R, d))
		nn.Mul(nn, new(big.Int).ModInverse(sig.S, n))
		nn.Mod(nn, n)
		return fmt.Sprintf("%064x", nn)
	}
	return ""
}

// p3SelfTest signs synthetic session ids with the same recurrence and checks
// that the recovery path gets the key back, at the given nonce spacing and
// session/code shift.
func p3SelfTest(count, unit, shift int) {
	c := elliptic.P256().Params()
	n := c.N
	d := mustInt("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	if unit <= 0 {
		unit = 1
	}
	// One underlying (session id, code) pair per nonce.
	need := (count-1)*unit + abs(shift) + 1
	type pair struct{ sid, der string }
	pairs := make([]pair, need)
	k := big.NewInt(0x1337c0de)
	for t := 0; t < need; t++ {
		sid := p3RandHex(32)
		x, _ := c.ScalarBaseMult(k.Bytes())
		r := new(big.Int).Mod(x, n)
		m := hashInt(sid)
		s := new(big.Int).Add(m, new(big.Int).Mul(r, d))
		s.Mul(s, new(big.Int).ModInverse(k, n))
		s.Mod(s, n)
		der, err := asn1.Marshal(ecdsaSig{R: r, S: s})
		check(err)
		pairs[t] = pair{sid, base64.StdEncoding.EncodeToString(der)}
		k = p3Next(k, n)
	}
	var samples []p3Sample
	for j := 0; j < count; j++ {
		samples = append(samples, p3Sample{
			Index: j,
			SID:   pairs[j*unit+shift].sid,
			DER:   pairs[j*unit].der,
		})
	}
	fmt.Printf("selftest: %d synthetic samples, %d nonce steps apart, shift %d\n", count, unit, shift)
	if got := p3VerifyShift(fmt.Sprintf("%064x", d), samples, shift); got != len(samples) {
		fmt.Printf("selftest: true key only verifies %d/%d samples\n", got, len(samples))
	} else {
		fmt.Printf("selftest: true key verifies all %d samples\n", got)
	}
	got, gotK, idx, steps, sh := p3Solve(samples, unit, shift)
	want := fmt.Sprintf("%064x", d)
	switch {
	case got == "":
		fmt.Println("selftest FAILED: no key recovered")
	case got != want:
		fmt.Printf("selftest FAILED: got d=%s want %s\n", got, want)
	default:
		fmt.Printf("selftest ok: d=%s from samples %d,%d at %d steps, shift %d, k=%s\n",
			got, idx, idx+1, steps, sh, gotK)
	}
	if *p3Save != "" {
		p3SaveSamples(*p3Save, samples)
	}
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

// khexOr renders a nonce for debug output.
func khexOr(k *big.Int) string { return fmt.Sprintf("%x", k) }

// p3RandHex returns n random hex characters.
func p3RandHex(n int) string {
	b := make([]byte, n/2)
	for i := range b {
		b[i] = byte(p3Rand.Intn(256))
	}
	return fmt.Sprintf("%x", b)
}

// stripTags flattens the page to readable text lines.
func stripTags(html string) string {
	var b strings.Builder
	depth := 0
	for _, r := range html {
		switch r {
		case '<':
			depth++
		case '>':
			if depth > 0 {
				depth--
			}
			if depth == 0 {
				b.WriteByte('\n')
			}
		default:
			if depth == 0 {
				b.WriteRune(r)
			}
		}
	}
	lines := strings.Split(b.String(), "\n")
	var out []string
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if l != "" {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

// p3ForgeDirect answers the pair the code page shows with the first nonce of
// the recovered chain. The locker mints a fresh pair on every request that
// renders a page, so the answer has to be posted with the hidden fields of the
// page already in hand: a GET in between replaces the pair and the code no
// longer lines up with the session id.
func p3ForgeDirect(f *flow, dhex, khex string, window int) bool {
	n := elliptic.P256().Params().N
	base := mustInt(khex)
	for i := 0; i <= window; i++ {
		if i > 0 {
			rv := f.hidden()
			rv.Set("step", "resend")
			f.post("/", rv)
		}
		sid := f.session()
		if sid == "" {
			return false
		}
		cand := p3Advance(base, n, i)
		v := f.hidden()
		v.Set("verification_code", forgeWithNonce(dhex, sid, fmt.Sprintf("%064x", cand)))
		f.post("/", v)
		head := f.heading()
		if strings.Contains(f.last, "NC3{") || strings.Contains(head, "åben") {
			fmt.Printf("locker opened with f^%d over sid=%s\n", i, sid)
			fmt.Println(strings.TrimSpace(stripTags(f.last)))
			return true
		}
		fmt.Printf("f^%d rejected for sid=%s (%s)\n", i, sid, head)
	}
	return false
}
