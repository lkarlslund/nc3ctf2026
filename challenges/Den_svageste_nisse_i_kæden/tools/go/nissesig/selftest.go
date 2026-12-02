package main

// Self-test: generate a P-384 key, sign with deliberately short nonces and
// check that the lattice search recovers it. This validates LLL, Babai and the
// column scaling before the same code is pointed at the real chain.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"fmt"
	"math/big"
	"os"
	"time"
)

// signWithK signs the hashed message m with a fixed nonce so the test controls
// k exactly.
func signWithK(curve elliptic.Curve, priv *ecdsa.PrivateKey, m, k *big.Int) (r, s *big.Int) {
	n := curve.Params().N
	rx, _ := curve.ScalarBaseMult(k.Bytes())
	r = new(big.Int).Mod(rx, n)
	ki := new(big.Int).ModInverse(k, n)
	s = new(big.Int).Mul(ki, new(big.Int).Add(m, new(big.Int).Mul(r, priv.D)))
	s.Mod(s, n)
	return r, s
}

// makeSigs returns nSig synthetic signatures with nonces below 2^nonceBits.
func makeSigs(nonceBits uint, nSig int) ([]sig, *ecdsa.PrivateKey) {
	curve := elliptic.P384()
	priv, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		fatal(err)
	}
	n := curve.Params().N
	pool := make([]sig, 0, nSig)
	for i := 0; i < nSig; i++ {
		msg := []byte{byte(i), byte(i >> 8), 0xaa}
		h := sha512.Sum384(msg)
		m := new(big.Int).SetBytes(h[:])
		m.Mod(m, n)
		k, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), nonceBits))
		fatal(err)
		k.Add(k, big.NewInt(1))
		r, s := signWithK(curve, priv, m, k)
		pool = append(pool, sig{
			name: fmt.Sprintf("msg-%d (k %d bits)", i, k.BitLen()),
			m:    m, r: r, s: s,
		})
	}
	return pool, priv
}

// debugLattice times a single lattice attempt and reports LLL effort.
func debugLattice(nonceBits uint, nSig int) {
	curve := elliptic.P384()
	pool, priv := makeSigs(nonceBits, nSig)
	dim := len(pool) + 1
	S := new(big.Int).Lsh(big.NewInt(1), 384)
	D := new(big.Int).Lsh(big.NewInt(1), nonceBits+8)
	b := make([][]*big.Int, dim)
	for i := range b {
		b[i] = make([]*big.Int, dim)
		for j := range b[i] {
			b[i][j] = new(big.Int)
		}
	}
	n := curve.Params().N
	for i, x := range pool {
		si := new(big.Int).ModInverse(x.s, n)
		t := new(big.Int).Mul(si, x.r)
		t.Mod(t, n)
		b[i][i].Mul(S, n)
		b[dim-1][i].Mul(t, S)
	}
	b[dim-1][dim-1].Set(D)
	start := time.Now()
	steps, swaps := lll(b)
	fmt.Printf("dim=%d lll steps=%d swaps=%d in %v\n", dim, steps, swaps, time.Since(start))
	_, Bnorm := gso(b)
	for i := range Bnorm {
		fmt.Printf("  ||b*_%d||^2 ~ 2^%d\n", i, Bnorm[i].Num().BitLen()-Bnorm[i].Denom().BitLen())
	}
	start = time.Now()
	got := attackSubset(curve, pool, nonceBits+8, &priv.PublicKey)
	fmt.Printf("attackSubset -> %v in %v\n", got != nil, time.Since(start))
}

func selfTest(nonceBits uint, nSig int) bool {
	curve := elliptic.P384()
	pool, priv := makeSigs(nonceBits, nSig)
	start := time.Now()
	got := search(curve, pool, &priv.PublicKey, nonceBits+8, true)
	ok := got != nil && got.Cmp(priv.D) == 0
	fmt.Printf("selftest: %d signatures, nonce bound 2^%d -> %v (%v)\n", nSig, nonceBits+8, ok, time.Since(start))
	if !ok {
		os.Exit(2)
	}
	return ok
}
