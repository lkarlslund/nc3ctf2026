package main

// Biased-nonce ECDSA key recovery.
//
// Each signature gives one linear relation between the CA private key d and
// the per-message nonce k:
//
//	s*k = m + r*d  (mod n)   ->   k = u + t*d (mod n)
//
// with t = s^-1 * r and u = s^-1 * m. If every nonce is below 2^l the vector
//
//	(k_0, ..., k_{n-1}, d)
//
// is unusually short in the lattice spanned by
//
//	row i   = (0,..., n*S ,...,0, 0)      S = 2^384 column weight
//	row n   = (t_0*S, ..., t_{n-1}*S, D)  D = 2^l   column weight
//
// so LLL followed by Babai nearest-plane against the target -(u*S, 0)
// recovers d. The search succeeds once sum(384 - l_i) > 384.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"fmt"
	"math/big"
)

// attackSubset runs one lattice attempt over the given signatures with a
// common nonce bit bound l. It returns d when the recovered scalar matches
// the expected public key.
func attackSubset(curve elliptic.Curve, sg []sig, l uint, want *ecdsa.PublicKey) *big.Int {
	n := curve.Params().N
	dim := len(sg) + 1
	S := new(big.Int).Lsh(big.NewInt(1), 384) // weight of the nonce columns
	D := new(big.Int).Lsh(big.NewInt(1), l)   // weight of the key column

	b := make([][]*big.Int, dim)
	for i := range b {
		b[i] = make([]*big.Int, dim)
		for j := range b[i] {
			b[i][j] = new(big.Int)
		}
	}
	target := make(ratVec, dim)
	for i := range target {
		target[i] = new(big.Rat)
	}
	for i, x := range sg {
		si := new(big.Int).ModInverse(x.s, n)
		if si == nil {
			return nil
		}
		t := new(big.Int).Mul(si, x.r)
		t.Mod(t, n)
		u := new(big.Int).Mul(si, x.m)
		u.Mod(u, n)

		b[i][i].Mul(S, n) // diagonal n*S
		b[dim-1][i].Mul(t, S)
		// Target: the lattice vector for the true d sits at (k_i - u_i)*S, so
		// the closest vector to -(u_i*S) is the one we want.
		target[i].SetInt(new(big.Int).Neg(new(big.Int).Mul(u, S)))
	}
	b[dim-1][dim-1].Set(D)

	lll(b)
	cand := babai(b, target)
	if d := checkScalar(curve, cand[dim-1], D, want); d != nil {
		return d
	}
	// Fallback: treat every reduced basis vector as a candidate short vector.
	for i := 0; i < dim; i++ {
		if d := checkScalar(curve, b[i][dim-1], D, want); d != nil {
			return d
		}
	}
	// Embedding: append the target as an extra row so the closest vector
	// becomes a shortest vector, then read the key column off rows carrying
	// the embedding factor.
	if d := embedAttack(curve, sg, target, D, want); d != nil {
		return d
	}
	return nil
}

// embedAttack turns the closest-vector problem into a shortest-vector problem
// by adding the target as a row weighted by kappa.
func embedAttack(curve elliptic.Curve, sg []sig, target ratVec, D *big.Int, want *ecdsa.PublicKey) *big.Int {
	n := curve.Params().N
	dim := len(sg) + 1
	S := new(big.Int).Lsh(big.NewInt(1), 384)
	// kappa matches the expected distance, so the closest vector becomes a
	// shortest vector of the embedded lattice.
	kappa := new(big.Int).Mul(D, S)

	b := make([][]*big.Int, dim+1)
	for i := range b {
		b[i] = make([]*big.Int, dim+1)
		for j := range b[i] {
			b[i][j] = new(big.Int)
		}
	}
	for i, x := range sg {
		si := new(big.Int).ModInverse(x.s, n)
		if si == nil {
			return nil
		}
		t := new(big.Int).Mul(si, x.r)
		t.Mod(t, n)
		b[i][i].Mul(S, n)
		b[dim-1][i].Mul(t, S)
	}
	b[dim-1][dim-1].Set(D)
	for j := 0; j < dim; j++ {
		tj := new(big.Int).Quo(target[j].Num(), target[j].Denom())
		b[dim][j].Set(tj)
	}
	b[dim][dim].Set(kappa)

	lll(b)
	for i := 0; i <= dim; i++ {
		last := new(big.Int).Abs(b[i][dim])
		if last.Cmp(kappa) != 0 {
			continue
		}
		if d := checkScalar(curve, b[i][dim-1], D, want); d != nil {
			return d
		}
		// The row may carry the negated difference.
		if d := checkScalar(curve, new(big.Int).Neg(b[i][dim-1]), D, want); d != nil {
			return d
		}
	}
	return nil
}

// checkScalar turns a scaled last coordinate into a candidate private scalar
// and verifies it against the expected public key.
func checkScalar(curve elliptic.Curve, scaled, D *big.Int, want *ecdsa.PublicKey) *big.Int {
	if scaled == nil || D == nil || want == nil {
		return nil
	}
	d := new(big.Int).Div(scaled, D)
	if d.Sign() <= 0 || d.Cmp(curve.Params().N) >= 0 {
		return nil
	}
	x, y := curve.ScalarBaseMult(d.Bytes())
	if x.Cmp(want.X) == 0 && y.Cmp(want.Y) == 0 {
		return d
	}
	return nil
}

// search tries every subset of the issuer's signatures, largest first, over a
// descending ladder of nonce bounds until the key falls out.
func search(curve elliptic.Curve, pool []sig, want *ecdsa.PublicKey, lMax uint, verbose bool) *big.Int {
	m := len(pool)
	if m < 2 {
		return nil
	}
	// Enumerate subsets by decreasing size so the most constrained lattice is
	// tried first.
	type sub struct {
		idx []int
	}
	var subs []sub
	for mask := 1; mask < 1<<m; mask++ {
		var idx []int
		for i := 0; i < m; i++ {
			if mask>>i&1 == 1 {
				idx = append(idx, i)
			}
		}
		subs = append(subs, sub{idx})
	}
	// Sort: more signatures first, then by mask for determinism.
	for i := 1; i < len(subs); i++ {
		for j := i; j > 0 && len(subs[j].idx) > len(subs[j-1].idx); j-- {
			subs[j], subs[j-1] = subs[j-1], subs[j]
		}
	}
	for _, s := range subs {
		k := len(s.idx)
		if k < 2 {
			continue
		}
		sgs := make([]sig, 0, k)
		for _, i := range s.idx {
			sgs = append(sgs, pool[i])
		}
		// A lattice of k equations needs sum(384 - l_i) > 384.
		bound := 384 - 384/uint(k)
		if bound > lMax {
			bound = lMax
		}
		for l := bound; l >= 8; l -= 4 {
			if verbose {
				fmt.Printf("  subset of %d, nonce bits <= %d ...\n", k, l)
			}
			if d := attackSubset(curve, sgs, l, want); d != nil {
				fmt.Printf("  HIT: %d signatures, nonce bound 2^%d\n", k, l)
				for _, x := range sgs {
					fmt.Printf("    used %s\n", x.name)
				}
				return d
			}
			if k == 2 && l < 200 {
				break // one more decade is enough for a two-signature lattice
			}
		}
	}
	return nil
}
