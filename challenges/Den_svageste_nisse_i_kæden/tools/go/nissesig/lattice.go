package main

// Lattice tools for ECDSA biased-nonce recovery: LLL with incremental
// Gram-Schmidt updates plus Babai's nearest-plane closest-vector search, in
// exact big.Int / big.Rat arithmetic. The dimension here is at most 8.

import (
	"math/big"
)

// ratVec is a vector of rationals, used for Gram-Schmidt intermediates.
type ratVec []*big.Rat

func toRatVec(v []*big.Int) ratVec {
	out := make(ratVec, len(v))
	for i, x := range v {
		out[i] = new(big.Rat).SetInt(x)
	}
	return out
}

func dotR(a, b ratVec) *big.Rat {
	acc := new(big.Rat)
	tmp := new(big.Rat)
	for i := range a {
		acc.Add(acc, tmp.Mul(a[i], b[i]))
	}
	return acc
}

// gso returns the Gram-Schmidt vectors and their squared norms.
func gso(b [][]*big.Int) (star []ratVec, B []*big.Rat) {
	n := len(b)
	star = make([]ratVec, n)
	B = make([]*big.Rat, n)
	for i := 0; i < n; i++ {
		v := toRatVec(b[i])
		for j := 0; j < i; j++ {
			if B[j].Sign() == 0 {
				continue
			}
			mu := new(big.Rat).Quo(dotR(toRatVec(b[i]), star[j]), B[j])
			scale := new(big.Rat)
			for k := range v {
				v[k] = new(big.Rat).Sub(v[k], scale.Mul(mu, star[j][k]))
			}
		}
		star[i] = v
		B[i] = dotR(v, v)
	}
	return star, B
}

// roundRat rounds a rational to the nearest integer, halves away from zero.
func roundRat(r *big.Rat) *big.Int {
	num := new(big.Int).Set(r.Num())
	den := new(big.Int).Set(r.Denom())
	q := new(big.Int)
	half := new(big.Int).Rsh(den, 1)
	if num.Sign() >= 0 {
		q.Div(q.Add(num, half), den)
	} else {
		q.Neg(q.Div(q.Add(new(big.Int).Neg(num), half), den))
	}
	return q
}

// lll reduces the rows of b in place. The Gram-Schmidt data mu and B are
// maintained incrementally, so they are only computed once per call.
func lll(b [][]*big.Int) (steps, swaps int) {
	n := len(b)
	if n < 2 {
		return 0, 0
	}
	star, B := gso(b)
	mu := make([][]*big.Rat, n)
	for i := range mu {
		mu[i] = make([]*big.Rat, n)
		for j := range mu[i] {
			mu[i][j] = new(big.Rat)
		}
	}
	for i := 0; i < n; i++ {
		for j := 0; j < i; j++ {
			if B[j].Sign() == 0 {
				continue
			}
			mu[i][j].Quo(dotR(toRatVec(b[i]), star[j]), B[j])
		}
	}
	delta := new(big.Rat).SetFrac64(99, 100)
	half := new(big.Rat).SetFrac64(1, 2)

	red := func(k, l int) {
		if new(big.Rat).Abs(mu[k][l]).Cmp(half) <= 0 {
			return
		}
		q := roundRat(mu[k][l])
		if q.Sign() == 0 {
			return
		}
		qr := new(big.Rat).SetInt(q)
		for c := range b[k] {
			b[k][c].Sub(b[k][c], new(big.Int).Mul(q, b[l][c]))
		}
		mu[k][l].Sub(mu[k][l], qr)
		for i := 0; i < l; i++ {
			mu[k][i].Sub(mu[k][i], new(big.Rat).Mul(mu[l][i], qr))
		}
	}

	swap := func(k int) {
		m := new(big.Rat).Set(mu[k][k-1])
		Bnew := new(big.Rat).Add(B[k], new(big.Rat).Mul(new(big.Rat).Mul(m, m), B[k-1]))
		if Bnew.Sign() == 0 {
			b[k], b[k-1] = b[k-1], b[k]
			B[k], B[k-1] = B[k-1], B[k]
			return
		}
		newMu := new(big.Rat).Quo(new(big.Rat).Mul(m, B[k-1]), Bnew)
		Bk := new(big.Rat).Quo(new(big.Rat).Mul(B[k-1], B[k]), Bnew)
		mu[k][k-1].Set(newMu)
		B[k].Set(Bk)
		B[k-1].Set(Bnew)
		b[k], b[k-1] = b[k-1], b[k]
		for j := 0; j < k-1; j++ {
			mu[k][j], mu[k-1][j] = mu[k-1][j], mu[k][j]
		}
		for i := k + 1; i < n; i++ {
			t := new(big.Rat).Set(mu[i][k])
			mu[i][k].Sub(mu[i][k-1], new(big.Rat).Mul(m, t))
			mu[i][k-1].Add(t, new(big.Rat).Mul(mu[k][k-1], mu[i][k]))
		}
	}

	k := 1
	for k < n {
		steps++
		if steps > 200000 {
			return steps, swaps
		}
		red(k, k-1)
		if B[k-1].Sign() == 0 {
			k++
			continue
		}
		m := new(big.Rat).Set(mu[k][k-1])
		rhs := new(big.Rat).Sub(delta, new(big.Rat).Mul(m, m))
		rhs.Mul(rhs, B[k-1])
		if B[k].Cmp(rhs) >= 0 {
			for l := k - 2; l >= 0; l-- {
				red(k, l)
			}
			k++
			continue
		}
		swap(k)
		swaps++
		if k > 1 {
			k--
		}
	}
	return steps, swaps
}

// babai returns a lattice vector close to target using nearest-plane on b.
func babai(b [][]*big.Int, target ratVec) []*big.Int {
	star, B := gso(b)
	w := make(ratVec, len(target))
	for i := range w {
		w[i] = new(big.Rat).Set(target[i])
	}
	out := make([]*big.Int, len(b[0]))
	for i := range out {
		out[i] = new(big.Int)
	}
	rows := make([]ratVec, len(b))
	for i := range rows {
		rows[i] = toRatVec(b[i])
	}
	for i := len(b) - 1; i >= 0; i-- {
		if B[i].Sign() == 0 {
			continue
		}
		c := roundRat(new(big.Rat).Quo(dotR(w, star[i]), B[i]))
		if c.Sign() == 0 {
			continue
		}
		cr := new(big.Rat).SetInt(c)
		for j := range out {
			out[j].Add(out[j], new(big.Int).Mul(c, b[i][j]))
			w[j].Sub(w[j], new(big.Rat).Mul(cr, rows[i][j]))
		}
	}
	return out
}
