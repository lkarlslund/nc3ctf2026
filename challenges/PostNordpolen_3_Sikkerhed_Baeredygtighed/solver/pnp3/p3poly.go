package main

// Polynomial arithmetic over Z/p for prime p, and a root finder used to solve
// the nonce recurrence. Degrees stay tiny (2^delta for delta <= 3), so plain
// schoolbook arithmetic is more than fast enough.

import (
	"math/big"
	"math/rand"
)

type p3Poly []*big.Int // coefficient of x^i at index i

func p3Trim(f p3Poly) p3Poly {
	for len(f) > 1 && f[len(f)-1].Sign() == 0 {
		f = f[:len(f)-1]
	}
	return f
}

func p3Deg(f p3Poly) int { return len(p3Trim(f)) - 1 }

func p3Add(a, b p3Poly, p *big.Int) p3Poly {
	n := len(a)
	if len(b) > n {
		n = len(b)
	}
	out := make(p3Poly, n)
	for i := range out {
		out[i] = new(big.Int)
		if i < len(a) {
			out[i].Add(out[i], a[i])
		}
		if i < len(b) {
			out[i].Add(out[i], b[i])
		}
		out[i].Mod(out[i], p)
	}
	return p3Trim(out)
}

func p3Sub(a, b p3Poly, p *big.Int) p3Poly {
	out := make(p3Poly, len(a))
	for i := range out {
		out[i] = new(big.Int).Set(a[i])
		if i < len(b) {
			out[i].Sub(out[i], b[i])
		}
		out[i].Mod(out[i], p)
	}
	return p3Trim(out)
}

func p3Scale(a p3Poly, c, p *big.Int) p3Poly {
	out := make(p3Poly, len(a))
	for i := range out {
		out[i] = new(big.Int).Mul(a[i], c)
		out[i].Mod(out[i], p)
	}
	return p3Trim(out)
}

// p3Monic divides by the leading coefficient.
func p3Monic(a p3Poly, p *big.Int) p3Poly {
	a = p3Trim(a)
	inv := new(big.Int).ModInverse(a[len(a)-1], p)
	if inv == nil {
		return a
	}
	return p3Scale(a, inv, p)
}

func p3MulMod(a, b, m p3Poly, p *big.Int) p3Poly {
	if len(m) == 1 {
		return p3Poly{new(big.Int)}
	}
	out := make(p3Poly, len(a)+len(b)-1)
	for i := range out {
		out[i] = new(big.Int)
	}
	for i, ai := range a {
		if ai.Sign() == 0 {
			continue
		}
		for j, bj := range b {
			out[i+j].Add(out[i+j], new(big.Int).Mul(ai, bj))
			out[i+j].Mod(out[i+j], p)
		}
	}
	// Schoolbook division by m to reduce.
	d := len(m) - 1
	linv := new(big.Int).ModInverse(m[d], p)
	for len(out) >= len(m) {
		lead := new(big.Int).Mul(out[len(out)-1], linv)
		lead.Mod(lead, p)
		if lead.Sign() != 0 {
			for i, mi := range m {
				off := len(out) - len(m) + i
				out[off].Sub(out[off], new(big.Int).Mul(lead, mi))
				out[off].Mod(out[off], p)
			}
		}
		out = out[:len(out)-1]
	}
	if len(out) == 0 {
		out = p3Poly{new(big.Int)}
	}
	return p3Trim(out)
}

// p3PowMod computes a^e mod m.
func p3PowMod(a p3Poly, e, p *big.Int, m p3Poly) p3Poly {
	res := p3Poly{big.NewInt(1)}
	base := p3MulMod(a, p3Poly{big.NewInt(1)}, m, p)
	b := new(big.Int).Set(e)
	for b.Sign() > 0 {
		if b.Bit(0) == 1 {
			res = p3MulMod(res, base, m, p)
		}
		base = p3MulMod(base, base, m, p)
		b.Rsh(b, 1)
	}
	return res
}

func p3Gcd(a, b p3Poly, p *big.Int) p3Poly {
	a, b = p3Trim(a), p3Trim(b)
	for !(len(b) == 1 && b[0].Sign() == 0) {
		r := p3Mod(a, b, p)
		a, b = b, r
	}
	return p3Monic(a, p)
}

// p3Mod returns a mod b.
func p3Mod(a, b p3Poly, p *big.Int) p3Poly {
	if len(b) == 1 {
		return p3Poly{new(big.Int)}
	}
	out := make(p3Poly, len(a))
	for i := range out {
		out[i] = new(big.Int).Mod(a[i], p)
	}
	d := len(b) - 1
	lb := new(big.Int).ModInverse(b[d], p)
	for len(out) >= len(b) {
		lead := new(big.Int).Mul(out[len(out)-1], lb)
		lead.Mod(lead, p)
		if lead.Sign() != 0 {
			for i, bi := range b {
				off := len(out) - len(b) + i
				out[off].Sub(out[off], new(big.Int).Mul(lead, bi))
				out[off].Mod(out[off], p)
			}
		}
		out = out[:len(out)-1]
		if len(out) == 0 {
			return p3Poly{new(big.Int)}
		}
	}
	return p3Trim(out)
}

func p3Deriv(a p3Poly, p *big.Int) p3Poly {
	if len(a) <= 1 {
		return p3Poly{new(big.Int)}
	}
	out := make(p3Poly, len(a)-1)
	for i := 1; i < len(a); i++ {
		out[i-1] = new(big.Int).Mul(big.NewInt(int64(i)), a[i])
		out[i-1].Mod(out[i-1], p)
	}
	return p3Trim(out)
}

// p3XpowP returns x^p mod m, the map whose fixed points are F_p.
func p3XpowP(m p3Poly, p *big.Int) p3Poly {
	x := p3Poly{new(big.Int), big.NewInt(1)}
	return p3PowMod(x, p, p, m)
}

var p3Rand = rand.New(rand.NewSource(20261203))

// p3PolyRoots returns every root of f in Z/p for prime p. Distinct-degree
// factorisation keeps only the linear part, then Cantor-Zassenhaus splits it
// apart. Degrees here are at most 8, so this finishes in milliseconds.
func p3PolyRoots(f p3Poly, p *big.Int) []*big.Int {
	f = p3Monic(p3Trim(f), p)
	if p3Deg(f) == 0 {
		return nil
	}
	if p3Deg(f) == 1 {
		r := new(big.Int).Mul(f[0], new(big.Int).ModInverse(f[1], p))
		return []*big.Int{r.Mod(r, p)}
	}
	if p3Deg(f) == 2 {
		// Closed form: k = (-B ± sqrt(B^2-4AC)) / 2A over F_p.
		A, B, C := f[2], f[1], f[0]
		disc := new(big.Int).Mul(B, B)
		disc.Sub(disc, new(big.Int).Mul(big.NewInt(4), new(big.Int).Mul(A, C)))
		disc.Mod(disc, p)
		root := new(big.Int).ModSqrt(disc, p)
		if root == nil {
			return nil
		}
		inv := new(big.Int).ModInverse(new(big.Int).Mul(big.NewInt(2), A), p)
		if inv == nil {
			return nil
		}
		var out []*big.Int
		seen := map[string]bool{}
		for _, s := range []*big.Int{root, new(big.Int).Neg(root)} {
			k := new(big.Int).Add(new(big.Int).Neg(B), s)
			k.Mul(k, inv)
			k.Mod(k, p)
			if seen[k.String()] {
				continue
			}
			seen[k.String()] = true
			out = append(out, k)
		}
		return out
	}
	// Drop repeated factors so the splits stay clean.
	if d := p3Gcd(f, p3Deriv(f, p), p); p3Deg(d) > 0 && p3Deg(d) < p3Deg(f) {
		f = p3Monic(d, p)
	}
	// Keep only the part that splits into linear factors.
	x := p3Poly{new(big.Int), big.NewInt(1)}
	h := p3Gcd(f, p3Sub(p3XpowP(f, p), x, p), p)
	if p3Deg(h) == 0 {
		return nil
	}
	var roots []*big.Int
	stack := []p3Poly{h}
	for len(stack) > 0 {
		g := p3Monic(stack[len(stack)-1], p)
		stack = stack[:len(stack)-1]
		if p3Deg(g) == 1 {
			r := new(big.Int).Mul(g[0], new(big.Int).ModInverse(g[1], p))
			roots = append(roots, r.Mod(r, p))
			continue
		}
		// Random quadratic-residue split.
		c := make(p3Poly, 1+p3Rand.Intn(2))
		for i := range c {
			c[i] = new(big.Int).Rand(p3Rand, p)
		}
		c = p3Trim(c)
		if p3Deg(c) == 0 {
			continue
		}
		exp := new(big.Int).Rsh(new(big.Int).Sub(p, big.NewInt(1)), 1)
		e := p3Sub(p3PowMod(c, exp, p, g), p3Poly{big.NewInt(1)}, p)
		split := p3Gcd(g, e, p)
		if p3Deg(split) == 0 || p3Deg(split) == p3Deg(g) {
			stack = append(stack, g) // unlucky draw, retry
			continue
		}
		stack = append(stack, split, p3Monic(p3Mod(g, split, p), p))
	}
	return roots
}
