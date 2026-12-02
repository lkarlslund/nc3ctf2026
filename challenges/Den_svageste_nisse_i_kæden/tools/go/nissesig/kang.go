package main

// Baby-step giant-step search for a small scalar. Two uses:
//
//   - a small ECDSA nonce k: R = kG has x == r, so recovering k immediately
//     gives d = (s*k - m) / r (mod n)
//   - a small CA private scalar d: P = dG directly
//
// The baby table is built once and the giant steps are spread over workers.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"fmt"
	"math/big"
	"runtime"
	"sync"
)

// sqrtModP returns y with y^2 = x (mod p) for P-384, whose p is 3 mod 4.
func sqrtModP(curve elliptic.Curve, x *big.Int) *big.Int {
	p := curve.Params().P
	e := new(big.Int).Add(p, big.NewInt(1))
	e.Rsh(e, 2)
	return new(big.Int).Exp(x, e, p)
}

// pointsFromR returns the one or two curve points with the given x.
func pointsFromR(curve elliptic.Curve, r *big.Int) [][2]*big.Int {
	params := curve.Params()
	p := params.P
	y2 := new(big.Int).Exp(r, big.NewInt(3), p)
	y2.Add(y2, new(big.Int).Neg(new(big.Int).Mul(big.NewInt(3), r)))
	y2.Add(y2, params.B)
	y2.Mod(y2, p)
	y := sqrtModP(curve, y2)
	if new(big.Int).Exp(y, big.NewInt(2), p).Cmp(y2) != 0 {
		return nil
	}
	out := [][2]*big.Int{{new(big.Int).Set(r), new(big.Int).Set(y)}}
	if y.Sign() != 0 {
		out = append(out, [2]*big.Int{new(big.Int).Set(r), new(big.Int).Sub(p, y)})
	}
	return out
}

func pointKey(x, y *big.Int) string { return x.Text(16) + "|" + y.Text(16) }

// bsgs finds x in [1, hi] with x*G == (px,py), or nil.
func bsgs(curve elliptic.Curve, px, py *big.Int, hi *big.Int) *big.Int {
	table, m := babyTable(curve, hi)
	return bsgsTable(curve, table, m, px, py, hi)
}

// babyTable builds the j*G lookup for j = 1..m with m = ceil(sqrt(hi)). It can
// be reused for many targets, which dominates the cost of a wide scan.
func babyTable(curve elliptic.Curve, hi *big.Int) (map[string]int64, *big.Int) {
	m := isqrt(hi)
	m.Add(m, big.NewInt(1))
	mi := int(m.Int64())
	baby := make(map[string]int64, mi)
	gx, gy := curve.ScalarBaseMult(big.NewInt(1).Bytes())
	cx, cy := new(big.Int).Set(gx), new(big.Int).Set(gy)
	for j := 1; j <= mi; j++ {
		baby[pointKey(cx, cy)] = int64(j)
		cx, cy = curve.Add(cx, cy, gx, gy)
	}
	return baby, m
}

// bsgsTable runs the giant steps against a prebuilt baby table.
func bsgsTable(curve elliptic.Curve, baby map[string]int64, m, px, py, hi *big.Int) *big.Int {
	// Giant steps walk P - i*m*G.
	mGx, mGy := curve.ScalarBaseMult(m.Bytes())
	negGx := new(big.Int).Set(mGx)
	negGy := new(big.Int).Sub(curve.Params().P, mGy)

	workers := runtime.NumCPU()
	chunk := new(big.Int).Div(m, big.NewInt(int64(workers)))
	if chunk.Sign() == 0 {
		chunk = big.NewInt(1)
	}
	hits := make(chan *big.Int, 8)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			start := new(big.Int).Mul(chunk, big.NewInt(int64(w)))
			stop := new(big.Int).Add(start, chunk)
			if stop.Cmp(m) > 0 {
				stop = new(big.Int).Set(m)
			}
			tx, ty := new(big.Int).Set(px), new(big.Int).Set(py)
			if start.Sign() > 0 {
				sx, sy := curve.ScalarBaseMult(new(big.Int).Mul(start, m).Bytes())
				tx, ty = curve.Add(tx, ty, sx, new(big.Int).Sub(curve.Params().P, sy))
			}
			for i := new(big.Int).Set(start); i.Cmp(stop) < 0; i.Add(i, big.NewInt(1)) {
				if j, ok := baby[pointKey(tx, ty)]; ok {
					hits <- new(big.Int).Add(big.NewInt(j), new(big.Int).Mul(i, m))
					return
				}
				tx, ty = curve.Add(tx, ty, negGx, negGy)
			}
		}(w)
	}
	wg.Wait()
	close(hits)
	for x := range hits {
		if x.Sign() > 0 && x.Cmp(hi) <= 0 {
			vx, vy := curve.ScalarBaseMult(x.Bytes())
			if vx.Cmp(px) == 0 && vy.Cmp(py) == 0 {
				return x
			}
		}
	}
	return nil
}

// isqrt returns floor(sqrt(v)).
func isqrt(v *big.Int) *big.Int {
	if v.Sign() <= 0 {
		return new(big.Int)
	}
	x := new(big.Int).Rsh(new(big.Int).Set(v), uint(v.BitLen()/2))
	if x.Sign() == 0 {
		x.SetInt64(1)
	}
	for {
		y := new(big.Int).Div(v, x)
		y.Add(y, x)
		y.Rsh(y, 1)
		if y.Cmp(x) >= 0 {
			return x
		}
		x = y
	}
}

// scanSmall runs the small-nonce search over every signature. A recovered
// nonce k immediately yields the issuer's private scalar.
func scanSmall(curve elliptic.Curve, sigs []sig, top uint) {
	hi := new(big.Int).Lsh(big.NewInt(1), top)
	fmt.Printf("\nBSGS scan up to 2^%d over %d signatures\n", top, len(sigs))
	n := curve.Params().N
	table, m := babyTable(curve, hi)
	found := false
	for _, sg := range sigs {
		for _, pt := range pointsFromR(curve, sg.r) {
			k := bsgsTable(curve, table, m, pt[0], pt[1], hi)
			if k == nil {
				continue
			}
			sk := new(big.Int).Mul(sg.s, k)
			sk.Mod(sk, n)
			sk.Sub(sk, sg.m)
			sk.Mod(sk, n)
			d := new(big.Int).Mul(sk, new(big.Int).ModInverse(sg.r, n))
			d.Mod(d, n)
			fmt.Printf("  SMALL NONCE on %s: k = %s\n", sg.name, k.Text(16))
			fmt.Printf("  -> d = %s\n", d.Text(16))
			found = true
			break
		}
	}
	if !found {
		fmt.Printf("  no small nonce found\n")
	}
}

// scanKeys looks for a CA whose private scalar is unusually small, which is
// the other reading of "the weakest nisse in the chain".
func scanKeys(curve elliptic.Curve, sigs []sig, top uint) {
	hi := new(big.Int).Lsh(big.NewInt(1), top)
	fmt.Printf("\nBSGS scan up to 2^%d over certificate public keys\n", top)
	table, m := babyTable(curve, hi)
	found := false
	for _, sg := range sigs {
		pk, ok := sg.cert.PublicKey.(*ecdsa.PublicKey)
		if !ok {
			continue
		}
		d := bsgsTable(curve, table, m, pk.X, pk.Y, hi)
		if d == nil {
			continue
		}
		fmt.Printf("  SMALL KEY for %s: d = %s (%d bits)\n", sg.subj, d.Text(16), d.BitLen())
		writeKey(sg.subj, d)
		found = true
	}
	if !found {
		fmt.Printf("  no small private scalar found\n")
	}
}
