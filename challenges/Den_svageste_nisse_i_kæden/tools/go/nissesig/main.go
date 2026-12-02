// Command nissesig inspects the ECDSA signatures on the NemSign PKI chain
// and recovers the issuing CA's private key from a weak nonce.
//
// Each certificate in the bundle is signed ecdsa-with-SHA384 by the
// "NemSign ECC Julerod CA - G3" root. Two signatures that reused the same
// per-message nonce k leak the root key directly:
//
//	s1 - s2 = k^-1 (m1 - m2)  ->  k = (m1 - m2) / (s1 - s2)  mod n
//	x       = (s1*k - m1) / r  mod n
//
// A single signature with an unusually short k is also reported so a lattice
// attack can be considered instead.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"sort"
	"strings"
)

type sig struct {
	name   string
	issuer string
	subj   string
	tbs    []byte
	m      *big.Int
	r      *big.Int
	s      *big.Int
	cert   *x509.Certificate
}

type ecdsaSig struct {
	R, S *big.Int
}

func main() {
	args := os.Args[1:]
	latticeMode := false
	verbose := false
	issuerFilter := ""
	lMax := uint(340)
	bsgsBits := uint(0)
	bsgsKeyBits := uint(0)
	paths := []string{}
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-lattice":
			latticeMode = true
		case "-v":
			verbose = true
		case "-issuer":
			i++
			issuerFilter = args[i]
		case "-lmax":
			i++
			var v int
			fmt.Sscanf(args[i], "%d", &v)
			lMax = uint(v)
		case "-bsgs":
			i++
			var v int
			fmt.Sscanf(args[i], "%d", &v)
			bsgsBits = uint(v)
		case "-bsgskey":
			i++
			var v int
			fmt.Sscanf(args[i], "%d", &v)
			bsgsKeyBits = uint(v)
		case "-selftest":
			i++
			var v, nsigs int
			fmt.Sscanf(args[i], "%d", &v)
			nsigs = 7
			if i+1 < len(args) {
				if _, err := fmt.Sscanf(args[i+1], "%d", &nsigs); err == nil {
					i++
				} else {
					nsigs = 7
				}
			}
			selfTest(uint(v), nsigs)
			return
		case "-debug":
			i++
			var v, nsigs int
			fmt.Sscanf(args[i], "%d", &v)
			nsigs = 7
			if i+1 < len(args) {
				if _, err := fmt.Sscanf(args[i+1], "%d", &nsigs); err == nil {
					i++
				} else {
					nsigs = 7
				}
			}
			debugLattice(uint(v), nsigs)
			return
		default:
			paths = append(paths, args[i])
		}
	}
	if len(paths) == 0 {
		paths = []string{"nemsign-trust-bundle.pem"}
	}
	var sigs []sig
	for _, path := range paths {
		raw, readErr := os.ReadFile(path)
		fatal(readErr)
		rest := raw
		for {
			var b *pem.Block
			b, rest = pem.Decode(rest)
			if b == nil {
				break
			}
			cert, err := x509.ParseCertificate(b.Bytes)
			fatal(err)
			var es ecdsaSig
			_, derErr := asn1.Unmarshal(cert.Signature, &es)
			fatal(derErr)
			h := sha512.Sum384(cert.RawTBSCertificate)
			m := new(big.Int).SetBytes(h[:])
			sigs = append(sigs, sig{
				name:   cn(cert.Subject),
				issuer: cn(cert.Issuer),
				subj:   cn(cert.Subject),
				tbs:    cert.RawTBSCertificate,
				m:      m,
				r:      es.R,
				s:      es.S,
				cert:   cert,
			})
		}
	}

	curve := elliptic.P384()
	// Drop duplicate certificates that appear in more than one input file.
	seen := map[string]int{}
	uniq := sigs[:0]
	for _, sg := range sigs {
		key := sg.r.Text(16) + ":" + sg.s.Text(16)
		if seen[key] > 0 {
			seen[key]++
			continue
		}
		seen[key] = 1
		uniq = append(uniq, sg)
	}
	sigs = uniq
	fmt.Printf("parsed %d certificates\n\n", len(sigs))
	for _, sg := range sigs {
		fmt.Printf("%-30s  issuer=%-28s  blen(r)=%3d  blen(s)=%3d\n",
			sg.name, sg.issuer, sg.r.BitLen(), sg.s.BitLen())
		fmt.Printf("    r=%096x\n    s=%096x\n", sg.r, sg.s)
	}

	// Group signatures by issuer: nonce reuse only helps within one issuer.
	if bsgsBits > 0 {
		scanSmall(curve, sigs, bsgsBits)
	}
	if bsgsKeyBits > 0 {
		scanKeys(curve, sigs, bsgsKeyBits)
	}
	byIssuer := map[string][]int{}
	for i, sg := range sigs {
		byIssuer[sg.issuer] = append(byIssuer[sg.issuer], i)
	}
	issuers := make([]string, 0, len(byIssuer))
	for k := range byIssuer {
		issuers = append(issuers, k)
	}
	sort.Strings(issuers)

	// The signing key belongs to the issuer, so look its public key up by
	// subject name among the parsed certificates.
	issuerPub := map[string]*ecdsa.PublicKey{}
	for _, sg := range sigs {
		if pk, ok := sg.cert.PublicKey.(*ecdsa.PublicKey); ok {
			issuerPub[sg.subj] = pk
		}
	}

	for _, iss := range issuers {
		if issuerFilter != "" && !contains(iss, issuerFilter) {
			continue
		}
		idx := byIssuer[iss]
		fmt.Printf("\n== issuer %q: %d signatures\n", iss, len(idx))
		found := false
		for a := 0; a < len(idx); a++ {
			for b := a + 1; b < len(idx); b++ {
				x, y := sigs[idx[a]], sigs[idx[b]]
				if x.r.Cmp(y.r) != 0 {
					continue
				}
				found = true
				fmt.Printf("  NONCE COLLISION: %q <-> %q\n", x.name, y.name)
				key := recoverKey(curve, x, y)
				if key == nil {
					fmt.Printf("    recovery failed (r not invertible?)\n")
					continue
				}
				pub := issuerPub[iss]
				cx, cy := curve.ScalarBaseMult(key.Bytes())
				if pub != nil && cx.Cmp(pub.X) == 0 && cy.Cmp(pub.Y) == 0 {
					fmt.Printf("    RECOVERED private key for %q (verified against public key)\n", iss)
				} else {
					fmt.Printf("    recovered scalar does not match public key\n")
				}
				fmt.Printf("    d = %s\n", key.Text(16))
				writeKey(iss, key)
			}
		}
		if !found {
			fmt.Printf("  no repeated r\n")
		}
		// Report the shortest nonces as lattice candidates.
		sort.SliceStable(idx, func(a, b int) bool {
			return sigs[idx[a]].r.BitLen() < sigs[idx[b]].r.BitLen()
		})
		for _, i := range idx[:min(3, len(idx))] {
			fmt.Printf("  shortest r: %-30s %d bits\n", sigs[i].name, sigs[i].r.BitLen())
		}

		if latticeMode {
			pub := issuerPub[iss]
			if pub == nil {
				fmt.Printf("  no public key for issuer %q in the inputs\n", iss)
				continue
			}
			pool := make([]sig, 0, len(idx))
			for _, i := range idx {
				pool = append(pool, sigs[i])
			}
			fmt.Printf("  lattice search over %d signatures (nonce bound <= 2^%d) ...\n", len(pool), lMax)
			if d := search(curve, pool, pub, lMax, verbose); d != nil {
				fmt.Printf("  RECOVERED private key for %q\n    d = %s\n", iss, d.Text(16))
				writeKey(iss, d)
			} else {
				fmt.Printf("  lattice search found nothing in range\n")
			}
		}
	}
}

func contains(hay, needle string) bool {
	return strings.Contains(strings.ToLower(hay), strings.ToLower(needle))
}

func recoverKey(curve elliptic.Curve, x, y sig) *big.Int {
	n := curve.Params().N
	ds := new(big.Int).Sub(x.s, y.s)
	ds.Mod(ds, n)
	if ds.Sign() == 0 {
		return nil
	}
	dm := new(big.Int).Sub(x.m, y.m)
	dm.Mod(dm, n)
	k := new(big.Int).ModInverse(ds, n)
	if k == nil {
		return nil
	}
	k.Mul(k, dm)
	k.Mod(k, n)
	// x1 = (s1*k - m1) / r
	sk := new(big.Int).Mul(x.s, k)
	sk.Mod(sk, n)
	sk.Sub(sk, x.m)
	sk.Mod(sk, n)
	ri := new(big.Int).ModInverse(x.r, n)
	if ri == nil {
		return nil
	}
	priv := new(big.Int).Mul(sk, ri)
	priv.Mod(priv, n)
	if priv.Sign() == 0 {
		return nil
	}
	return priv
}

func writeKey(iss string, d *big.Int) {
	name := strings.NewReplacer(" ", "_", "/", "").Replace(iss) + ".key"
	pubX, pubY := elliptic.P384().ScalarBaseMult(d.Bytes())
	pemBytes, err := x509.MarshalPKCS8PrivateKey(&ecdsa.PrivateKey{
		PublicKey: ecdsa.PublicKey{Curve: elliptic.P384(), X: pubX, Y: pubY},
		D:         d,
	})
	fatal(err)
	fatal(os.WriteFile(name, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pemBytes}), 0o644))
	fmt.Printf("    wrote %s\n", name)
}

func cn(n pkix.Name) string {
	s := n.String()
	if i := strings.LastIndex(s, "CN="); i >= 0 {
		t := s[i+3:]
		if j := strings.IndexByte(t, ','); j >= 0 {
			t = t[:j]
		}
		return t
	}
	return s
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func fatal(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
