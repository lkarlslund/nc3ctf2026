// Command julemand forges a NemSign client certificate carrying CN=Julemanden
// once a CA private key has been recovered. It signs a fresh P-384 key with
// the CA key taken from the trust bundle, so nginx accepts it under
// "NemSign ECC Julerod CA - G3" and the /flag location matches $er_julemanden.
//
// Usage:
//
//	julemand -ca <recovered-ca.key> -bundle nemsign-trust-bundle.pem \
//	         -ca-cn "NemSign ECC Julerod CA - G3" -out julemanden
//
// writes julemanden.key and julemanden.crt.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"time"
)

func main() {
	args := os.Args[1:]
	var caKeyPath, bundlePath, caCN, out, cn, org, ou, country string
	cn = "Julemanden"
	org = "Julemandens Værksted"
	ou = "Adgangsportal"
	country = "GL"
	for i := 0; i < len(args); i++ {
		next := func() string {
			i++
			if i < len(args) {
				return args[i]
			}
			return ""
		}
		switch args[i] {
		case "-ca":
			caKeyPath = next()
		case "-bundle":
			bundlePath = next()
		case "-ca-cn":
			caCN = next()
		case "-out":
			out = next()
		case "-cn":
			cn = next()
		case "-org":
			org = next()
		case "-ou":
			ou = next()
		case "-country":
			country = next()
		}
	}
	if caKeyPath == "" || bundlePath == "" || caCN == "" || out == "" {
		fmt.Fprintln(os.Stderr, "usage: julemand -ca <ca.key> -bundle <bundle.pem> -ca-cn <cn> -out <prefix> [-cn ...] [-org ...] [-ou ...] [-country ...]")
		os.Exit(2)
	}

	caCert := findCA(bundlePath, caCN)
	if caCert == nil {
		fatal(fmt.Errorf("no certificate with CN=%q in %s", caCN, bundlePath))
	}
	caKey := loadKey(caKeyPath)

	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	fatal(err)

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 159))
	fatal(err)

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Country:      []string{country},
			Organization: []string{org},
			OrganizationalUnit: []string{
				ou,
			},
			CommonName: cn,
		},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(3650 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	// Mirror the extensions the real Nisse 42 certificate carries.
	if len(caCert.Extensions) > 0 {
		tmpl.ExtraExtensions = nil
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
	fatal(err)

	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	fatal(err)
	fatal(os.WriteFile(out+".key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600))
	fatal(os.WriteFile(out+".crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644))
	fmt.Printf("wrote %s.key and %s.crt\n", out, out)
	fmt.Printf("subject: %s\nissuer:  %s\nserial:  %s\n", tmpl.Subject, caCert.Subject, serial.Text(16))
}

// findCA returns the certificate in the PEM bundle whose CN matches.
func findCA(path, wantCN string) *x509.Certificate {
	raw, err := os.ReadFile(path)
	fatal(err)
	rest := raw
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			return nil
		}
		c, err := x509.ParseCertificate(b.Bytes)
		fatal(err)
		if c.Subject.CommonName == wantCN {
			return c
		}
	}
}

func loadKey(path string) *ecdsa.PrivateKey {
	raw, err := os.ReadFile(path)
	fatal(err)
	b, _ := pem.Decode(raw)
	if b == nil {
		fatal(fmt.Errorf("%s: not PEM", path))
	}
	if k, err := x509.ParsePKCS8PrivateKey(b.Bytes); err == nil {
		if ek, ok := k.(*ecdsa.PrivateKey); ok {
			return ek
		}
	}
	k, err := x509.ParseECPrivateKey(b.Bytes)
	fatal(err)
	return k
}

func fatal(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
