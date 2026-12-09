# Den svageste nisse i kæden — writeup

| | |
| --- | --- |
| CTF | NC3CTF 2026 |
| CTFd id | 8 |
| Category | Crypto (tag hard) |
| Difficulty | hard |
| Points | 664 (dynamic, 1000 initial, 50 decay, 100 minimum) |
| Flag | `NC3{n3mS1gn_v4r_lid7_f0r_n3m_4t_kn4kk3}` |

## Premise

Julemandens Værksted runs an nginx adgangsportal behind mutual TLS. Only client certificates
issued under *NemSign ECC Julerod CA - G3* are accepted, and the secret gift list on `/flag`
is served only when the client subject DN contains `CN=Julemanden`. The overnisse claims the
certificates are unforgeable because they sit on a 384-bit elliptic curve.

We are given our own login, `Nisse 42` (a leaf under *NemSign ECC Klient CA - G3*), plus
NemSign's public certificate library, `nemsign-trust-bundle.pem`.

## Mechanism

`nginx.conf` decides everything with two variables:

```nginx
map $ssl_client_s_dn $er_julemanden {
    default                       0;
    "~(^|,)CN=Julemanden(,|$)"    1;
}
ssl_client_certificate /etc/nginx/pki/nemsign-trust-bundle.pem;
ssl_verify_client      optional;
ssl_verify_depth       2;
```

So any certificate chaining to any CA in the bundle is accepted, and only the subject CN
matters. The bundle holds seven certificates: the self-signed root *Julerod CA - G3* and six
intermediates signed by it (*SSL*, *Klient G3*, *Klient G3a*, *Klient G3b*, *Kodesignering*,
*Rensdyr-IoT*). Recovering **any** one CA private scalar is enough: sign a fresh P-384 key with
it, set `CN=Julemanden`, done.

### What the signatures did not give up

All seven certificates are signed `ecdsa-with-SHA384`, so the first guess was a biased nonce.
`bin/nissesig` parses each certificate, recomputes `m = SHA384(RawTBSCertificate)` and compares
the `(r, s)` pairs by issuer:

- no repeated `r` among the root's seven signatures, so no classic nonce reuse;
- a baby-step giant-step search for a tiny nonce over every signature (recovering `R = kG` from
  `r` by taking a square root mod `p`) found nothing below `k = 2^36`;
- a lattice attack (LLL plus Babai nearest plane and an embedding variant) over every subset of
  the root's signatures found nothing at any common nonce bound from `2^329` down to `2^8`.

That rules out the usual nonce attacks and points at the keys themselves — which is what the
title says: the weakest *elf* in the chain.

### The weak link

`bin/nissesig -bsgskey` runs the same baby-step giant-step search against the certificate public
keys, reusing one baby table across all targets. One CA has a private scalar of five bits:

```
BSGS scan up to 2^40 over certificate public keys
  SMALL KEY for NemSign ECC Klient CA - G3b: d = 18 (5 bits)
    wrote NemSign_ECC_Klient_CA_-_G3b.key
```

`18 * G` equals the *Klient CA - G3b* public key, so this is verified, not a collision.

### Minting the Julemanden certificate

`bin/julemand` generates a new P-384 key and signs a client certificate with the recovered CA
key, using the *Klient CA - G3b* certificate from the bundle as the issuer template:

```
subject: CN=Julemanden,OU=Adgangsportal,O=Julemandens Værksted,C=GL
issuer:  CN=NemSign ECC Klient CA - G3b,OU=NemSign PKI,O=NemSign Nordpol A/S,C=GL
```

`openssl verify -CAfile nemsign-trust-bundle.pem julemanden.crt` returns `OK`, and the chain is
one deep, well inside `ssl_verify_depth 2`.

## Commands

```sh
# 1. start the flight-ops instance
./bin/ctf instance 8 create

cd challenges/Den_svageste_nisse_i_kæden/work/crypto_den-svageste-nisse-i-kaeden

# 2. nonce analysis, then the small-key scan that actually solves it
../../../../bin/nissesig nemsign-trust-bundle.pem
../../../../bin/nissesig -bsgs 36 nemsign-trust-bundle.pem
../../../../bin/nissesig -lattice -issuer Julerod nemsign-trust-bundle.pem
../../../../bin/nissesig -bsgskey 40 nemsign-trust-bundle.pem

# 3. forge CN=Julemanden under the weak intermediate CA
../../../../bin/julemand -ca "NemSign_ECC_Klient_CA_-_G3b.key" \
    -bundle nemsign-trust-bundle.pem -ca-cn "NemSign ECC Klient CA - G3b" \
    -out julemanden

# 4. read the gift list
H=den-svageste-nisse-i-kaeden-7a486d8c45a24e83-ctf.challs.challenges-nc3ctf.dk:1337
curl -sk --cert julemanden.crt --key julemanden.key https://$H/whoami
curl -sk --cert julemanden.crt --key julemanden.key https://$H/flag

cd ../../../..
./bin/ctf submit 8 'NC3{n3mS1gn_v4r_lid7_f0r_n3m_4t_kn4kk3}'
```

## What mattered

- "kæden" is the *certificate* chain, not the ECDSA signatures. The hint to look for one weak
  link was in the title, and the weak link was a CA private scalar, not a nonce.
- `ssl_verify_client optional` plus a `map` on `$ssl_client_s_dn` means only the CN is checked;
  the intermediate that signed our certificate is irrelevant as long as it chains to the bundle.
- A five-bit scalar is trivially reachable by baby-step giant-step: `sqrt(2^40) = 2^20` work.
  Reusing one baby table across all seven targets is what makes the whole scan about 30 seconds.
- Curve math to know: `P-384` has `p ≡ 3 (mod 4)`, so a `y` for a given `r` comes from
  `y = (r^3 - 3r + b)^((p+1)/4) mod p`.

## Artifacts

- `work/crypto_den-svageste-nisse-i-kaeden/NemSign_ECC_Klient_CA_-_G3b.key` — recovered CA key
- `work/crypto_den-svageste-nisse-i-kaeden/julemanden.crt`, `julemanden.key` — forged client cert
- `work/crypto_den-svageste-nisse-i-kaeden/server-chain.pem` — chain presented by nginx
- `tools/go/nissesig` — nonce-reuse, biased-nonce lattice, and BSGS small-scalar tool
- `tools/go/julemand` — forges a NemSign client certificate from a recovered CA key

## Related

- `challenges.md` row 8, Crypto, hard.
- The server Dockerfile ships but cannot be run locally, because the server's own private keys
  are not in the archive; the forged client certificate does not need them.
