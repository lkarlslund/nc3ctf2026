# PostNordpolen 3: Sikkerhed > Bæredygtighed (Crypto, hard, 428 points)

## Task

Same locker as PostNordpolen 2, but the signature is no longer reused. Provided
file: `underskrift.py`, which holds `PickupSignatures`:

```python
def __init__(self):
    self.signing_key = SigningKey.generate(curve=NIST256p, hashfunc=sha256)
    self.verify_key = self.signing_key.get_verifying_key()
    self.nonce = secrets.randbelow(NIST256p.order - 1) + 1

def generate_verification_code(self) -> tuple[str, str]:
    session_id = secrets.token_hex(16)
    signature = self.signing_key.sign(
        session_id.encode(), k=self.nonce, sigencode=sigencode_der
    )
    self.nonce = (7 * self.nonce**2 + 19 * self.nonce + 1337) % NIST256p.order
    return session_id, base64.b64encode(signature).decode()
```

So every code now has its own `r`, and `k` follows the quadratic recurrence
`f(x) = 7x^2 + 19x + 1337 mod n`. `verify()` is a plain ECDSA check of the DER
code against the session id string, so any valid signature for the session id
the locker holds is enough.

## Flow

`GET /` -> `step=start` -> `step=parcel&parcel=PNP-241200002412` ->
`step=code&code=024126` -> the page shows `Session-ID` plus a form with hidden
`attempt_id`, `session_id` and the text field `verification_code`. A wrong code
answers "Verifikationskode afvist", repeats "Koden blev ikke godkendt og kan
ikke længere bruges", and prints the code that was expected:

> Den forventede verifikationskode var: `MEUCIQDEIKsMzgWWJxe7+TNhHjbSGt1ARBKy...`

`Send ny kode` (`step=resend`) renders a fresh session id. The instance keeps
one `PickupSignatures`, so the key and the nonce chain survive a new cookie.

## Attack

For a sample `(sid_i, code_i)` with DER `(r_i, s_i)` and
`z_i = int(sha256(sid_i))`, the signature equation gives the nonce directly:

```
k_i = (z_i + r_i * d) * s_i^-1   mod n
```

Two samples `delta` recurrence steps apart must satisfy `k_1 = f^delta(k_0)`,
which after clearing denominators is one polynomial in `k_0` over `F_n`:

```
r1*s2*g(k0) - r2*s1*k0 + (r2*z1 - z2*r1) = 0   mod n,   g = f^delta
```

`delta = 1` gives a quadratic solved in closed form; larger strides are solved
with a Cantor-Zassenhaus root finder over `F_n` (`p3poly.go`). Each candidate
`k_0` yields `d = (s_0*k_0 - z_0)*r_0^-1`, and the right one verifies every
harvested sample. Recovered for the solved instance:

```
d = 1de5c5244ea691f456e32d5880ec89b1216e61eb244174018a4e9941ef7fdba8
unit = 1 nonce step per sample, shift = 0     (verifies all harvested samples)
```

Then sign the session id the page currently shows with the chain position that
pair was minted at, DER-encode it and post it base64 in `verification_code`.
Locker 24 opens with "Låge 24 er åben" and prints the flag.

```
NC3{kryptografien_var_stadig_for_miljørigtig}
```

## Solver

```sh
set -a && . ./.env && set +a
./bin/ctf instance 7 create
CGO_ENABLED=0 GOPROXY=off go build -o bin/pnp3 \
    ./challenges/PostNordpolen_3_Sikkerhed_Baeredygtighed/solver/pnp3
./bin/pnp3 -url $U -cookie tmp/pnp3.jar -p3 -p3n 4       # harvest, recover, forge
```

Other switches:

```sh
-p3key <d> -p3nonce <k>     # reuse a recovered key, skip the solve
-p3unit <n> -p3shift <n>    # nonce steps per sample, sample/nonce offset
-p3save <f> -p3load <f>     # keep harvested (sid, DER) samples
-p3selftest                 # exercise the polynomial root finder
-p3probe N                  # compare our DER with the code the locker reveals
-p3map N                    # walk N steps printing sid and revealed r
-p3answer '<revealed b64>:<session id>[:extra]'
                            # turn what the locker shows into what it wants:
                            # locates the revealed code on the chain and prints
                            # our DER for that session id one step further
-p3seq "n,b,c1,r,A0-40,V2@0-4"   # scripted probe: n=walk, b=bogus, r=resend,
                                # cN/zN=post our code, A=window, V=message variants
```

## Browser route

The same solve works by hand in the web UI, which is the quickest way to confirm
a recovered key on a new instance. Walk `Hent pakke` -> parcel number ->
hentekode, post any wrong code so the locker prints "Den forventede
verifikationskode var", then feed that reveal and the `Session-ID` to the driver:

```sh
./bin/pnp3 -url $U -cookie tmp/p3br.jar -p3 -p3key <d> -p3nonce <k0> \
    -p3answer '<revealed b64>:<Session-ID>'
```

It prints the chain position of the reveal plus three candidate DER codes for
that session id (`step +1` is usually the one). Click `Send ny kode` first if the
page has already rotated to a new session id, and pass `:1` to shift one step
further, since each render moves the pair. Typing the printed code and clicking
`Godkend` gives "Låge 24 er åben" and the flag.

## Artifacts

- `solver/pnp3/` -> `bin/pnp3`: `pnp3.go` (harvest, solve, forge, flags),
  `p3poly.go` (polynomial arithmetic and the F_n root finder), `p3map.go`
  (`-p3map`, `-p3probe`, `-p3seq`, `-p3answer`), plus `main.go`, `solve.go` and
  `cookies.go` shared with pnp2.
- `tmp/pnp3.samples.json`, `tmp/pnp3.samples2.json`: harvested
  `(session id, DER)` pairs, loadable with `-p3load`.
- `tmp/pnp3-locker-open.png`: locker 24 open in the browser with the flag.
- `notes.md`: the measurement history behind the pairing rule.

## Notes

- The pairing, not the algebra, was the hard part. The locker mints a new pair
  on every request that renders a page, so the answer has to be posted with the
  hidden fields of the page already in hand: a `GET /` between reading the
  session id and posting replaces the pair and the code no longer lines up.
  Reusing the page's own `attempt_id` and `session_id` in one `POST` is what
  makes the first chain nonce sufficient.
- Because of the same effect, sweeping nonce offsets with a `step=resend` in
  front of every attempt advances the chain by two per try, so a one-per-try
  offset walk misses even when the algebra is right.
- Harvest and forge from the same point in the flow, then walk a short window:
  the pair the locker holds is a chain element at or just after the last
  harvested sample, so the driver tries the base nonce, then `step=resend` plus
  the next exponent, and so on. Two runs out of three opened on `f^1` after
  `f^0` was rejected, so the small window is what makes it robust rather than
  a lucky exponent.
- `d`, the unit and the shift are stable across reruns of one instance but are
  redrawn when the instance is recreated, so re-harvest after `instance 7 create`.
- Go 1.27's `crypto/ecdsa.Verify` disagrees with direct curve arithmetic on some
  of these signatures, so verification here does the point arithmetic itself
  (`p3VerifyPoint`: `X = (m/s)G + (r/s)Q`, accept when `X.x = r mod n`).

## Related

- *PostNordpolen 2: Skriv under her* — same locker and the same hentelap
  (`PNP-241200002412` / `024126`), one fixed nonce instead of a chain, flag
  `NC3{nu_det_jul_igen_og_nu_det_jul_igen_og_noncen_bruges_lige_til_påske}`.
