# PostNordpolen 2: Skriv under her (Crypto, medium, 723 points)

## Task

The locker wants a signed verification code for Bodil Sned's parcel. Provided
file: `underskrift.py`, which holds `PickupSignatures`:

```python
self.nonce = secrets.randbelow(NIST256p.order - 1) + 1

def generate_verification_code(self):
    session_id = secrets.token_hex(16)
    signature = self.signing_key.sign(session_id.encode(), k=self.nonce,
                                      sigencode=sigencode_der)
    return session_id, base64.b64encode(signature).decode()
```

The nonce `k` is drawn once per instance and reused for every session id, which
is the whole weakness.

## Flow

`GET /` -> `step=start` -> `step=parcel&parcel=PNP-241200002412` ->
`step=code&code=024126` -> the page shows `Session-ID` and a form with hidden
`step=signature`, `attempt_id`, `session_id` and the text field
`verification_code` (max 160 chars). A wrong code answers
"Verifikationskode afvist" and prints the code that was expected:

> Den forventede verifikationskode var: `MEUCIQD0EwJC8mA3cO69iZ+...`

`session` cookie carries only `{"attempt_id": "..."}`. Every post must replay
the hidden fields of the page it came from, or the locker resets to
"Find din pakke".

## Attack

Two (session id, revealed code) samples from one instance share the same `r`,
so the nonce is common:

```
k = (z1 - z2) * (s1 - s2)^-1  mod n
d = (s1 * k - z1) * r^-1      mod n
```

Recovered for the solved instance:

```
d = 9c8c945b4044b72d4b486e20ea8b645d8c66622da455fa483401e0100a5781f4
k = a6745c730f1de4972e026fe117142bea667ac2ca11e7289a1cbe4b1642e574d
r = f4130242f2603770...            (constant, visible in every revealed code)
```

Then sign the session id the page currently shows with that `k`, DER-encode it
and post it base64 in `verification_code`. Locker 24 opens and prints the flag.

```
NC3{nu_det_jul_igen_og_nu_det_jul_igen_og_noncen_bruges_lige_til_påske}
```

## Solver

```sh
set -a && . ./.env && set +a
./bin/ctf instance 6 create            # URL is per instance, key changes on recreate
go build -o bin/pnp2 ./challenges/PostNordpolen_2_Skriv_under_her/solver/pnp2
./bin/pnp2 -url $U -cookie tmp/pnp.jar -solve           # harvest, recover, forge, submit
./bin/pnp2 -url $U -cookie tmp/pnp.jar -solve -key <d> -k <k>   # skip harvesting
./bin/pnp2 -url $U -cookie tmp/pnp.jar -recover 'sid1:b64sig1,sid2:b64sig2'
./bin/pnp2 -forge '<d>:<sessionid>' -nonce <k>          # print one code
```

`-solve` walks the flow, burns two codes to collect samples, recovers `d` and
`k`, asks for one more session id with `step=resend`, and posts the forged code.

## Notes

- The signature itself is the only thing checked: the parcel number and the
  hentekode are validated earlier and never enter the signature.
- `verify_key.verify(signature, session_id.encode(), sigdecode_der)` passes the
  DER as the *message* and the session id as the *encoding*, so python-ecdsa
  parses the session id string as DER. It still accepts our code, which means
  the deployed handler calls it the ordinary way round; argument order is not
  part of the puzzle.
- One instance lasts about an hour. Recreating it draws a new key, so the
  recovered `d` and `k` must be re-harvested.
- The final code has to be posted from the page that shows that session id.
  Reusing a code from an earlier page state is rejected even though the locker
  prints the same string as "expected".
