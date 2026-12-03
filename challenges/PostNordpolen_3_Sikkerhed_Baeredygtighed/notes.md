# PostNordpolen 3 - Sikkerhed, Bæredygtighed (CTFd id 7)

Status: solved 2026-12-03. Flag `NC3{kryptografien_var_stadig_for_miljørigtig}`.
Full writeup: `writeup.md`.

Same locker application as PostNordpolen 2 (CTFd id 6), with one change: each
verification code now gets its own nonce, advanced by the recurrence
`k <- 7k^2 + 19k + 1337 mod n` after every `generate_verification_code()`.

- Samples are `(secrets.token_hex(16), base64 DER)` pairs read from the code
  page. Two samples `delta` steps apart give one polynomial in the first nonce
  `k0`: `r1*s2*f^delta(k0) - r2*s1*k0 + (r2*z1 - z2*r1) = 0 mod n`. Solved with
  a quadratic for `delta = 1` and Cantor-Zassenhaus otherwise (`p3poly.go`).
- Recovered key for the claimed instance, stable across reruns:
  `d = 1de5c5244ea691f456e32d5880ec89b1216e61eb244174018a4e9941ef7fdba8`,
  unit 1 nonce step per sample, shift 0, verifies every harvested sample.
- Driver: `./bin/pnp3 -url $U -cookie tmp/pnp3.jar -p3 -p3n 4`, built with
  `CGO_ENABLED=0 GOPROXY=off go build -o bin/pnp3 ./challenges/PostNordpolen_3_Sikkerhed_Baeredygtighed/solver/pnp3`.
  It harvests, recovers, forges and prints the flag from locker 24.
- The tricky part is the pairing, not the algebra: the locker mints a new pair
  on every request that renders a page, so the forged code has to be posted with
  the hidden `attempt_id` and `session_id` of the page already in hand - a
  `GET /` in between replaces the pair. `step=resend` between tries advances the
  chain by one, so the driver walks a short nonce window (usually opens on
  `f^0` or `f^1`).
- Verification is a plain ECDSA check against the session id string, so any
  valid signature for the session id the locker holds is accepted.
- `d` is redrawn when the instance is recreated, so re-harvest after
  `./bin/ctf instance 7 create`.
