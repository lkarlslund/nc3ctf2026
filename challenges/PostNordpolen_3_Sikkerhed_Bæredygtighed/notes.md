# PostNordpolen 3 - Sikkerhed, Bæredygtighed (CTFd id 7)

Status: unlocked, not started. No instance claimed yet.

This challenge runs the same locker application as PostNordpolen 2 (CTFd id 6), so the working
solver there is the starting point rather than a fresh approach:

- Writeup and mechanism: `../PostNordpolen_2_Skriv_under_her/writeup.md`. One fixed per-instance
  nonce signs every session id, so two revealed codes recover `k` and `d`.
- Driver: `./bin/pnp2 -url $U -cookie tmp/pnp.jar -solve`, built with
  `go build -o bin/pnp2 ./challenges/PostNordpolen_2_Skriv_under_her/solver/pnp2`. It harvests two
  samples, recovers the key, forges and submits. `-solve -key <d> -k <k>` skips harvesting.
- Instance: `./bin/ctf instance 6 create` for id 6; use `./bin/ctf instance 7 create` here, and note
  the URL and the key change on every recreate.
- Submission form: the accepted code is the base64 DER for the session id shown on the page you post
  from. An older page's code is rejected even when the locker prints the same string.

Open question for this level: what the extra "sikkerhed/bæredygtighed" requirement adds on top of
the id 6 flow. Read the challenge text and claim an instance before assuming the driver works
unchanged.
