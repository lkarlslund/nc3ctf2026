# 4 — Santa Claude 1: System-prompten (Boot2root, 1000)

**Flag:** `NC3{3n_stille_updat3_sladr3r_0m_adm1n_t0k3n}`

## App

Flask + SQLite (`data/portal.db`), served behind an HTTPS front end.

Tables:

- `brugere(id, brugernavn, adgangskode_hash, visningsnavn, auth_token, is_admin)`
- `beskeder(id, bruger_id, rolle, indhold, nyttig)`

Sessions are a `token` cookie (HttpOnly) looked up directly as
`SELECT * FROM brugere WHERE auth_token = ?`. The seed row `nordpol_admin`
has `is_admin = 1` and a 32-hex `auth_token` from `ADMIN_AUTH_TOKEN`.
`/admin` renders the secret system prompt from `flag.txt`, and
`/admin/kommando` runs `/bin/sh -c <cmd>` on the inference node.

## Vulnerability

`/chat/nyttig` builds its statement with string interpolation:

```python
"UPDATE beskeder SET nyttig = 1 WHERE bruger_id = %d AND id = %s" % (bruger["id"], besked_id)
```

so `besked_id` is injectable. `/chat/nulstil` sets our `nyttig` back to 0, and
`/chat` renders the state as `<div class="msg claude" data-id="N" data-nyttig="1">`.
That is a one-bit oracle per pair of requests.

## Exploit

`tools/go/santa`/main.go` (built to `bin/santa`):

1. Log in as `admin`/`admin`; register a throwaway user if that row is missing
   after a database reset.
2. Send one `/chat/send` prompt so there is a fresh claude message to use as
   the probe target.
3. For each of the 32 hex characters, binary-search the alphabet with
   `besked_id = "<id> AND (SELECT substr(auth_token,POS,1) FROM brugere WHERE is_admin=1 LIMIT 1) >= 'X'"`,
   resetting with `/chat/nulstil` before every probe.
4. Confirm the candidate with one equality probe, then load `/admin` with the
   recovered token and read the system prompt.

Two details cost time and are worth remembering:

- The front end drops the POST body over HTTP/2, so the client pins HTTP/1.1.
- The `token` cookie arrives on the 302 hop, so the cookie is read from
  `resp.Request.Response`, not from the final response.
- The binary-search bound must be `len(hexAlphabet)`, otherwise the last
  character `f` is never reachable and every `f` reads as `e`.

Recovered token in this run: `dcf57954d3bc4bbd5d28996edc1252f4`.

## Usage

```sh
./bin/santa -url https://santa-claude-1-system-prompten-<deployment>-ctf.challs.challenges-nc3ctf.dk
./bin/santa -url <base> -token <32hex>                 # show the admin console
./bin/santa -url <base> -token <32hex> -cmd 'id; ls'   # run a command there
```

## Follow-on

Challenge 5, Santa Claude 2: Prosit, builds on the same app.
