# Setup

Credentials live in `.env`, which is gitignored. The client reads only two keys:

```
CTF_BASE_URL=https://nc3ctf.dk
CTF_SESSION=<session cookie>
```

`.env.example` carries those two plus `CTF_USER_ID` and `CTF_TEAM_ID`, which the subcommands
that report rather than browse use. Nothing reads `CTF_USER_NAME`, `CTF_TEAM_NAME` or
`CTF_BRACKET_ID`; they are here for a human reading the file.

## Refreshing the session cookie

The `session` cookie is HttpOnly, so `document.cookie` cannot read it. Refresh it from the
DevTools websocket (Chrome's HTTP discovery paths return 404 on this machine, so the browser
websocket path is used directly):

```sh
node tools/cdp-cookies.mjs ws://127.0.0.1:9222/devtools/browser nc3ctf.dk
```

Copy the returned `value` into `CTF_SESSION`. Sessions rotate, so re-read rather than trusting
an old value. The cookie expired once mid-event, which is why this step exists.

## Building

Every tool is Go, standard library only, so a fresh clone builds with no module downloads.
The client and the shared tools live in the root module:

```sh
go build -o bin/ctf ./cmd/ctf
```

The tools under `challenges/<name>/tools/go/` are separate modules and are covered in
[tools.md](tools.md).

## Confirming it works

```sh
./bin/ctf whoami       # the session is valid, and reports which user
./bin/ctf instance     # the live Flight Ops state
```