# NC3CTF 2026

Workspace for solving [NC3CTF](https://nc3ctf.dk), NC3's annual Danish Christmas CTF.
The platform is self-hosted CTFd. This repo is the working record: the challenge notes and
writeups, the tools built for them, and a small Go client so challenge work happens locally
instead of in the browser. The session cookie itself stays in the gitignored `.env`, so a
clone holds the work but not the credentials.

## Event

| Item | Value |
| --- | --- |
| Runs | 1 December 2026, 10:00 to 15 December 2026, 10:00 (Europe/Copenhagen) |
| Format | Team based, no team size limit |
| Flag format | `NC3{.*}`, for example `NC3{Dette_er_bare_et_eksempel_på_et_flag!}` |
| Scoring | Dynamic. A challenge drops in value as more teams solve it, and everyone who solved it keeps equal points for it. Beginner challenges have static points |
| Tie-break | Time |
| Support | Ticket in the 🎟️ opret-ticket channel on the CTF Discord, via `https://nc3ctf.dk/discordauth` while logged in |

Participation rules that affect how we play: no sharing flags or hints, one profile and one
team per player, do not ask for hints, no attacks on CTF infrastructure, no NSFW or offensive
content including avatars and nicknames. AI use is allowed, though the organizers say they
prefer lighter LLM use for the sake of fun, learning, and teamwork.

Because points decay per solve, the first hour matters: a challenge solved at 10:00 is worth
more than the same one solved on day 10. Grab the cheap wins first.

## Our account

User 84, `RampantTypewriterMonkey`, on team 38 `Crackerjacks`, bracket 2. The captain is
user 69, `Aurora`, and the team has two members. `.env` holds the session cookie and
these ids; it is gitignored, so fill it in from `bin/ctf whoami` on a new machine.

## Platform fingerprint

CTFd in team mode with Scoreboard Brackets, so CTFd 3.7.0 or newer. Evidence is the
`window.CTFd` global, the `/api/v1/*` API, the `Powered by CTFd` footer, and the theme path
`/themes/xmas-ctf/`. The theme is bespoke, described in its own header as "Christmas
hacker-terminal effects for CTFd. No dependencies.", with theme settings for snow, lights,
rain, scanlines, tree, and countdown. Served behind Cloudflare.

The `T-minus ... to 24/12` text in the footer is the theme's Christmas countdown, not the
end of the event.

## Setup

Credentials live in `.env`, which is gitignored. The client reads only two keys:

```
CTF_BASE_URL=https://nc3ctf.dk
CTF_SESSION=<session cookie>
```

`.env.example` carries those two plus `CTF_USER_ID` and `CTF_TEAM_ID`, which the subcommands
that report rather than browse use. Nothing reads `CTF_USER_NAME`, `CTF_TEAM_NAME` or
`CTF_BRACKET_ID`; they are here for a human reading the file.

The `session` cookie is HttpOnly, so `document.cookie` cannot read it. Refresh it from the
DevTools websocket (Chrome's HTTP discovery paths return 404 on this machine, so the browser
websocket path is used directly):

```sh
node tools/cdp-cookies.mjs ws://127.0.0.1:9222/devtools/browser nc3ctf.dk
```

Copy the returned `value` into `CTF_SESSION`. Sessions rotate, so re-read rather than trusting
an old value.

Build the client with Go (stdlib only, so no module downloads are needed):

```sh
go build -o bin/ctf ./cmd/ctf
```

## Using the CLI

`bin/ctf` reads `.env` from the working directory, so run it from the repo root.

| Command | Purpose |
| --- | --- |
| `bin/ctf whoami` | Confirm the session is still valid |
| `bin/ctf challenges` | Table of id, points, category, name, tags. `*` marks solved |
| `bin/ctf challenge <id>` | Full JSON: description, value, files, solves |
| `bin/ctf files [<id>]` | Download attachments to `challenges/<name>/raw/`. With no id, does every challenge |
| `bin/ctf hints <id>` | Hints for a challenge. No challenge in this CTF publishes any, and the endpoint answers 302 even with a valid session, so this row is aspirational |
| `bin/ctf instance <id> [create\|extend\|terminate]` | Flight-ops container. With no action it reports the current state and the assigned host and port. Instances expire, so `extend` before a long run |
| `bin/ctf submit <id> <flag>` | Post a flag |
| `bin/ctf scoreboard` | Current standings |
| `bin/ctf api <path>` | Any other `/api/v1` GET |

Submissions need a `CSRF-Token` header. The token is not a cookie here, so the client scrapes
the `csrfNonce` value out of the home page HTML and sends it on the POST.

Submit a flag only when the user asks for it. A tool that recovers a flag should report it and
leave the submission to the user, rather than posting it on its own.

## The loop

Two of the seven steps are cheap gates that stop expensive work: triage before download, and the
flag already-held check before either. Everything between the solve and the tracker is a spiral,
not a straight line — one challenge absorbs many passes, and the working record grows *during*
the solve rather than after it.

```mermaid
flowchart TD
    GET["1. Get the challenge list<br/>bin/ctf challenges"]
    TRIAGE{"2. Triage<br/>category, value, what the artifact is"}
    FILES["3. Download artifacts<br/>bin/ctf files &lt;id&gt;"]
    KNOWN{"Flag already in our notes?"}
    INST["4. Start an instance, if the challenge has one<br/>bin/ctf instance &lt;id&gt; create"]
    PROBE["5. Probe a hypothesis on the instance"]
    NOTE[("notes.md: append the pass,<br/>what was ruled out and why")]
    STUCK{"Solved, or the surface is exhausted?"}
    HOLD["Park it in In progress<br/>with the current blocker stated"]
    FLAG["6. Submit<br/>bin/ctf submit &lt;id&gt; &lt;flag&gt;"]
    WU["7. Write it up<br/>writeup.md: flag, route, decoys"]
    TRACK["challenges.md: move the row to Done,<br/>record the flag and the route"]

    GET --> TRIAGE
    TRIAGE -->|"cheap and static: do it now"| FILES
    TRIAGE -->|"needs an instance, or expensive"| WAIT["queue it,<br/>come back when a slot frees"]
    FILES --> KNOWN
    KNOWN -->|"yes: confirm, then submit"| FLAG
    KNOWN -->|no| INST
    INST --> PROBE
    PROBE --> NOTE
    NOTE --> STUCK
    STUCK -->|"next hypothesis"| PROBE
    STUCK -->|"flag found"| FLAG
    STUCK -->|"stuck and out of ideas"| HOLD
    HOLD -->|"a slot frees, or a new idea"| PROBE
    FLAG --> WU
    WU --> TRACK
    TRACK -->|"next challenge"| TRIAGE
```

`notes.md` is not a step, it is a lane. It starts at the first probe and every pass on the
challenge appends to it. Only `writeup.md` waits for the solve. That is why three challenges sit
in the tracker as In progress with a notes file and no writeup: `Den_gode_gamle_web_server` (6,362
lines of notes), `Nissehemmeligt` (397) and `1_Lokkemad` (275). The writeup is the finished
account; the notes are the working record, and they are the reason a later pass does not repeat a
dead end that was already closed.

The pass loop is the part a seven-step pipeline hides. Trykkeri Del 1 took eleven passes across
three days before it solved; Den gode gamle web server took 39 commits without solving. Each pass
ruled something out and recorded it, which is what the next pass stood on.

Three details that are easy to get wrong:

- **Triage before download.** `bin/ctf challenges` prints the category, the value and the tags,
  and the tags say what the artifact is: `pcap`, `stego`, `reversing`, `malware`, `web`. A
  static-point "Kom godt i gang" challenge is usually minutes; a dynamic 1000-nominal one with a
  25 MB image is hours. Sorting by that first is the whole strategy, because points decay per
  solve.
- **Check the flags we hold before solving.** The grep under *Flags we already have* finds
  68 strings in the notes. A flag found there is already accounted for, so re-deriving it is
  confirmation rather than progress.
- **Instances expire about an hour after `create`.** Flight Ops allows six live ones, so a
  seventh `create` answers `409 MaxChallengesError` until one is terminated. `extend` renews
  before a long run, and challenges that share a deployment id are covered by one instance.

The writeup is the last step and the one that outlives the solve. It records the flag, the
premise, the artifact, the route that worked, the decoys, and what mattered. Where the answer is
a call chain rather than a single finding, the working record carries a mermaid map of it; see
`challenges/Nissernes_Trykkeri_Del_1_Mester_koden/notes.md` for the example.

## How the repo is shaped

Every convention below exists because of a constraint that showed up during the event.

| What | Why it is this way |
| --- | --- |
| Every tool is Go, standard library only, one module per tool | No module downloads, so a fresh clone builds with `GOPROXY=off`. Danish letters in folder names are why each tool needs its own `go.mod` |
| Raw bytes are archived, then parsed offline | A scrape or a download is expensive to repeat and cheap to keep. `raw/` holds the archives, `work/` the unpacked scratch, and `tools/sweeps/` the result dumps a writeup cites |
| Notes are the working record, writeups the finished account | A long investigation produces dozens of dead ends. `notes.md` keeps them so a later pass does not repeat one; `writeup.md` keeps only what mattered |
| Flags are checked against the notes before any solve | 68 strings are already held, and re-deriving one proves nothing |
| Ghidra runs as a persistent service, not a fresh instance per binary | Imports, renames and comments persist across a session. The `ghidra-re-api` skill in `~/github-repos/my-dotfiles` owns it |
| The path scanner and the TLS line client are shared, not per challenge | Two challenges needing the same tool is the signal to promote it into `cmd/` |

## Shared tools in cmd/

Four programs live in `cmd/`: three shared by more than one challenge, plus the Nissehemmeligt
solver. They use the standard library only and build into the gitignored `bin/`. They sit in the
root module, so unlike the tools under `challenges/` they need no `go.mod` of their own.

```sh
go build -o bin/ctf          ./cmd/ctf
go build -o bin/pathscan     ./cmd/probe
go build -o bin/talk         ./cmd/talk
go build -o bin/nissehemmeligt ./cmd/nissehemmeligt
```

`probe` builds to `bin/pathscan`, not `bin/probe`: that name is taken by the Strongbox 2.0
probe in `challenges/Strongbox_2_0/tools/go/probe`, and running `bin/probe` with the path
scanner's flags prints "unknown mode" instead of scanning.

`ctf` is the platform client, covered by the table above.

`probe` walks a wordlist of paths against a target and prints status, Content-Length and
Content-Type for each:

```sh
bin/pathscan -url http://host:port -words tmp/paths.txt -c 16 -show all
```

`-url` takes no trailing slash, `-words` names the list file, `-c` is concurrent requests
(default 16), `-timeout` is seconds per request (default 12), and `-show` takes `all` or a status
prefix to keep, so `-show 200` prints only the 200s. It pins HTTP/1.1 by handing `net/http` an empty
`TLSNextProto` map, because HTTP/2 changes which worker answers a request, and it skips TLS
certificate verification.

`talk` drives a TLS line protocol, one line at a time:

```sh
bin/talk host 1337 "HELLO" "STATUS"
```

It connects over TLS, sends each argument as a line, and waits for the server to go quiet before
sending the next, then prints the transcript. The wait is the point: these servers answer
asynchronously, so a fixed sleep either truncates the answer or wastes seconds on every line.
Et tungt svar, Julemarked and Receptionissen used it.

## Flags we already have

Before starting on a challenge, search the writeups we have already written for `NC3{...}` strings.
A flag found this way is already accounted for, so it does not need to be tried again, and a second
solution path that produces the same string is confirmation rather than progress.

```sh
grep -rhoE 'NC3\{[^}]*\}' challenges --include='*.md' | sort -u    # every NC3 string in the notes
grep -rlE  'NC3\{[^}]*\}' challenges --include='*.md'              # which writeup holds it
```

That grep returns 68 distinct strings and we hold 45 flags, because the notes also record
rejected guesses and probe sentinels. `NC3{LITERAL-TEST}` and `NC3{LOCAL-GATE-OK}` are sentinels
the security-scanner notes use to prove a code path ran. The Kagekrummer notes hold about fifteen
`.../kulvej 13/gorm grumkær` workplace guesses, of which one is the answer. Read the count as "strings
present in the notes", not "flags earned".

The writeup and notes files stay the source of truth and hold one flag each, apart from
`Santa_Claude_2_Prosit`, which holds the line above because it shares an instance; the table below
only lists flags that can be confused with a flag from another challenge.

| Flag | Challenge |
| --- | --- |
| `NC3{3n_stille_updat3_sladr3r_0m_adm1n_t0k3n}` | 4 Santa Claude 1: System-prompten. It is the secret system prompt that `/admin` renders from `flag.txt` on the Santa Claude instance, and challenge 2 shares the instance, where `webapp` can read `/app/flag.txt` — the same string. Challenge 5's flag is different and comes from `/root/flag.txt` |

## Tools on this machine

The models run locally on a Quench6K backend: **Qwen 3.8 Flash Next 125B** for the main work
and **Qwen 4 35B** for the lighter passes. The challenge artifacts never leave the machine, so
the CTF's own data stays private.

Nothing in the repo calls a model over the network at solve time; the reasoning happens here
and the repo holds what it produced. See *How the repo is shaped* above for the conventions
that follow from that.

Already installed: ghidra, radare2, binwalk, gdb, tshark, hashcat, zbarimg, openssl, jq, socat,
netcat, 7z, xxd, strings, file, python3.

Installed here in `.venv`, which is gitignored so a fresh clone rebuilds it (the sandbox can
lose `$HOME/.local` writes, so the venv is in-tree): pwntools and pycryptodome. Activate with
`source .venv/bin/activate`, or call `./.venv/bin/python` directly.

Installed in `~/.local/bin`, which is outside the repo: `exiftool`, `foremost`, `unblob`,
`mtp-sentinel`.

Not installed, add on demand: `steghide`, `checksec`, `volatility`, `john`.

## Decompiling

Use the persistent Ghidra service from the `ghidra-re-api` skill rather than a fresh Ghidra per
binary. It is Ghidra 12.2 through PyGhidra behind a FastAPI server on `127.0.0.1:8899`, with a
durable project so imports, renames, and comments persist.

The sandbox mounts `/run/user/1000` read-only, so the daemon sockets need a writable
runtime directory:

The scripts are not in this repo; they belong to the `ghidra-re-api` skill, which lives in
`~/github-repos/my-dotfiles/skills/ghidra-re-api`. Run them from there, or by absolute path:

```sh
SK=~/github-repos/my-dotfiles/skills/ghidra-re-api
export XDG_RUNTIME_DIR=$PWD/tmp/xdg-runtime
export GHIDRA_PROJECT_DIR=$PWD/ghidra-project GHIDRA_PROJECT_NAME=nc3ctf
$SK/scripts/start_server.sh foreground      # keep as a long-running exec session
$SK/scripts/ghre.py doctor                  # {"status":"ready"}
$SK/scripts/ghre.py import /absolute/path/to/binary
```

The server is not left running between sessions, so `doctor` reports a refused connection until
`start_server.sh` is started again.

Its Python is `.venv-ghidra`. The project directory must not start with a dot, since Ghidra
rejects such paths. For a quick first pass use radare2, `strings`, `binwalk`, or `file` first.

## Layout

```
.env                     session cookie and ids (gitignored)
.env.example             the keys the CLI reads
cmd/                     shared Go tools, one module each: ctf (platform client),
                         probe (HTTP path scanner, builds to bin/pathscan),
                         talk (TLS line client), nissehemmeligt (challenge 52 solver)
bin/                     built binaries (gitignored)
challenges/<name>/raw/       the challenge downloads, plus challenge.json with the raw API JSON
challenges/<name>/human/     the writeup's own files and images. Only three challenges have one
                         (Offensiv julelogistik 2, Santa Claude 2, Strongbox 2.0); the other 45
                         keep writeup.md at the folder root and carry no human/ directory
challenges/<name>/work/      unzipped and carved scratch (gitignored, rebuilt from raw/)
challenges/<name>/tools/     the tooling that challenge needed: go/ is one module per tool,
                         python/ the scripts, and sweeps/ the raw result dumps a writeup cites
challenges/<name>/solver/    a solution that runs against a live instance
tools/cdp-cookies.mjs    cookie reader used to refresh CTF_SESSION
.venv/                   Python packages such as pwntools (gitignored)
```

The files a challenge ships are not committed, only their archives. The writeups expect them
under `work/`, so unpack them there before following a writeup:

```sh
cd challenges/<name> && unzip -o raw/<archive>.zip -d work/
```

Each tool folder under `challenges/*/tools/` is its own Go module, because a Go import path
cannot contain the Danish letters in the challenge folder names. Build one with
`cd challenges/<name>/tools/go/<tool> && go build -o ../../../../bin/<tool> .`.

## Status

The event ran 1 December 2026 10:00 to 15 December 2026 10:00 (Europe/Copenhagen).
[challenges.md](challenges.md) is the live tracker: it holds the CTFd state, each challenge's
original point value, and which challenges are still open, and the refresh line at its top
re-reads them. Each solved challenge has a `writeup.md` under
`challenges/<name>/`, and the folder also carries the archives, the evidence and the tooling
that solve needed.

The daily routine: triage `bin/ctf challenges` by category and value, bulk-download with
`bin/ctf files`, work the cheap wins first, and submit with `bin/ctf submit <id> <flag>` only
when asked.
