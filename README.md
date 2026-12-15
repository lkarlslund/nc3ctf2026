# NC3CTF 2026

Workspace for solving [NC3CTF](https://nc3ctf.dk), NC3's annual Danish Christmas CTF.
The platform is self-hosted CTFd. This repo is the working record: the challenge notes and
writeups, the tools built for them, and a small Go client so challenge work happens locally
instead of in the browser.

**48 of 51 challenges solved, 17 first bloods, 20th of 254 teams.** The event ran 1–15 December
2026. We stopped at 48 on purpose: the three left open were the three rarest solves in the whole
field, and top three was out of reach regardless.

![The final scoreboard: a top-ten score chart above the standings, with Crackerjacks at place 20 on 4,740 points and eleven teams tied at the top on 5,912](images/scoreboard.png)

*The board as it stood on 15 December. Eleven teams sit level at 5,912, which is exactly 1,172
points above us — the same 1,172 the three open challenges are worth together. The chart shows
our score climbing in steps as each flag landed; the plateaus are the hours spent on challenges
that did not fall.*

## 17 first bloods

We were the first team to solve seventeen of the 51 challenges, ahead of 254 others. Ten of them
went between 09:02Z and 09:07Z, three to seven minutes after the open, on challenges as many as
205 teams eventually finished. We also took second on Digital Julepost and third on three OP
REDNOSE challenges.

**[docs/bloods.md](docs/bloods.md)** is the full list, with the timestamps and how many teams
solved each. `./bin/ctf bloods` regenerates it, and `reports/` holds the raw API responses it is
read from, so the claim does not depend on a live session.

| | |
| --- | --- |
| [challenges.md](challenges.md) | The live tracker: every challenge, its flag, its points, and its link to the writeup |
| [docs/bloods.md](docs/bloods.md) | The 17 first bloods, the other podium finishes, and the data behind them |
| [docs/result.md](docs/result.md) | Where we finished, what the three open challenges would have been worth, and why we stopped |
| [docs/event.md](docs/event.md) | The event, the rules that shaped how we played, our account, and the platform |
| [docs/setup.md](docs/setup.md) | Getting the session cookie and building the tools on a new machine |
| [docs/client.md](docs/client.md) | Every `bin/ctf` subcommand, and the platform quirks behind them |
| [docs/loop.md](docs/loop.md) | How a challenge actually gets solved, including the diagram and why it is a spiral |
| [docs/layout.md](docs/layout.md) | The repository's shape and the convention behind each part of it |
| [docs/tools.md](docs/tools.md) | The four programs in `cmd/`, the installed toolchain, and decompiling |
| [docs/flags.md](docs/flags.md) | The flags already held, and the one that can be confused with another's |

## Getting started

```sh
node tools/cdp-cookies.mjs ws://127.0.0.1:9222/devtools/browser nc3ctf.dk   # refresh the session
# put the returned value into .env as CTF_SESSION, with CTF_BASE_URL=https://nc3ctf.dk
go build -o bin/ctf ./cmd/ctf
./bin/ctf whoami
```

The session cookie is gitignored, so a clone holds the work but not the credentials.

## Where things live

```
challenges/<name>/    raw/ the downloads, work/ the unpacked scratch,
                      tools/ what the solve needed, writeup.md the finished account
cmd/                  the four shared Go tools
```

Every tool is Go, standard library only, so a fresh clone builds with no module downloads.
Challenge folders keep Danish letters in their names, which is why each tool under
`challenges/` is its own module. [docs/layout.md](docs/layout.md) covers the rest.

## Two things worth reading first

**[docs/loop.md](docs/loop.md)** is the method: triage before download, check the flags we
already hold, then probe and record every pass. It explains why three challenges sit open with
a notes file and no writeup, and why that is the honest outcome rather than an unfinished one.

**Any `challenges/<name>/notes.md`** is the working record for that challenge, dead ends
included. `Den_gode_gamle_web_server/notes.md` is 6,362 lines of them. The writeups keep only
what mattered; the notes keep what a later pass needs.