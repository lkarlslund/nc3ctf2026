# How the repo is shaped

Every convention below exists because of a constraint that showed up during the event.

| What | Why it is this way |
| --- | --- |
| Every tool is Go, standard library only, one module per tool | No module downloads, so a fresh clone builds with `GOPROXY=off`. Danish letters in folder names are why each tool needs its own `go.mod` |
| Raw bytes are archived, then parsed offline | A scrape or a download is expensive to repeat and cheap to keep. `raw/` holds the archives, `work/` the unpacked scratch, and `tools/sweeps/` the result dumps a writeup cites |
| Notes are the working record, writeups the finished account | A long investigation produces dozens of dead ends. `notes.md` keeps them so a later pass does not repeat one; `writeup.md` keeps only what mattered |
| Flags are checked against the notes before any solve | 68 strings are already held, and re-deriving one proves nothing |
| Ghidra runs as a persistent service, not a fresh instance per binary | Imports, renames and comments persist across a session. The `ghidra-re-api` skill in `~/github-repos/my-dotfiles` owns it |
| The path scanner and the TLS line client are shared, not per challenge | Two challenges needing the same tool is the signal to promote it into `cmd/` |

## Layout

```
.env                     session cookie and ids (gitignored)
.env.example             the keys the CLI reads
images/scoreboard.png    the final board: top-ten chart over the standings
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

The same rule applies under `solver/`. Two Go programs in one folder without a `go.mod` of their
own both declare `func main` and the folder fails to build; Den gode gamle web server had exactly
that, so its `dgwsleak.go` and `leakparse.go` now sit in `solver/dgwsleak/` and `solver/leakparse/`
with a module each. Every module in the tree builds: 67 of them, checked with
`go build ./...` in each.

One challenge exists under two folder names on purpose: `Nordpolens æggejagt` holds the
writeup and the artifact, and `Nordpolens_aeggejagt` holds the longer 160-line working record.
The tracker row for challenge 25 says so.