# Tools

What the four programs in `cmd/` do, what is installed on the machine, and how decompiling
works here.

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

`ctf` is the platform client, covered in [client.md](client.md).

### pathscan

Walks a wordlist of paths against a target and prints status, Content-Length and Content-Type
for each:

```sh
bin/pathscan -url http://host:port -words tmp/paths.txt -c 16 -show all
```

`-url` takes no trailing slash, `-words` names the list file, `-c` is concurrent requests
(default 16), `-timeout` is seconds per request (default 12), and `-show` takes `all` or a status
prefix to keep, so `-show 200` prints only the 200s. It pins HTTP/1.1 by handing `net/http` an empty
`TLSNextProto` map, because HTTP/2 changes which worker answers a request, and it skips TLS
certificate verification.

### talk

Drives a TLS line protocol, one line at a time:

```sh
bin/talk host 1337 "HELLO" "STATUS"
```

It connects over TLS, sends each argument as a line, and waits for the server to go quiet before
sending the next, then prints the transcript. The wait is the point: these servers answer
asynchronously, so a fixed sleep either truncates the answer or wastes seconds on every line.
Et tungt svar, Julemarked and Receptionissen used it.

## Models

The models run locally on a Quench6K backend: **Qwen 3.8 Flash Next 125B** for the main work
and **Qwen 4 35B** for the lighter passes. The challenge artifacts never leave the machine, so
the CTF's own data stays private.

Nothing in the repo calls a model over the network at solve time; the reasoning happens here
and the repo holds what it produced. See [layout.md](layout.md) for the conventions that follow
from that.

## What is installed

Already installed: ghidra, radare2, binwalk, gdb, tshark, hashcat, zbarimg, openssl, jq, socat,
netcat, 7z, xxd, strings, file, python3.

Installed in `.venv`, which is gitignored so a fresh clone rebuilds it (the sandbox can
lose `$HOME/.local` writes, so the venv is in-tree): pwntools and pycryptodome. Activate with
`source .venv/bin/activate`, or call `./.venv/bin/python` directly.

Installed in `~/.local/bin`, which is outside the repo: `exiftool`, `foremost`, `unblob`,
`mtp-sentinel`.

Not installed, add on demand: `steghide`, `checksec`, `volatility`, `john`.

## Decompiling

Use the persistent Ghidra service from the `ghidra-re-api` skill rather than a fresh Ghidra per
binary. It is Ghidra 12.2 through PyGhidra behind a FastAPI server on `127.0.0.1:8899`, with a
durable project so imports, renames, and comments persist.

The sandbox mounts `/run/user/1000` read-only, so the daemon sockets need a writable runtime
directory, which is why the commands below set `XDG_RUNTIME_DIR` into `tmp/`.

The scripts are not in this repo; they belong to the `ghidra-re-api` skill, which lives in
`~/github-repos/my-dotfiles/skills/ghidra-re-api`. Run them from there, or by absolute path:

```sh
SK=~/github-repos/my-dotfiles/skills/ghidra-re-api
export XDG_RUNTIME_DIR=$PWD/tmp/xdg-runtime        # writable, so the daemon sockets can live here
export GHIDRA_PROJECT_DIR=$PWD/ghidra-project GHIDRA_PROJECT_NAME=nc3ctf
$SK/scripts/start_server.sh foreground      # keep as a long-running exec session
$SK/scripts/ghre.py doctor                  # {"status":"ready"}
$SK/scripts/ghre.py import /absolute/path/to/binary
```

The server is not left running between sessions, so `doctor` reports a refused connection until
`start_server.sh` is started again.

Its Python is `.venv-ghidra`. The project directory must not start with a dot, since Ghidra
rejects such paths. For a quick first pass use radare2, `strings`, `binwalk`, or `file` first.