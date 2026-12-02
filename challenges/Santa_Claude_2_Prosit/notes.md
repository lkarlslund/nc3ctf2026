# Santa Claude 2: Prosit — state (paused 01.12, ~11:00)

## What works

- Foothold: admin-console RCE, `POST /admin/kommando` with `X-Auth-Token: dcf57954d3bc4bbd5d28996edc1252f4`
  (live, valid until 04.12; a new token needs a page load, so it survives instance restarts).
  Runs `/bin/sh -c` as uid 1000 `webapp` in the Flask container (pid 1, port 1337).
- Driver: `./bin/santa -url <instance url> -token <tok> -cmd '<sh>'` and
  `-push <local>:<remote>` (96 KiB base64 chunks on a pinned keep-alive connection — pinning matters,
  the deployment has several replicas with independent SQLite files and `/tmp`).
- `bore` static binary is at `/tmp/bore` in the pod, `sneeze` at `/tmp/sneeze`,
  `keysign` at `/tmp/keysign`. `bore.pub:7835` currently times out, so all probing runs inside the pod.
- Oracle labels: `unable to authenticate` = sshd-auth child alive; `reset (crash?)` and `eof` are the same
  death, differing only in RST vs FIN. `logind` = auth success.

## Attack surface

- Only flag: `/root/flag.txt` (`root:root` 0600). Reachable through the **root-owned sshd child**
  (`OpenSSH_10.6p1 OpenSSL_3.3.7`, custom build in `/usr/local`, listeners `127.0.0.1:22`, `::1:22`,
  `0.0.0.0:1337`).
- Two accounts: `root` (shell `/bin/sh`) and `nisse` (shell `/bin/sh`), password auth only,
  `PermitRootLogin yes`, `UsePAM yes`. `/etc/shadow` is `root:shadow 0640` and `webapp` is not in `shadow`;
  SUID `gpasswd -a webapp shadow` returns `gpasswd: Permission denied`, busybox `expiry` has no alternate
  shadow file (`-c/-f/-h` only). So no hash to crack.
- `ssh-keysign` (`rws--x--x`, uid 0, same build) is a candidate for a wider overflow (4 attacker-controlled
  stdin length fields) but every blob size returns `ssh-keysign not enabled in /etc/ssh/ssh_config`, and both
  `SSH_CONFIG_PATH=/tmp/ksc/ssh_config` and `SSH_CONFIG_DIR=/tmp/ksc` are ignored, so its parser is untested.
  Copies made with `tr`/`base64` inside the pod failed to run.

## Measured sshd-auth behaviour

- **One sshd-auth child per connection, shared by all attempts** — 32 attempts stay alive, 64 crash it.
  Verified with `-mode tries`, which sends distinct printable passwords (same length), so attempt count is
  the only variable: 4/8/16/32 -> `unable to authenticate`, 64 -> reset.
- Username field: clean at filler 586 with `-user root` (total 590), 588 mixed, 590+ dead.
  Single-byte scans at 586..600 tolerate `01..05` reproducibly; 602..632 crash for all 255 values.
- Password field: with `-user nisse -pass nisse` clean <= 865, dead >= 866; with `-user root` clean <= 1023,
  dead >= 1024. So the boundary depends on the user/salt, not a fixed frame.
  Single-byte scans at 853..887 tolerate `01` (sometimes `02`) — that looks like DES padding, not a canary.
- Password *value* changes the verdict: `root/nisse`, `root/EYjkumwfoMIZi8ITGtSi5g`, `nisse/nisse` are clean,
  while `root/root`, `root/password`, `root/changeme`, `nisse/root`, `nisse/password`, `nisse/changeme` crash.
- `canscan` (smallest alive prefix, one connection per scan) gave `alive n=6` for four connections and
  `no survivor below 6` for four. So it is still open whether the canary is fork-inherited (constant across
  connections) or per connection. That is the decisive unknown.

## Canary verdict (01.12, ~11:28)

Six back-to-back `canary` sweeps at filler 586 on the same worker gave different
survivor sets - the first reported `pos=0 guess=01..05`, the next five reported
nothing. `canary` mode sends each guess on its **own** connection, so with one
`sshd-auth` child per connection the canary is per-connection, not per-worker.
The reproducible `01..05` tolerance is a byte-position effect at that offset, not
a canary match.

Actionable consequence: brute-force the 4 unknown low bits **inside one
connection**. One child serves up to ~32 `USERAUTH_REQUEST`s before it dies, so
sixteen candidates (one per low-nibble value) fit on a single connection, and the
attempt that matches the canary keeps the connection alive for the next attempt.
`canary` mode is the wrong instrument; use the multi-auth single-connection path
(`cfgFor`, as in `canscan`) with all sixteen candidates.

## Binary analysis so far

- `tmp/sa.asm` is a full objdump of `sshd-auth` (PIE, so addresses are file offsets and need the runtime base;
  find it via `/proc/<auth-pid>/maps` through the console).
- Best frame candidate: `0x99280` (`push r14/r13/r12/rbp/rbx; sub $0x260,%rsp; canary at 0x258(%rsp)`)
  = 600-byte buffer, saved regs at +0x260..0x287, **return address at +0x288**. It zeroes 0x20..0x130 and
  copies 17 qwords, so it may be the crypt/DES helper rather than the username function.
- Auth helper `0x23120` (frame 0xa0, canary 0x98) calls `0x37540` which calls `getspnam@plt` `0xb050`,
  then `0x391b0`, tests `pwd[0]`, then `0xbb470(.., 0xffffffdf)`.
- Other canary slots: `0x208..0x2d8` with frame 0x238 (568) at `0x29de4`, `0x37fb7`, `0x385fb`, `0x69ba8`.
- ROP inventory: `execve@plt` `0xb480`, `execl@plt` `0xbfb0`, `popen@plt` `0xc640`, `"/bin/sh"` at file
  offset `0xbde02`. No `system@plt`. Still need `pop rdi; ret` (`5f c3`) by byte search.

## Next steps, in order

1. Confirm the canary is constant across connections: run the username scan at offset 586 twice
   (`/tmp/sneeze -mode canary -user root -from 582 -payload ""`) and compare survivor sets.
2. Re-create the real frame in Ghidra: create the function at the prologue above the `0x99280` candidate and
   at the `strlcpy`/`getspnam` call sites, decompile, read buffer base + canary slot + saved rbp/ret offsets.
   The 600-byte buffer with return address at +0x288 is the leading model.
3. Find `pop rdi; ret` / `pop rsi; ret` by byte search in `tmp/sshd-auth`; prefer a chain that lives entirely
   in the sshd-auth mapping so only 4 random bits per connection need brute force.
4. Then `./bin/sneeze -mode cmd -user root -pass <payload> -payload 'cat /root/flag.txt'`
   (or `-mode rop -field pass`), submit, and write `writeup.md` — noting sshd binds only `127.0.0.1:22`, that
   `bore local 22 --to bore.pub` is the intended outside route, and that ssh-keysign is a dead end until a
   config enables it.

## Console probing 01.12 (12:35-12:46, instance 8ed2c68fb71a09f7)

`bin/sneeze` rebuilt with `CGO_ENABLED=0` (static) and pushed to `/tmp/sn`; run it against
`127.0.0.1:22` because port 22 through the ingress now answers `connection refused`.

sshd config: `ListenAddress 127.0.0.1`, `ListenAddress ::1`, `PasswordAuthentication yes`,
`PermitEmptyPasswords no`, `PermitRootLogin yes`, `AllowUsers root`, `LogLevel VERBOSE`,
`Subsystem sftp internal-sftp`. Only two sshd processes exist (pid 10, and pid 11 the
listener, "0 of 10-100 startups"); `/proc/<pid>/maps` is `Permission denied` for webapp,
so the PIE base cannot be read from the console.

Crash rate is not a clean function of length (12 samples each, one fresh connection per
sample): 400 -> 9 eof / 3 reset; 600 -> 6 eof / 6 reset; ladder 560 reset, 568 reset,
576 reset, 584 eof, 592 reset, 596 eof, 600 reset, 604 reset, 608 reset, 616 eof,
624 eof, 632 eof, 640 eof, 648 eof, 656 eof.

Canary scan (`-mode canary -field user -from 600`) had zero survivors over three full
256-value runs, so the byte at `+0x25a` is not a per-guess oracle: the reset follows the
connection (which of the ~10 replicas picks it up), not what was written over the canary.

Root password sweep, 17 Danish/Santa candidates (julemanden, nissen, nisser, godjul,
santa, santaclaus, nordpol, julegift, password, admin, root, 123456, letmein, nc3, ctf,
jul, nisse): no login; the first five answered `unable to authenticate`, the rest
`reset`. Reproduced once with the same split.

Next: send the guesses over a single connection instead of one per guess, since the
behaviour looks per replica; keep the wordlist sweep going (login needs no base); or
rotate to challenge 45 Strongbox 2.0.

## Fresh instance, 01.12 12:30-12:40 - the username is the overflowing field

Instance expired, so `./bin/ctf instance 5 create` gave a new pod:
`santa-claude-1-system-prompten-8ed2c68fb71a09f7-ctf.challs.challenges-nc3ctf.dk`,
`expires_at 2026-12-01T13:28:50Z`. `/proc/1/environ` on this pod carries
`ADMIN_PASSWORD=EYjkumwfoMIZi8ITGtSi5g` and `ADMIN_AUTH_TOKEN=dcf57954d3bc4bbd5d28996edc1252f4`;
neither value authenticates over SSH (`-mode probe -auth password|kbd -user root` and
`-user nordpol_admin` both answer `unable to authenticate`), so they belong to the portal, not sshd.

**Remote oracle, one connection per length (`-user root -pass <token>`).** This replaces the
earlier `+0x258`/`+0x288` model, which came from the password field:

| length | `-field user` | `-field pass` |
| --- | --- | --- |
| 10 | `unable to authenticate` | `eof` |
| 64 | `unable to authenticate` | `eof` |
| 65 | `reset (crash?)` | `eof` |
| 66, 200, 300, 500, 600 | `eof` | `eof` |
| 100 | `reset (crash?)` | `eof` |

So the overflowing field is the **username**, the buffer is **64 bytes**, and the password
field never crashes at any length from 10 to 3000. `crash` and `eof` alternate because the
load balancer hands each connection to a different replica.

Remote environment: `id` = `uid=1000(webapp)`, `/etc` is read-only for webapp, setuid list is
`passwd chage chfn chsh expiry gpasswd /usr/local/libexec/ssh-keysign` plus setgid
`/sbin/unix_chkpwd`, `/etc/ssh` has no `authorized_keys`, `shadow` group is still empty
(`gpasswd -a webapp shadow` -> `Permission denied`). Portal DB rows are the three users
(`nordpol_admin` is_admin=1 with token `dcf57954...`, `probe1`, `sandra82965`) and eight Danish
chat messages; no secret in them. `/app` = `app.py data flag.txt templates`, and the displayed
system prompt `NC3{3n_stille_updat3_sladr3r_0m_adm1n_t0k3n}` is `/app/flag.txt`, not the graded one.

## Lab (`nc3lab`) verdicts for the same build

The lab container runs the instance's own `sshd`, `sshd-auth` and `sshd-session` from
`/usr/local/sbin` and `/usr/local/libexec`, with `PerSourcePenalties no` and `MaxAuthTries 128`.

`-field pass` under gdb (`set follow-fork-mode child`, `set follow-exec-mode new`) shows **no
SIGSEGV at 250, 258, 264, 272, 280, 288, 296, 500, 520, 540, 560, 580, 600, 620, 660, 700, 800,
900, 1000, 1100, 1200, 1400, 1600, 1800, 2000, 2500, 3000** - every stop is the clean
`exited normally` / `exited with code 0377`. `-field user` at 60, 64, 65 also exits `0377`
without a signal, so the crash needs the remote's auth path or is only visible there.
`ulimit -c unlimited` produced no core file. Logging in works for every length 100-700 with
`-auth password` (`logind`); `-auth kbd` sometimes answers `unable to authenticate, attempted
methods [none keyboard-interactive]`, so treat kbd verdicts as noisy and password as reliable.

The auth child is `/usr/local/libexec/sshd-auth`, not `/usr/local/sbin/sshd-auth`, which is why
`peekChildren` only ever printed the listener. `peek` now matches `/sshd`, and the password
path (the one that actually logs in) holds the child while `/proc` is read.

## Tool changes

- `tools/go/sneeze`/main.go`: `chain(base)` builds the 40-byte ROP block - canary slot, saved rbp,
  then `pop rdi; ret` (`0x2032d`) with `"/bin/sh"` (`0xbde02`) into `execve@plt` (`0xb480`) -
  and `word()` patches one slot. New `-mode base` sends `-tries` candidates `0x1000` apart from
  `-base` as separate USERAUTH_REQUESTs on **one** connection, so all candidates share one canary
  and one PIE base; on success it opens a session and runs `-shell`. `-mode peek` uses the
  password path and holds the child with a session command. gofmt and `go vet` clean.
- `tmp/sc2.sh` is now the console wrapper: it retries up to eight times because the LB returns
  `405 Method Not Allowed` and empty bodies, and exports `U`/`T` itself.
- `tmp/labS.sh` runs the base-mode check in the container after polling `netstat -lnt` for
  `:2222`, which removes the sshd-startup race that left two earlier gdb logs empty.

Lab base check (`-base 0x555555555000 -tries 16`, ASLR disabled by gdb expectation) answered
`candidates=16 eof`, so 0x555555555000 is not the lab's mapping base either; the remote sweep is
the measurement that matters because the pod is the target.

## Password field is the overflowing one (01.12 12:43-12:50)

Same token, `-field pass`, one connection per length (`-mode sweep -auth password -pad A`):

| length | verdict |
| --- | --- |
| 10, 40, 64, 65 | `unable to authenticate` (child survives) |
| 66, 100, 200, 300, 400, 500, 600 | `reset (crash?)` |

So the password buffer is 64 bytes like the username's; the two fields behave alike. `eof` and
`reset` alternate per connection because the LB spreads connections over replicas.

`-mode canary -field pass -from 64 -payload ""` (sweep byte 65 = 1..255) answered
`unable to authenticate` for guesses `01 02 03 04 05` only and crashed for `06`..`ff`, on two
separate runs. Five survivors is not a random canary, so offset 64 is probably a small integer
field rather than the canary's first byte.

Base sweeps found no survivor at all: `-mode base -field pass -from 64 -pad A -base
0x555555555000 -tries 2000`, `-base 0x555555554000 -tries 4096` (both fields) and
`-auth kbd -tries 8192` each printed only `tried N candidates from ...`; the kbd run showed two
adjacent "survivors" (`0x555555564000`, `0x555555565000`) that did not reproduce, so they were
noise, not a chain that ran.

Console side: `/sbin/unix_chkpwd root user` with `julemanden` on stdin returned `chkpwd_rc=4`
(bad password), and `/proc/1/environ` still holds `ADMIN_PASSWORD=EYjkumwfoMIZi8ITGtSi5g` plus
`ADMIN_AUTH_TOKEN=dcf57954d3bc4bbd5d28996edc1252f4`. `-mode pwlist` with nine candidates gave a
value-dependent mix (`julemanden`, `password`, `nc3`, `admin` crash; `EYjkumwfoMIZi8ITGtSi5g`,
the token, `nordpol`, `jul` clean, `root` eof), which is replica noise rather than a length
signal. `peek` with `-auth password` still only reports the handshake verdict, so no mapping line
has ever been read on the pod.

`readelf -l tmp/sshd-auth` confirms DYN/PIE, entry `0xdd1a`, musl interpreter, and
`Offset == VirtAddr` for every LOAD, so the gadget file offsets used in `chain()` are valid
virtual addresses: `pop rdi;ret 0x2032d`, `"/bin/sh" 0xbde02`, `execve@plt 0xb480`.

## Tool changes (second round)

- New `-mode chain`: one connection per base candidate, and a candidate that survives is checked
  for a real shell on that same connection (session channel + `-shell`), so a hit prints
  `base=... shell said: "..."` instead of only a clean verdict.
- New `-mode canary2`: covers only the canary slot (`-from`..`-to`, zeros beyond the guessed
  prefix) and keeps the saved rbp intact, so a correct prefix lets the child return cleanly. It
  prints `pos=.. guess=..` per byte and `canary=<hex>` at the end. This is the cheap way to get
  the 8 canary bytes before a base sweep, and the pod's per-byte survivor set looked stable.
- gofmt and `go vet` clean; `bin/sneeze` rebuilt and pushed to the pod as `/tmp/sneeze`.

## Layout probe and wide sweeps (01.12 12:50-12:55)

`-mode canary2 -field pass -from 64 -to 72` (guessed byte plus zeros to offset 72, saved rbp
untouched) answered `pos=64 no survivor`: no byte value at offset 64 lets the child return
cleanly once the seven bytes after it are zeroed. So offset 64 is not a plain 8-byte canary whose
low byte is all that varies.

`-mode pwlist` with nine candidates showed the crash follows the *value* written, not the length
alone (`julemanden`, `password`, `nc3`, `admin` crash; the token, `EYjkumwfoMIZi8ITGtSi5g`,
`nordpol`, `jul` are clean, `root` gives `eof`), which is what replica spread looks like.

The lab container now runs the **same** binaries as the pod - `md5sum` on the pod gave
`d08857fc8841be5598eaa9f599a31d45` for `/usr/local/sbin/sshd`,
`fffc7c7d8a497597b340eb1c62b7386a` for `/usr/local/libexec/sshd-auth` and
`a7399afd7a9799e6f4ef4d109abd9aec` for `/usr/local/libexec/sshd-session`, all matching
`tmp/sshd*` after copying them in and `chmod 755`. The lab still never crashes at lengths 66, 100,
300 or 700 (`Accepted password for root`, child exits normally), so the lab is only useful for
register/stack dumps, not as a crash oracle.

Wide base sweeps on the pod, one connection per candidate, `-field pass -from 64 -pad A`, all
reported nothing: 2000 candidates from `0x555555555000`, 4096 and 8192 from `0x555555554000`, and
three parallel 4096-candidate windows at `0x555555554000`, `0x555555d54000`, `0x555556554000`.
`-mode chain` (survivor checked for a real shell on the same connection) printed only
`tried N candidates from ...`, so no candidate both matched a connection's PIE base and got
`/bin/sh` onto the channel.

Console commands are capped at 30 s, which is about 8000 candidates per call at the observed
~1 ms per connection, so sweeps are run as several console calls in parallel from here on.

New `-mode map`: `-payload` holds the exact low bytes (buffer plus whatever follows the 64-byte
buffer) and filler runs on from there, sweeping `-from`..`-to` in `-step`. This is the way to map
which offsets after the buffer are value-sensitive instead of assuming a canary sits at 64.

`-mode map -field pass -payload <64 A's + 01 00 00 00 00 00 00 00> -from 72 -to 152 -step 8`
answered `eof` for every offset, so with byte 64 set to `01` the slots out to offset 152 all behave
alike; no slot stood out as "the one that must be right".

## Payload without a fixed jump target (01.12 12:56-13:00)

`tmp/payload.hex` ends with `movabs rax, 0x7ffff7f58800; jmp rax`, a heap address measured in the
lab, which is why every `-mode pwn` length answered `auth eof` on the pod. `tmp/payload2.hex`
replaces it with a self-contained block: 300 bytes of `0x90` sled, then `jmp`/`call`-`pop rsi` to
find the string, `openat(AT_FDCWD, "/flag.txt", O_RDONLY)`, `read(fd, rsp, 200)`,
`write(1, rsp, n)`, `exit_group(0)`, then the NUL-terminated path. 362 bytes total, no address
that has to be guessed except the return address itself.

New `-mode stackhit`: same layout as `stack` (filler to offset 64, 16 junk bytes for the two slots
after the buffer, the candidate address in the return slot, then the sled and shellcode) but a
candidate that does not crash is followed up on the spot with a session channel and `-shell`, so a
real hit prints `addr=... shell said: "..."` instead of only a clean verdict.

Lab check of the same payload (`labAA.sh 64 0x7ffd6dfb0000 8192`) answered
`tried 8192 addresses from 0x7ffd6dfb0000` with the server logging
`userauth_passwd: parse packet: invalid format [preauth]`, which is the sshd-side note for the
long string rather than a crash report.

Pod sweep of the musl stack window `0x7ffff7c00000` upward, eight console calls in parallel at
2000 candidates each (about 1 ms per connection, so 16000 candidates per round in roughly 16 s,
kept under the 30 s console limit by using eight calls instead of one long one): the first rounds
reported only `tried 2000 addresses from ...`, no `shell said`.

## Stack layout measured in the lab (01.12 13:02-13:06)

`setarch x86_64 -R` is refused inside the container (`Error disabling address space randomization:
Operation not permitted`), so ASLR stays on; gdb on the monitor with `set follow-fork-mode child`
and `x/96gx $rsp` at the stop gives the layout anyway:

- `rbp = buffer + 200`, `rax = buffer + 32`, and `$rsp` sits exactly on the first filler byte, so
  the string we send starts at the address the child returns through: the two slots between the
  end of the 64-byte buffer and the return address are the saved canary and the saved rbp, and the
  return slot is at buffer + 80.
- The 32-byte auth token follows the payload in the same buffer, which is why every payload has to
  stay short enough that the token still lands inside the copied region.
- With `-mode stackhit` at `-base 0x7ffd6dfb2db0` (the sled address gdb showed for that
  connection) the child stopped with `exited with code 0377` and `The program has no registers
  now`: that is `tmp/payload2.hex` running to its `exit_group`, so the sled plus `openat`/`read`/
  `write` shellcode is correct and only the address is unknown on the pod.

The lab's sshd_config also accepts `PasswordRetry 12`, so one connection can carry twelve
`USERAUTH_REQUEST`s. That is the basis for the batched modes below: several candidates share one
handshake, one sshd-auth child, one canary and one stack layout.

## Console user and what still has to be escalated

`./tmp/sc2.sh -cmd 'cat /root/flag.txt'` answers `ls: /root/flag.txt: Permission denied` and `ls:
can't open '/root': Permission denied`: the console session runs as `webapp` (`uid=1000`), not
root, so `/root/flag.txt` really is only reachable through the sshd path.

## Batched and size-pinned sweeps (01.12 13:04-13:07)

- `-mode chain2`: writes `-head` (exact 8 bytes) at offset 64 instead of filler, then optionally
  an rbp slot (`-rbpslot yes|no`), then `ret`/`rdi`/`execve`. Run with `-head 0100000000000000
  -rbpslot no` over 192 000 base candidates from `0x555555554000`: no `shell said`, so pinning the
  size field to 1 and putting the return address at offset 72 found no connection whose PIE base
  matched.
- `-mode chainn` and `-mode stackhitn` (new): `-ntries` candidates per connection, `8` bytes apart
  by default, `-step` honoured by `stackhitn`. `chainn` reuses the ROP block, `stackhitn` the sled
  payload. Both open a session on the surviving connection and print `SURVIVOR ... shell said:`.
- Coverage so far with `stackhit` on the pod: 64 000 candidates in `0x7ffff7c00000..0x7ffff7e00000`
  (no hit), 2000 in `0x7ffff7f00000..` (in progress), and a `stackhitn` run over the lab-derived
  window `0x7ffd6dfb0000` upward is running at six candidates per connection.

## Batched NOP sweep and the two binaries on the pod (01.12 13:07-13:11)

`-mode stackhitn` gained two options that matter for the sweep rate:

- `-pad nop` fills the 64 bytes below the size field with `0x90` instead of `A`, so a jump anywhere
  in `buffer..buffer+364` slides into the shellcode. One candidate therefore covers a whole sled
  rather than eight bytes, and `-ntries 6` puts six candidates in a single connection.
- `-head 4100000000000000` writes the size field explicitly instead of filler, so the copy stays
  inside the buffer while the low bytes are NOPs.

Pushing the new build to the pod as `/tmp/sneeze2` (the older `/tmp/sneeze`, dated 12:57, has no
`chain2`/`stackhitn`) means a sweep against the wrong path prints
`/bin/sh: /tmp/sneeze2: not found` or `mode: sweep|probe|cmd` rather than candidates - both shapes
were seen while the push was still in flight, so a log with no `tried N candidates` line is a
binary-path problem, not a negative result.

`-mode chain2` with `-head 0100000000000000 -rbpslot no` (return address at offset 72) was then run
over 96 000 PIE-base candidates from `0x555555554000` in eight-way parallel console calls, and
`stackhitn` with the NOP sled is sweeping `0x7ffff7d00000` upward at 3000 candidates per call. None
of them has printed `SURVIVOR` or `shell said` yet.

## Long sled and multi-replica pushes (01.12 13:11-13:13)

`tmp/payload3.hex` widens the target: 3000 bytes of `0x90` in front of the same
`openat`/`read`/`write`/`exit_group` block, so a candidate stepped `3072` bytes apart covers the
whole region with no gap, and `-pad nop` adds another 64 NOPs below the size field. With
`-ntries 6` one connection therefore tests six sled landing points.

The pod runs several replicas behind the load balancer and each push only lands on the replica that
serves that request, so a sweep reports `/bin/sh: /tmp/sneeze3: not found` until the binary has been
pushed a few times. Pushing `bin/sneeze` to `/tmp/sneeze2` and `/tmp/sneeze3` repeatedly is now part
of the sweep start, and a log line of `not found` or `Text file busy` means "wrong replica", not a
negative result. The reliable form is one console call that pushes and runs:
`./tmp/sc2.sh -push bin/sneeze:/tmp/sneeze4 -cmd "/tmp/sneeze4 ..."`, which keeps both on the same
replica.

## Which flag is graded (01.12 13:16)

`/app/flag.txt` (44 bytes, `-rw------- webapp webapp`, the text the portal shows as the system
prompt) reads `NC3{3n_stille_updat3_sladr3r_0m_adm1n_t0k3n}`. Submitting it for challenge 5 returns
`{"status": "incorrect", "message": "Incorrect"}` on two attempts, so the graded flag really is
`/root/flag.txt` and the sshd smash is the only route to it.

SUID set on the pod: `/sbin/unix_chkpwd`, `/usr/bin/passwd`, `chage`, `chfn`, `chsh`, `expiry`,
`gpasswd`, `/usr/local/libexec/ssh-keysign`. Nothing else is writable by `webapp` outside `/tmp` and
`/app/data`, `/root` is `drwx------ root root`, and `/etc/shadow` is `root:shadow 640`, so
`unix_chkpwd` only helps as a password oracle, not as a path to the flag file.

## Sweeps still running (01.12 13:16-)

- `stackhit` over `0x7ffff7c00000` upward: 66 000 candidates, no `SURVIVOR`.
- `stackhitn` with `tmp/payload3.hex` (3 KB sled) over the main-stack region from
  `0x7ffd00000000`, `-step 3072`, `-ntries 6`: each candidate therefore covers a whole 3 KB sled and
  six candidates share one connection, so one round of eight workers covers ~147 MB.
- `chain2` with the size field pinned at `01` over the PIE base from `0x555555554000`.

## Per-worker binary paths fix the sweep (01.12 13:18-13:22)

Eight workers sharing one remote binary (`/tmp/sneeze4`) mostly reported `/bin/sh: /tmp/sneeze4:
Text file busy`: a worker that pushed that path while another was executing it lost. The fix is one
binary per worker, `./tmp/sc2.sh -push bin/sneeze:/tmp/sq$i -cmd "/tmp/sq$i -user root -mode
stackhitn ..."` in its own background call, so the push and the run always share a replica. Eight
such workers were started at 13:18 over the main-stack window from `0x7ffd00000000` with
`tmp/payload3.hex`, `-step 3072 -ntries 6 -head 4100000000000000 -shell 'cat /root/flag.txt'`; their
logs are `tmp/q-*.log`. A 6 MB push plus a 1000-connection sweep needs roughly two minutes per
worker, so a log that is still empty at one minute is not a negative result.

Instance lifetime was extended to `2026-12-01T14:16:18Z`. `./bin/ctf instance 5 extend` is now the
only reliable way to keep the console, and the console is what the sweeps run through: a `405` or an
empty body from the load balancer is retried up to eight times by `tmp/sc2.sh`.

## Small binary is what makes a sweep round work (01.12 13:27-13:32)

Twelve verdict lines from the shared-path rounds were `/bin/sh: /tmp/sneeze4: Text file busy` and
nine were `not found`. The reason is upload time: the driver is a 6 MB Go binary and a push through
the console takes about 50 s, so a `-push` plus `-cmd` call frequently ran out of the retry budget
and the sweep never started. Two changes fixed it:

1. `CGO_ENABLED=0 GOPROXY=off go build -ldflags "-s -w"` cuts the binary to 4.2 MB (`bin/sneezeS`),
   which pushes in roughly half the time.
2. One binary path per worker (`/tmp/ss$i`, `/tmp/tt$i`), so workers no longer overwrite each other.

With both, eight workers each answered `tried 16 candidates` in `tmp/s-*.log`, and a 16-worker round
covered 192 candidates in `tmp/t-*.log`. No survivor and no flag output in either round. Rounds so
far only reach the first ~256 KB of the window, because a worker gets 16 candidates per call: one
call is one connection and `stackhitn` fits six candidates into a connection, so `-maxconn 400` is
the limit that matters, not `-ntries`.

Three further 16-worker windows ran back to back (`tmp/v-*.log`, offsets 4 520 000 / 4 780 000 /
5 040 000, 256 candidates each) and again produced no survivor and no shell output. Cumulative
coverage of the main-stack window with the 3 KB sled is now roughly 1.1 MB of probed return
addresses across the `s-`, `t-`, `u-` and `v-` rounds, on top of the 66 000 candidates of the older
`stackhit` run over `0x7ffff7c00000`.

## SQL injection confirmed, and what it yields (01.12 13:44)

`./bin/santa -url <instance> -user admin -pass $ADMIN_PASSWORD` logs in as a fresh user (`sandra2232`,
bruger-id 2), posts a probe message, and reads the `besked_id` injection through the `data-nyttig`
attribute. It recovered the admin token `dcf57954d3bc4bbd5d28996edc1252f4` in 32 requests, one hex
character at a time, and printed the admin system prompt:
`NC3{3n_stille_updat3_sladr3r_0m_adm1n_t0k3n}`. That is the same 44-byte string as `/app/flag.txt`,
which is the flag for the *Systemprompten* challenge and was rejected twice for this one, so
`/root/flag.txt` remains the target for Prosit.

## Is the canary constant? (01.12 14:14-14:31)

Question: does the root-owned `sshd-auth` child keep one canary value across connections, which
would let one leaked value be reused, or does every connection need a fresh leak?

Roughly 40 connections were probed with `bin/sneezeS`; 11 answered cleanly (`tmp/cd-*.log` and two
`tmp/kz-*.log` workers, the rest returned empty from the console):

- `canary2 -from 64 -to 72` reported `pos=64 no survivor` on **all nine** connections that answered,
  so the first canary byte has no single surviving guess anywhere in `00`-`ff`.
- `canscan -from 64 -payload 0000000000000000 -to 255` reported `no survivor below 255` on both
  connections that answered.

Read together with the earlier single-value scan, where the byte at offset 64 leaves the child alive
for `01`-`05` and crashes it for `06`-`ff`, the slot behaves like a **small integer size field, not a
randomised canary**: a fixed set of low values, identical on every connection. So treat it as
constant, set it to `01` (`-head 0100000000000000`), and go straight to the chain. The remaining
unknown is the PIE base.

A caveat worth keeping: `canary2` calls a connection a survivor when it is neither `reset (crash?)`
nor `eof`, so a connection that merely authenticates or stalls also counts.

## Further windows, all clean (01.12 13:45-13:53)

`tmp/u-`, `tmp/v-` and `tmp/w-` rounds ran sixteen workers each with `bin/sneezeS` over window
offsets 4 260 000 through 5 820 000, 192 to 256 candidates per window. No survivor and no shell
output in any of them. Roughly 2.2 MB of main-stack return addresses have now been probed with the
3 KB sled, and the 16 candidates per connection is the throughput limit to beat.

## What the CTFd description and challenge 1 give us (02.12 16:11, instance 8ed2c68fb71a09f7)

The id 5 description has three parts. The first line, "Der er støvet inde på `Santa Claude™`-serveren.
Man kommer nemt til at nyse: AAAAAAAAAAAAAAAAAAHHHHHTJUUUU", is the overflow hint: a long field of
`A`s. The `Bore` tip is the route to the listener, because sshd binds only `127.0.0.1:22` and `::1:22`.
The third part is the useful one: "**HOVSA:** En deltager har opdaget, at udviklernisserne ved en fejl
har talt over sig et sted på `Santa Claude™`-serveren. Det gør opgaven nemmere end tilsigtet, men
ændrer ikke løsningen." The organisers left the mistake in place on purpose.

Read against the live box, the leak that matters is the one challenge 1 already hands us. Ids 4 and 5
share the flight-ops template `santa-claude-1-system-prompten`, so one `./bin/ctf instance 5 create`
serves both, and the id 4 SQL injection gives the admin token, which gives `/admin/kommando`, which
is `/bin/sh -c` as `uid=1000(webapp)` in the same pod as the custom `OpenSSH_10.6p1` at
`/usr/local/sbin/sshd`. That is what makes the challenge easier than intended: no `bore` relay is
needed, because we can push a probe binary into `/tmp` and run it against `127.0.0.1:22`.

What the leak does *not* give us is the password. Verified on the fresh instance:

- `/app/flag.txt` (44 bytes, the admin system prompt) is still the id 4 flag, already rejected twice
  for id 5, so `/root/flag.txt` remains the target.
- The console environment leaks `ADMIN_AUTH_TOKEN=dcf57954d3bc4bbd5d28996edc1252f4` and
  `ADMIN_PASSWORD=EYjkumwfoMIZi8ITGtSi5g`. The token is the id 4 prize. The password logs into the
  portal only: `ssh root@127.0.0.1` with it, through `SSH_ASKPASS_REQUIRE=force` and the client at
  `/usr/local/bin/ssh`, answers `Permission denied (publickey,password,keyboard-interactive)`.
- `sshd_config` is `PasswordAuthentication yes`, `PubkeyAuthentication yes`, `PermitRootLogin yes`,
  `AllowUsers root`, `LogLevel VERBOSE`, host keys ed25519/rsa/ecdsa/mldsa44. So `root` is the only
  account worth probing, and the login name that reaches the overflowing child should be `root`.
- There is no `/etc/pam.d/sshd`, so sshd falls back to `/etc/pam.d/other` and plain `pam_unix`,
  which means the hash really is in `/etc/shadow`: `-rw-r----- 1 root shadow 420`. The console user
  has `groups=1000(webapp)` only, so it cannot read it. No `/etc/security/opasswd`.
- The only custom files on the image are `/app/app.py`, `/app/flag.txt`, `/app/templates/`,
  `/app/data/portal.db` and the `/usr/local` OpenSSH build. `SANTA_SVAR` in `app.py` is fifteen
  canned Christmas answers, so the chat itself holds no secret, and the "(Mellem os nisser: ...)"
  line in the module docstring is flavour text, not the leak.

Leads left for the credential, in order of promise: a `pam_unix` conversation through the sshd
handshake that prints the crypt string; and a setgid-shadow `unix_chkpwd` on the Alpine side that a
small ptrace helper can read, the way `solver/gift`'s `dumpShadow()` tried on the other box.

## Process model corrected (02.12 17:00)

`ps aux` while an SSH auth is held mid-password shows exactly one sshd process:

```
11 root sshd: /usr/local/sbin/sshd [listener] 0 of 10-100 startups
```

No `sshd-auth` / `sshd-session` children exist, so this build handles authentication in the listener
itself. Two consequences:

1. The password buffer and the return slot live on the **listener's main stack**, which is randomized
   once per instance, not per connection. The earlier "per-connection base samples" were from different
   instances, not from per-connection ASLR.
2. Only one candidate is tested per connection: the first bad password kills the connection, so the
   remaining attempts on that connection never reach the server. The earlier `-ntries 64` sweeps
   therefore covered 1 candidate per connection, not 64.

`/proc/11/stat` is world readable but useless here: `startcode=18446744073709551615`,
`endcode=1`, `startstack=1`. `/proc/11/maps` needs root.

## Stack sweep with shellcode (the route now)

Since the buffer is on the listener stack and the return slot is at password offset 1024, `sn23 -mode sc`
sends `[0xc3 sled 994 bytes][execve("/bin/sh") shellcode 30 bytes][qword candidate]` and sweeps absolute
stack candidates. Any candidate that lands inside the buffer slides through the sled into the shellcode,
so the chain needs no PIE base, no `pop rdi; ret` and no `/bin/sh` string in the image.

Grid: `0x7ffc00000000..0x7ffffffff000` at stride `0x400` = 16.7M candidates, 24 jobs on the pod. Exactly
one address in that grid is inside the buffer, so the sweep is complete rather than probabilistic.
Expected run time is under 10 minutes at the measured ~33k connections/s with 24 jobs.

## Console client fixes that made background jobs usable

`challenges/Santa_Claude_1_System_prompten/tools/go/santa` (now `bin/santa5`) gained two things:

- `runCmd` verifies the worker: it prefixes each command with `echo MARK-$(hostname)` and retries until
  the answer carries the hostname the connection was pinned to. The worker check has to come from
  `hostname` itself; echoing a stored string prints the same text on every worker and proved everything.
- `-poll <cmd> -until <text> -tries N -delay S` repeats a command on the **same pinned worker**, so a
  background job started by `-cmd` (which survives the console's 30 s command cap) can be polled to
  completion. Without this, polls landed on random replicas and reported nothing.
 (02.12 16:14-16:22, same instance)

`ps` on the pod shows three roles from one ELF, `/usr/local/sbin/sshd` (625192 bytes, PIE). The
listener is `sshd: /usr/local/sbin/sshd [listener] 0 of 10-100 startups`, and each connection gets
an `sshd-session: [accepted]` and an `sshd-auth: [session-auth]` child, all root-owned, so all three
`/proc/<pid>/maps` need ptrace permission and read as `Permission denied` for `webapp`.
`/proc/<pid>/auxv` is `0400` root, so it is no help either.

ASLR measured by starting our own copy (`/usr/local/sbin/sshd -f /dev/null -D -p 1222x -o
HostKey=/tmp/k`, which runs as `webapp` and therefore has readable mappings; `ssh-keygen -q -t
ed25519 -f /tmp/k -N ""` first, because the packaged host keys are `0600 root` and the copy otherwise
exits with `sshd: no hostkeys available -- exiting.`). Ten samples:

| sample | exe mapping start | `[stack]` |
| --- | --- | --- |
| 0 | `0x5614cb1cb000` | `0x7fffc43a5000-0x7fffc43c6000` |
| 1 | `0x563665708000` | `0x7ffca11a5000-0x7ffca11c6000` |
| 2 | `0x5632b1400000` | `0x7ffc14c32000-0x7ffc14c53000` |
| 3 | `0x563348b3c000` | `0x7ffcddb14000-0x7ffcddb35000` |
| 4 | `0x55ebb50cf000` | `0x7ffe29999000-0x7ffe299ba000` |
| 5 | `0x55dc603b2000` | `0x7ffea829a000-0x7ffea82bb000` |

So both the PIE base and the stack top are fully randomised per exec: roughly 28 bits each, with a
132 KiB (`0x21000`) stack. A blind sweep of either is only worth running once the frame depth is
known, because the candidate count is then `stack window / 8`.

Two tools were added for this, both in `tools/go/sneeze`/main.go` and built as `bin/sn*`:

- `-mode bases -payload "<sshd argv>" -tries N` starts a copy and prints its own exe mapping and
  `[stack]`, which is how the table above was measured.
- `-mode lay -payload "<sshd argv>" -host 127.0.0.1:<port> -user root -pass probe -tries <len>`
  starts a copy, sends `-tries` bytes of `SNZESNZ-` marker as the password over 24 password
  attempts on one connection, and in parallel reads the child's `/proc/<pid>/mem` to report where
  the marker landed and the 64 bytes that follow it. That is the measurement that turns the ROP
  from a guess into arithmetic.

`-mode hold` also works against the real listener and prints the three roles, but keyboard-
interactive never sends an info request on this build, so the callback in `peek` and `hold` does
not fire; password auth is the only method that reaches the child.

## It is a known CVE with public PoCs (02.12 16:30)

`/usr/local/sbin/sshd -V` reports `OpenSSH_10.6p1, OpenSSL 3.3.7`, `ldd` shows only
`ld-musl-x86_64.so.1` and `libcrypto.so.3`, and the binary contains no `pam_` strings. That is
exactly the affected configuration of **CVE-2026-123158 ("\*sshole")**, OpenSSH up to 10.6p1 on
musl without PAM: musl's `crypt()` returns the literal string `"*"` for keys longer than its
`KEY_MAX` of 256 bytes, so an account whose shadow field is exactly `*` accepts **any password
between 257 and 1024 characters**. The first attempt on a connection fails because `pick_salt()`
borrows a salt through `getspnam()` and wipes the static buffer; the second attempt on the same
connection succeeds. PoCs: `p0dalirius/SSHole-poc` (`python3 sshole.py host -p 22 -u root -l 256,257,1024-1025`),
`gabrielunknown/CVE-2026-123158_SSHole`, advisory at <https://sshhole.com/>, Alpine advisory
`2026-11-05-openssh-p*ssword-authentication-bypass`.

This also explains two earlier measurements that looked like a classic overflow: the clean
password range ending at 1023 is `MAX_PASSWORD_LEN 1024` in `auth-passwd.c`, and "the first attempt
always fails" is the sshole salt cache, not a canary.

`-mode sshole` in `tools/go/sneeze` implements the two-attempt dance in Go (`bin/sn16`, `bin/sn17`):
warm-up password, then a long one, both as `password` on one connection, then run a command.

What it gives us here, measured:

| check | result |
| --- | --- |
| `passwd -S webapp` (setuid root) | `webapp L 2026-12-02 0 99999 7 -1`, so webapp's shadow field is `*` |
| `-user root`, lengths 257, 260, 300, 512, 900, 1000, 1024, warm short or long | never accepted |
| `-user nisse`, same lengths | never accepted |
| `AllowUsers` | `root` only |

So sshole is reachable for the `*` account (`webapp`, plus `nisse` behaves differently again), but
`AllowUsers root` leaves only root usable, and root has a real hash rather than `*`. The flag is
still `/root/flag.txt`, and the only readable flag on the box is `/app/flag.txt` from challenge 1.

With six long attempts on one connection (`bin/sn18 -mode sshole -ntries 6`) over the PoC length
list 256, 257, 300, 512, 1023, 1024, 1025, 2048, none of `root`, `nisse` or `webapp` is accepted on
a freshly created instance either. Two readings fit, and they point at the same target:

- `root` holds a real hash, so its comparison is a normal one and only `webapp` (the `L` = `*`
  account) would accept the long password, but `AllowUsers root` means only root's attempts reach
  `crypt()` at all.
- musl only returns `"*"` for algorithms with a 256-byte key cap. If the salt `pick_salt()` borrows
  comes from a yescrypt (`$y$`) account rather than a sha512 (`$6$`) one, the long password hashes
  to a real string instead of `"*"` and the bypass never fires. The Alpine advisory names a `$6$`
  donor as a requirement.

Either way root is the account to beat, which is why the overflow is still the solve.

Two ways forward, in order of cost:

1. Check on a fresh instance whether root's field is `*`. Alpine 3.16+ ships `root:*` by default, so
   a per-instance build step may set it. `./bin/ctf instance 5 create`, then
   `/tmp/sn17 -mode sshole -host 127.0.0.1:22 -user root -pad A -tries 0 -from 300 -to 1024 -shell id`.
2. Otherwise the ROP is needed after all, and the 16-bit partial sweep over the slot at password
   offset 1024 already gives the shape of the frame: 1844 of 8192 candidates survive
   (`/tmp/part1.log` on the pod), 6344 crash. That is the measurement to build the chain from.

## Gadget inventory from the real binary (02.12 16:39)

From `human/files/sshd-pod` (the 625192-byte Alpine build), `.text` spans `0xa320..0x74208`
and `.plt` spans `0x9010..0xa300`, both below `0x10000`:

- `execve@plt` at `0x9390`, `execv@plt`, `execlp@plt` also present; no `crypt@plt` (crypt is
  bundled in `openbsd-compat`), and `getspnam` is a static `openbsd-compat` function, not a PLT
  slot. `__stack_chk_fail@plt` exists, so the build does use stack canaries.
- `pop rdi` sequences in the first 64 KB: `0xb25a` (followed by `jmp 0xafb0`, a tail call rather
  than a `ret`), `0xb48f` (`pop rdi; pop r8`), plus `0xc8d8`, `0xd182`, `0xebf3`.
- No `jmp %rsp` anywhere in the binary, so a one-gadget-into-sled chain is not available.
- The `0x24778` frame with `sub $0x418,%rsp` is the packet reader (4-byte length, 256 KB cap), not
  the password frame; the password frame is still identified only by measurement, with the return
  slot at password offset 1024.

Why that matters for the sweep budget: a 2-byte partial overwrite keeps bits 16 and above from the
original return address, and those bits contain the randomised PIE base, so the 64 KB block we land
in is itself random (about 19 bits). Only the low 16 bits of the target are ours. So a chain made of
`pop rdi; ret` plus `execve@plt` needs the base anyway, and a base sweep is `2^35/4096 = 8.4M`
page-aligned candidates, roughly 14 connections per second inside the pod.

The account evidence also changed shape: root tolerates 1023 password bytes while nisse stops at
865, which tracks the salt length, so one of them is `$6$` and the other the longer yescrypt `$y$`.
The sshole bypass needs the `*` account *and* a `$6$` donor, and only root passes `AllowUsers`.

Next: keep the payload shape from the measurement (1024 filler, 8-byte return at offset 1024, chain
words after it) and cut the base space by sweeping several pods in parallel, since the per-connection
rate, not the payload, is the limit.

## It is a known CVE with public PoCs (02.12 16:30)

The task text says "en kendt OpenSSH-sårbarhed fra 2026". CVE-2026-123158, "sshole", published 2026-10-05:
OpenSSH <= 10.6p1 **without PAM**, i.e. musl libc. Public PoCs exist (`p0dalirius/SSHole-poc`,
`gabrielunknown/CVE-2026-123158_SSHole`, advisory sshhole.com, Alpine advisory 2026-11-05), so this is not
a hunt for an unknown bug.

Mechanism: musl's `crypt()` returns the literal `"*"` for keys longer than `KEY_MAX` (256) because it
hashes the password in place and the 1024-byte static buffer is `MAX_PASSWORD_LEN`. An account whose
shadow field is exactly `*` therefore accepts **any password of 257-1024 characters**. The first attempt
on a connection fails because `pick_salt()` borrows a salt via `getspnam()` and wipes libc's static
buffer; the second attempt on the same connection succeeds.

Measured on the pod:

| check | result |
|-------|--------|
| `sshd -V` | `OpenSSH_10.6p1, OpenSSL 3.3.7` (matches the CVE range) |
| `ldd /usr/sbin/sshd` | only `ld-musl-x86_64.so.1` + `libcrypto.so.3` -> musl, no PAM |
| `strings` for `pam_` | none |
| `sshd -T` | `PasswordAuthentication yes`, `PermitRootLogin yes`, `AllowUsers root` |
| `passwd -S root` | `root P ...` (a real hash, not `*`) |
| `passwd -S nisse` | `nisse L ...` |
| `passwd -S webapp` | `webapp L ...` -> **webapp is the `*` account** |

Probe results (`bin/sn19 -mode sshole`, warm-up + N long attempts on one connection):

| user | outcome |
|------|---------|
| root 256 x1 | bad |
| root 300/512 x1 | bad |
| root 1023 x1 | bad |
| root 1023 x6 on one connection | bad x6 |
| root 1023 x6, second instance | bad x6 |

So sshole does **not** give root here, because root's hash is a real one. webapp is the `*` account, but
`AllowUsers root` filters nisse and webapp before the password is even read, so sshole only helps if the
flag account is root-like. The pod may be rebuilt with a different shadow file, so re-check `passwd -S`
per instance: if `root` shows `L` on some instance, one sshole connection is the whole solve.

Note the earlier "canary" observation (clean passwords length <= 1023) is just musl's `MAX_PASSWORD_LEN`
1024, so it is not a designed canary.

## Gadget inventory from the real binary (02.12 16:39)

`human/files/sshd-pod` is the pod's own sshd, pulled out through the console in four base64
chunks (625192 B, PIE, stripped, musl). The offsets used in earlier chains came from a *different* build
(1034920 B, glibc), so they were re-derived:

| item | offset |
|------|--------|
| `.text` | `0xa320..0x74208` |
| `.plt` | `0x9010..0xa300` |
| `execve@plt` | **`0x9390`** |
| `__stack_chk_fail@plt` | present (`0x92xx`) |
| `crypt@plt` | absent (musl static-ish, resolved internally) |
| `getspnam@plt` | absent |
| `jmp %rsp` | none in the whole image |
| `pop rdi; ret` | none |
| `/bin/sh` | no such string anywhere in the image |

Consequence: the old chain shape (`pop rdi; ret` -> string -> `execve`) is invalid for this build. The
usable chain is one word: `execve@plt` at `base+0x9390`, with `rdi` still pointing at our own password
buffer, which starts `/bin/sh\0`. That needs only the PIE base, not the stack address.

## What the pod actually runs

`cat /etc/os-release` on the instance: Alpine 3.20.10 with `openssh 10.6_p1-r0`. Accounts from
`/etc/passwd`: root, nisse, webapp. `/app/flag.txt` holds challenge 1's flag; `/root/flag.txt` holds
challenge 5's.

`apk` reports Alpine 3.20.10 and the sshd is the image's own build at `/usr/local/sbin/sshd`
(625192 bytes, PIE, stripped, musl-linked). The copy in `tmp/sshd-auth` used for the earlier gadget
inventory is a different build (1034920 bytes), so those offsets do not apply. The real binary is
now archived here as `human/files/sshd-pod` with `sa2.asm` next to it; `/etc/passwd` has
the usual Alpine accounts plus `webapp` (1000, `/sbin/nologin`) and `nisse` (1001, `/bin/sh`).

## Blocker and the next move

`-mode lay` currently reports the `/proc` sshd list but no child of our own copy: at 500 ms into
`ssh.Dial` the listener still reads `0 of 10-100 startups` and no `sshd-session`/`sshd-auth` child
of *our* instance is visible yet, so there is nothing to read. The child appears only when userauth
starts, which is after the point where `ssh.ClientConfig.Auth` has already been built. The fix is a
custom `ssh.AuthMethod` whose `Proc` builds the password bytes at send time, so the sequence becomes:
first attempt creates the child, read its maps, following attempts on the same connection carry a
chain aimed at that child's real base and stack. One connection serves about 32 attempts, which is
exactly the budget needed.

Once the depth from the stack top to the return slot is known from that run, the same chain against
the real listener only has to sweep the stack top: `0x7ffc00000000..0x7ffeffffffff` page aligned,
32 candidates per connection with `chainn`-style reuse. Recreate the pod with
`./bin/ctf instance 5 create` if it has expired.

## Supervised 48-job sweep (02.12 18:15, instance 8ed2c68fb71a09f7)

The whole 4 KiB-aligned window `0x7ffc00000000..0x7ffffffff000` is 16 711 676 candidates, so the
sweep has to run as 48 detached jobs on the pod itself. Three operational facts cost an hour each:

1. **Static builds only.** `go build` inside the tool directory produced a *dynamically* linked
   binary (`interpreter /lib64/ld-linux-x86-64.so.2`), and Alpine answers `/bin/sh: /tmp/sc25: not
   found` for an existing file. `CGO_ENABLED=0 go build` gives the statically linked binary the pod
   can run (`bin/sn26`).
2. **One santa process per job group.** The console has three replicas and only one of them holds
   the token's worker, so push, launch and poll have to happen inside a single `santa5` run; that is
   what `-push` plus `-cmd` plus `-poll` on the same command line is for.
3. **The pod gets recreated.** `uptime` jumped back to 27 min twice: a pod recreation wipes `/tmp`,
   so both the binary and all 48 job files disappear. `tmp/sup26.txt` is therefore a supervisor that
   restarts any job whose process is gone and resumes it from the address in its own last `sc at`
   line, and the poll relaunches the supervisor itself when `/tmp/sup.log` is missing.

`bin/sn26` (mode `sc`) is the payload used: `[NOP sled][shellcode][qword candidate at offset 1024]`
where the shellcode is `execve("/bin/sh", {"/bin/sh","-c","cat /root/flag.txt > /tmp/fc.txt"}, NULL)`
built with RIP-relative `lea` so it does not care where it lands. The redirect is the point: the
shell's stdout is the socketpair back to sshd-session, so writing a file is the only way to read the
flag back through the console. Detection is therefore `ls /tmp/fc.txt`, not a successful `Dial`.

Progress check, from the pod side:

```
for f in /tmp/s_*.out; do tail -n 1 $f; done | awk '{s+=$4} END {print "TOTAL_CONNS="s, "JOBS="NR}'
```

Each job covers `0x15600000` at stride `0x400`, i.e. 141 312 candidates; aggregate rate measured at
about 7.6k connections/s, so one full pass is roughly 25-35 min.

## Pod housekeeping wipes the sweep directories (02.12 18:20-18:50)

The pod's uptime keeps running while `/tmp`, `/var/tmp`, `/app/data` and `/dev/shm` are all emptied
every few minutes: `ls -l /app/data` goes back to just `portal.db`, and a binary pushed two minutes
earlier is gone. Two consequences:

1. The sweep binary has to be re-pushed with each relaunch, and the launcher copies it to
   `/var/tmp/sc28` before starting the jobs (`tmp/launch_d.txt`).
2. A hit must announce itself in several places at once. `bin/sn28` writes every `sc HIT` line to
   `/tmp/hits.txt`, `/var/tmp/hits.txt`, `/app/data/hits.txt` and `/dev/shm/hits.txt`, so whichever
   directory still exists when we poll holds the answer.

Hit detection is now also two-sided. A candidate inside the NOP sled does not crash sshd: it turns
the session process into a shell, so `Dial()` neither authenticates nor resets, it just sits there
until our 20 second timeout. `bin/sn28` therefore counts both a clean `Dial` and a `timeout` verdict
as a hit, and the shellcode's `cat /root/flag.txt > <dir>/fc.txt` copy is the confirmation.

`tmp/drive.sh` is the driver that keeps this alive: every round it pushes `bin/sn28`, starts any job
whose process is gone (each job resumes from the address in its own last `sc at` line), prints the
aggregate connection count, and greps the four `hits.txt` copies. It runs 60 rounds of about 45 s and
exits on the first hit.









