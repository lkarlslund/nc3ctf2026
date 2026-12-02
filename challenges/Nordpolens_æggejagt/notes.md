# 25 — Nordpolens æggejagt (Pwn, 1000): notes, paused

Instance: `ncat --ssl nordpolens-aeggejagt-<deployment>.challs.challenges-nc3ctf.dk 1337`,
created 09:42Z, expires 10:42:24Z (extend with `./bin/ctf instance 25 extend`).
Flag file `/opt/julemanden/hemmelige-gaver/nordpol/flag.txt`, 46 bytes.
Driver `tools/go/aegge`/main.go`, built to `bin/aegge`.

## What is certain

- `main` mmaps one RWX page (4096, PROT 7), fills it with `(7*i+19)&0xff`,
  prints `Nisselandskabet starter her: 0x…` as the 7th banner line, then
  `read(0, base+off, 192)` with `off = 256 + getrandom % 3649`. Measured under
  gdb: `0xc00, 0x8e7, 0x5ee, 0xca7, 0xd69, 0xdc2` - the model is right.
- `julefred` installs a 22-entry seccomp filter (`prctl` in `julefred`, filter
  array at `rbp-0x150`): allowed `read, write, open, openat, close, exit,
  exit_group, rt_sigreturn`; `execve` and `statx` return 0 as no-ops; the rest
  kill. So `dup2` is gone and a shell is useless: the payload must `open`,
  `read` and `write` by itself.
- `collect_note` is `read(0, rbp-8, 0x48); close(0); leave; ret`. With the note
  in `n`: `leave` puts `n[8:16]` in `rbp`, `ret` takes `n[16:24]` as rip. Point
  it at `pivot_gadget` (0x4011f6, `push rbp; mov rbp,rsp; jmp *%rsp`): the push
  writes `n[8:16]` at `note+16` and execution starts there, so the first
  instruction is the head of a `movabs rax, base+X` whose last two immediate
  bytes and the `jmp rax` sit at `n[24:28]`. Verified under gdb: rax becomes the
  page target and the jump goes there.
- Payload shape: 96-byte NOP sled, then syscall code (`open(path,O_RDONLY)` →
  `read(fd, path, 64)` → `write(1, path, n)` → `exit`), then the path, which the
  read reuses as its buffer. That fits in 192 bytes only while the path is short
  enough; the 48-character container path is at the limit.
- `tmp/aegge-pinned` is a copy with the gift offset pinned to `0x800` (bytes
  `c7 45 e8 00 08 00 00 eb 01` at file offset `0x17f5`), and `-jump 0x802` hits
  the sled: the local run printed the flag. So the payload itself works.

## What is stuck

- Against the live instance every try answers only the two prompts, never the
  flag. A deterministic sweep of the landing point over the whole page
  (`-sweep`, step 96, 41 connections) also missed, which the pattern-slide model
  says should not happen: one point must fall in the sled.
- A marker write of the first eight path bytes was added at the front of the
  code so a landed jump is visible even if the flag read fails. That build was
  not run against the instance before its window ended.

## Next move

1. `./bin/ctf instance 25 extend`, then
   `./bin/aegge -tls -sweep -tries 41 -debug <host> 1337` with the marker build
   and read the replies: `/opt/jul` means the slide landed and the flag read is
   the broken half, nothing means the landing model is wrong.
2. If the landing is wrong, compare the local and remote first-read sizes: the
   container runs `socat TCP-LISTEN:1337,reuseaddr,fork EXEC:/home/ctf/aeggejagt,stderr`,
   and a short first `read` would shift the note. Sending the gift and the note
   in one write, or padding the note to 72 with a re-read, is the cheap test.
3. Keep the sled at 96: at `256 + rand % 3649` that is one win in about
   thirty-eight connections, so a sweep of 45 covers the range.
