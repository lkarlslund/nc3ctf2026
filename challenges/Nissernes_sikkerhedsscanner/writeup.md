# Nissernes sikkerhedsscanner — writeup

| | |
| --- | --- |
| CTF | NC3CTF 2026 |
| CTFd id | 11 |
| Category | Misc (tags `hard`, `malware`) (tag hard,malware) |
| Difficulty | hard |
| Points | 781 when solved (dynamic, 1000 initial) |
| Flag | `NC3{sn3dig_elf_crypt3r_bypass3s_nissens_av_scanner}` |
| Service | `NisseScan/7.0 Python/3.12.16`, flight-ops instance, one ELF per `POST /scan` |
| Flag file on target | `/root/flag.txt` |

## What the service does

The instance is a small HTTP service. `GET /` answers an ASCII nisse banner that names the
one real route and warns that outbound network is blocked, so no callback is possible:

```
   *  .  *       .        *   .      Nissernes Sikkerhedsscanner v7.0
    | NISSE |   POST /scan     -> send din binary (raw body).
    |_______|                     stdout fra scanneren returneres direkte.
   PS: Udgående netværk er blokeret -- ingen hjemkald muligt.
```

Every other path answers the same banner. `POST /scan` takes the raw bytes of an ELF, saves
them as `/tmp/nissescan_<rand8>/indsendt`, inspects the file against a list of generic
rules, and either refuses it or runs it and returns what it printed:

```
[ OK ] Binary godkendt og kørt. 🎄
--- stdout ---
<the program's stdout>
```

Refusals name the first rule the file breaks, one category per reply, and the list is
read in order, so a later verdict only appears once the earlier ones pass:

| # | Gate | Passes | Refused |
|---|---|---|---|
| 0 | ELF magic | a Linux x86-64 ELF | `Det ligner ikke en ELF-binary. Send en Linux x86-64 binary.` |
| 1 | `dynamic_link` | 64-bit ELF with `PT_INTERP` naming the glibc loader | ELF32, `-shared` objects, static `ET_EXEC`, musl (`[Errno 2]`) |
| 2 | `plt` | one or more non-libc `DT_NEEDED` entries, each naming a library the loader maps (`libz.so.1`, `libm.so.6`) | any libc call, judged by symbol: `open`, `read`, `write`, `printf`, `gzdopen` |
| 3 | `strings` | a handful of strings: the interpreter path, the needed library, the section names; the flag path XOR-encoded with key 42 | a plain `/root/flag.txt` in `.rodata`, or any other long literal such as a shell command in `DT_RPATH` |
| 4 | `syscall` | one uniform call form in the file, 0 to at least 6 calls | any build mixing forms |
| 5 | `nx` | RW `PT_GNU_STACK` (`-Wl,-z,noexecstack`) | an executable stack; the RWX `PT_LOAD` that carries the hidden body is tolerated |
| 6 | package size | at most 4 MB | `For stor en pakke til nissens slæde (max 4 MB).` |

The task text asks for one file that gets past the scanner and reads `/root/flag.txt`.
Getting past the scanner was the cheap half; the second half was making the print arrive.

## The idea

Two separate things had to be right, and they are independent:

1. **The shape the scanner accepts.** One `PT_INTERP` on the glibc loader, a `DT_NEEDED`
   that names a real library, a short string list, one uniform call form, an RW stack.
2. **The `DT_NEEDED` has to name a library the loader must actually map.** This was the
   whole puzzle. With the loader itself as the single entry
   (`-l:ld-linux-x86-64.so.2`) every run was accepted and returned an empty stdout, for
   every call form and every descriptor. Naming a real library
   (`-l:libz.so.1` or `-l:libm.so.6`) makes the body's `write` show up in the reply.

So: a hand-written `_start` that decodes the path, opens `/root/flag.txt`, reads it and
writes it, linked with exactly one real library.

## Instance

```sh
set -a && . ./.env && set +a
./bin/ctf instance 11 create          # URL lands in tmp/c11.url
./bin/ctf instance 11 extend          # the URL is stable across terminate/create
```

## Mechanism

The accepted file is built in two pages. The page that exists in the file carries only a
decoder: it XORs the path and the body with key 42 into a second, `NOBITS` page marked
`WAX`, then jumps there. The body itself — `open`, `read`, `write`, `exit_group` through
`syscall` — lives only in memory, which is what keeps the file's string list short and
keeps the visible call count at zero.

```
ENTRY              0x401000, the decoder in .text
LOAD  R    0x400000  headers, .interp, .dynsym, .dynstr
LOAD  R E  0x401000  .text: XOR decoder for the path (14 bytes, key 42), then for the body
LOAD  R    0x402000  .rodata: the two XOR-encoded blobs and the key byte
LOAD  RWE  0x403f30  .dynamic, then the two NOBITS pages
       .bss     0x404000  the decoded path, buffer at 0x404020
       .bsscode 0x404220  the decoded body, entered with r12 = path, r13 = buffer
PT_INTERP      /lib64/ld-linux-x86-64.so.2
PT_DYNAMIC     shares the RWE load with the body page
PT_GNU_STACK   RW
DT_NEEDED      libz.so.1
```

The decoder runs from the file-backed page, so the two blobs it needs are the only payload
the scanner disassembles against. Everything that touches the file runs from `0x404220`.

The strings `strings` finds in the accepted file are the interpreter path
`/lib64/ld-linux-x86-64.so.2`, the needed library `libz.so.1`, the host page's short
`HTAG` literal, the section names, and short runs cut out of the two encoded blobs. The
path itself is invisible because it is the XOR-encoded one.

## The commands

The whole solve is one build and one upload:

```sh
set -a && . ./.env && set +a
./bin/buildmem -form 1 -htag=false -lib libz.so.1          # or -lib libm.so.6
./bin/up "$(cat tmp/c11.url)" tmp/c11/pv/fl2_t
```

The builder runs the underlying toolchain, which in plain commands is:

```sh
gcc -Os -nostdlib -no-pie -fno-stack-protector -Wl,-z,noexecstack \
    -Wl,--dynamic-linker=/lib64/ld-linux-x86-64.so.2 -Wl,--no-as-needed \
    -L/lib64 -l:libz.so.1 -Itmp/c11/hello -x assembler-with-cpp \
    tmp/c11/hello/mem.S -o tmp/c11/pv/fl2
objcopy --strip-all --remove-section=.note.gnu.build-id \
        --remove-section=.note.gnu.property --remove-section=.eh_frame \
        --remove-section=.gnu.hash tmp/c11/pv/fl2 tmp/c11/pv/fl2_t
```

`tmp/c11/hello/mem.S` reads two generated headers, `path.inc` (the XOR-encoded path) and
`benc.bin` (the XOR-encoded body), both regenerated by the builder on every run.

The reply, read three times with the same result:

```
[ OK ] Binary godkendt og kørt. 🎄
--- stdout ---
NC3{sn3dig_elf_crypt3r_bypass3s_nissens_av_scanner}
```

Submitted with:

```sh
./bin/ctf submit 11 'NC3{sn3dig_elf_crypt3r_bypass3s_nissens_av_scanner}'
# {"success": true, "data": {"status": "correct", "message": "Correct"}}
```

## What mattered

- **Which library the single `DT_NEEDED` names.** Thirteen rounds of write-side variation
  — four call forms (`sysenter`, `syscall`, `int $0x80`, the legacy vsyscall page), four
  write modes (`write`, `writev`, vsyscall, `sendfile`), `pwritev2`, a `splice` pair, a
  sweep of every descriptor 0-2047, the named channels `/dev/null`, `/dev/console`,
  `/dev/tty`, `/dev/stdout`, `/dev/stderr`, `/proc/self/fd/1`, `/proc/self/fd/2`, a 4 KiB
  burst write, and a continuous writer that kept the stream busy — all came back empty.
  The load side was the variable: name a library the loader has to map.
- **Signal handlers in the hidden body.** Without them a body that tries several call forms
  dies at the first fault and never reaches the later ones; with handlers for SIGILL,
  SIGBUS, SIGFPE, SIGSEGV and SIGSYS all four forms run in one upload.
- **Reply latency as evidence.** The answer arrives in 0.104-0.110 s whether the run spins
  three billion times, sleeps 25 s or writes two million times, which is what showed the
  capture is a single early read rather than a stream the service waits on.
- **The two rules outside the five gates** — the ELF-magic message and the 4 MB package
  limit — came from deliberately odd packages, and it was the same sweep that surfaced the
  needed-library rule.

## Artifacts

- `challenges/Nissernes_sikkerhedsscanner/notes.md` — the gate model, the test ledger and
  rounds 1-15, one row per upload.
- `tmp/c11/buildmem/main.go`, built as `bin/buildmem` — the two-page builder. Flags used
  here: `-form` (call form in the file), `-htag=false` (no host tag write, so the file
  carries no call instruction at all), `-lib` (the one `DT_NEEDED`), `-path`, `-nlen`,
  `-body` and `-defs` (a body file with parameters), `-ld` (extra linker flags),
  `-upload`.
- `tmp/c11/hello/mem.S` — the host page: XOR decoder, `NOBITS` body page, buffers handed
  to the body in `r12` and `r13`.
- `tmp/c11/hello/` — the body variants tried while hunting the capture: `all2.S`, `all3.S`
  (four forms behind handlers), `fds.S` (descriptor sweep), `dev.S` (named channels),
  `cont.S` (continuous writer), `pv2.S` (`pwritev2`), `spl.S` (`splice`), `page.S` (the
  vsyscall page), `exit.S` (exit status).
- `tmp/c11/pv/` — every built file; `_t` is the stripped copy the instance runs. The
  solving file is `fl2_t` (`libz.so.1`); `ct2_t` is the `libm.so.6` equivalent.
- `bin/up` (source `tmp/c11/up.go`) — the raw `POST` client with retries.
- `tmp/c11/attach/misc_nissernes-sikkerhedsscanner/upload.py` — the official client from
  the challenge attachment; `scanner.zip` contains only this file.

## Related

- `challenges/Nordpolens_æggejagt/writeup.md` — the other RWX-page challenge of this CTF,
  where the executed code also lives in a page that is not in the file.
- `challenges/Nissernes_sikkerhedsscanner/notes.md` — the full ledger behind this writeup.
