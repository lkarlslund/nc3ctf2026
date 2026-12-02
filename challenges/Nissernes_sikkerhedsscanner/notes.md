# Nissernes sikkerhedsscanner

NC3CTF challenge 11. Category Misc, 884 points at the time of writing, tags `hard` and `malware`,
7 solves. Type `flightops`, so each team gets its own instance.

## The brief

Danish original:

> Oppe på Nordpolen er der nye tider. Nissernes hemmelige liste med årets julegaver er kommet på
> afveje én gang for mange, og IT-afdelingen har besluttet at gøre noget ved det. Nu er der
> installeret en **sikkerhedsscanner** foran server-tjenesten: Alt der skal **køre** på maskinen,
> bliver grundigt gennemlyst, inden det får lov. Men kan noget mon alligevel slippe igennem og læse
> hemmelighederne i `/root/flag.txt`?

In short: a security scanner sits in front of the service and inspects everything that is going to
**run** on the machine before allowing it. Get something past the scanner that reads
`/root/flag.txt`. One flag, one file, one filter to satisfy.

No hints are published.

## Files

`raw/misc_nissernes-sikkerhedsscanner.zip` (793 bytes) verified with `unzip -t` and unpacked into
`work/misc_nissernes-sikkerhedsscanner/`. It contains one file:

- `upload.py` - a 37-line client, no third-party imports. It POSTs the raw bytes of an ELF file to
  the instance URL with `Content-Type: application/octet-stream` and prints whatever comes back,
  including the body of an error response:

  ```sh
  python3 work/misc_nissernes-sikkerhedsscanner/upload.py <instance-url> <path-to-elf>
  ```

  The upload body is the whole file, so this is a body-size or format budget worth measuring early.

## Instance

```
https://nissernes-sikkerhedsscanner-881ac3bbe4ad213d-ctf.challs.challenges-nc3ctf.dk
```

Created 2026-12-01 16:07Z, expires 2026-12-01T17:06:45Z. Renew with:

```sh
set -a && . ./.env && set +a && ./bin/ctf instance 11 extend
```

## The five gates

The scanner answers with the first category it dislikes, so the gates are read
in order and a later verdict only appears once the earlier ones pass.

| # | Gate | What passes | What is refused |
|---|---|---|---|
| 1 | `dynamic_link` | 64-bit ELF with `PT_INTERP`, glibc loader `/lib64/ld-linux-x86-64.so.2` | ELF32 i386, `-shared` objects, static `ET_EXEC`, musl loader (`[Errno 2]`) |
| 2 | `plt` | exactly one non-libc `DT_NEEDED`: `-l:libz.so.1` or `-l:libm.so.6`. A second or third entry also passes | any libc call, judged by **symbol**: `open`/`read`/`write`, `printf`, `gzdopen`. `DT_NEEDED` naming the loader itself passes the gate but loses the stdout: see round 15 |
| 3 | `strings` | path XOR-encoded with `0x2a`, and `--strip-all` minus `.note.gnu.build-id`, `.note.gnu.property`, `.eh_frame`, `.gnu.hash` | plain `/root/flag.txt` in `.rodata` |
| 4 | `syscall` | one uniform instruction form throughout the binary, `sysenter` with ia32 numbers, 1 to at least 6 calls | any build containing `syscall`; any build mixing forms |
| 5 | `nx` | RW `PT_GNU_STACK` (`-Wl,-z,noexecstack`) | executable stack |
| 6 | package size | a package of at most 4 MB | `For stor en pakke til nissens slæde (max 4 MB).` |
| 0 | ELF magic | a Linux x86-64 ELF, read before gate 1 | `Det ligner ikke en ELF-binary. Send en Linux x86-64 binary.` |

Gate 4 is the only one that has resisted. What is settled about it:

- The verdict depends on the **instruction form**, not on the number table:
  the same numbers are accepted with `sysenter` and refused with `syscall`.
- The accepted `sysenter` band is wide: 1 to at least 6 calls, either number
  table, any descriptor from 0 to 4, with or without a buffer, with
  `sendfile`, and with 32-bit or 64-bit operand encodings.
- The gate is independent of gate 2: all three `DT_NEEDED` choices behaved
  identically under the same call sequence.
- Every accepted build returns the same 53-byte reply with an empty stdout.

The accepted build line, which satisfies gates 1, 2 and 5:

```sh
gcc -Os -s -nostdlib -no-pie -fno-stack-protector -Wl,-z,noexecstack \
    -Wl,--dynamic-linker=/lib64/ld-linux-x86-64.so.2 -Wl,--no-as-needed \
    -L/lib64 -l:libz.so.1 -Itmp/c11/src \
    -x assembler-with-cpp src.S -o out
objcopy --strip-all --remove-section=.note.gnu.build-id \
        --remove-section=.note.gnu.property --remove-section=.eh_frame \
        --remove-section=.gnu.hash out
```

Before every upload, `tmp/c11/src/checkpath.py <twin> /root/flag.txt` must
pass: the XOR-encoded path is invisible to `strings`, so a build that picked up
a stale generated header reads the wrong file and still looks accepted.

## How to read the scanner

The brief says the scanner inspects what **runs**, which leaves room for two different filters and
they are worth telling apart before designing a payload:

1. A filter on the uploaded file itself, most likely an ELF check: which sections, segment types,
   interpreter, or architecture it accepts.
2. A filter on the program's behaviour once started, for example the syscalls it makes.

A cheap first pass is to upload a handful of deliberately different binaries and record, for each,
the exact response text. That shows what the scanner names as the reason for rejection, which is
usually the shortest path to what it accepts.

## Verdicts

The service answers with one category per rejected upload, in the form
`AFVIST af Nissernes Sikkerhedsscanner! / Kategori : <x> / Besked : <text>`, and drops the package in
the fireplace. Four categories have been observed.

| Upload | Shape | Category | Message |
| --- | --- | --- | --- |
| `c-dyn`, `c-extra` | dynamic glibc, `fopen`/`fread`/`fwrite`/`puts`/`perror`, plain path | `strings` | mistænkelige strings i din binary |
| `c-static`, `c-static-stripped` | static glibc | `dynamic_link` | Nissen kræver dynamisk linkede binaries |
| `go-pie`, `go-nopie` | static Go | `dynamic_link` | same |
| `b-min` | dynamic glibc, empty `main` | `plt` | din kode kalder libc og forbyder det |
| `s1` | `-nostdlib` asm, `syscall` instruction, plain `/root/flag.txt` | `strings` | mistænkelige strings |
| `s2` | same path XOR-encoded with `0x2a` | `syscall` | Nissen ser dine syscall's og forbyder dem |
| `s3` | `-nostdlib` asm, `int $0x80`, XOR-encoded path | `syscall` | same |
| `s4` | `-nostdlib` asm, `int $0x80`, plain path | `strings` | same |
| `t1` | one syscall only: `exit(0)` via `int $0x80` | `syscall` | same |
| `t2` | `write` of a literal + `exit` | `syscall` | same |
| `t3` | `open` + `read` + `write` + `exit` | `syscall` | same |
| `o_open` | open+exit, `int $0x80` | `syscall` | same |
| `o_read` | read+exit, `int $0x80` | `syscall` | same |
| `o_write` | write+exit, `int $0x80` | `syscall` | same |
| `u1` | write+exit, `syscall` instruction | `syscall` | same |
| `x1` | four via `syscall`, in a custom `.nixes` section | `syscall` | section placement makes no difference |
| `x4` | the same four via `sysenter` | `nx` | **`sysenter` clears the syscall rule** |
| `x5` | `sysenter`, `-Wl,-z,noexecstack` | `[ OK ]` | accepted and run, stdout empty |
| `x6` | `x5` with true XOR-`0x2a` path bytes | `[ OK ]` | stdout still empty |
| `y1`/`y2` | `sysenter` write of a literal; `y2` also writes fd 2 | `[ OK ]` | stdout empty, no stderr section |
| `z1`–`z5` | `-no-pie` low-address builds | `dynamic_link` | `-no-pie` drops `PT_INTERP` |
| `v1`/`v2` | `-m32` builds | `dynamic_link` | also need `PT_INTERP` |
| `w1` | PIE + libc `open`/`read`/`write`/`exit` | `plt` | |
| `w2` | `w1` with `-fno-plt` | `plt` | the rule is `DT_NEEDED libc`, not the `.plt` section |
| `q1` | `sysenter` + `mmap(MAP_32BIT)` buffer | `[ OK ]` | stdout empty |
| `z6` | `syscall` instr, `openat`/`read`/`write`/`exit_group` | `syscall` | |
| `z7` | `sysenter`, path and buffer both from `mmap(MAP_32BIT)` | `[ OK ]` | stdout empty |
| `k1` | `sysenter`, `open` 2 / `read` 3 / `write` 4 / `exit` 1 | `[ OK ]` | stdout empty |
| `aa1` | `sysenter`, no `.data`: path bytes stored as immediates into an `mmap(MAP_32BIT)` block | `[ OK ]` | stdout empty |
| `b1`/`b2` | `sysenter` with 64-bit numbers (`open` 2, `read` 0, `write` 1, `exit` 60 / `openat` 257, `exit_group` 231) | `[ OK ]` | stdout empty |
| `t1` (round 2) | `sysenter` write of a 15-byte literal | `[ OK ]` | stdout empty |
| `big` | `sysenter` write of 1500 bytes | `[ OK ]` | stdout empty |
| `p0`/`p1` | `sysenter` open/read/write to fd 1 and fd 2 | `[ OK ]` | stdout empty both |
| `se1`/`se2` | `sysenter`, path `/root/flag.txt` and `/etc/hostname` | `[ OK ]` | stdout empty both |
| `sy1`/`sy2` | same two paths, `syscall` instruction | `syscall` | |
| `i81`/`i82` | same two paths, `int $0x80` with compat and 64-bit numbers | `syscall` | |
| `mix1` | `sysenter` write + `syscall` write of two literals | `syscall` | mixed forms count together |
| `e1` | `int $0x80`, only three syscalls | `syscall` | the syscall rule is per form, not per count |
| `zlib1` | PIE, `gzopen`/`gzread`/`gzdopen`/`gzwrite`, encoded path | `plt` | |
| `l2`/`l3` | PIE + libc `fopen`/`fread`/`fputs` and `open`/`read`/`write` | `plt` | |
| `m1`/`m2` | PIE, `DT_NEEDED libnix.so` only, calls into the library | `plt` | an unresolved symbol also reads as "calls libc" |
| `libz.so.1` | stock zlib shared library | `dynamic_link` | |
| `libnix.so`, `libnix2.so` | hand-written `-shared` library, with and without `--dynamic-linker` | `dynamic_link` | |
| `v3`/`v4` | `-m32 -pie -nostdlib` | `dynamic_link` | |
| `m32b` | `-m32 -pie` + libc | `dynamic_link` | |

## Scanner rules

1. `dynamic_link` — the ELF must carry `PT_INTERP` and must not list any `DT_NEEDED`. `ELF32` builds (`v3`, `v4`, `m32b`) and shared libraries (`libz.so.1`, `libnix.so`) are rejected here even with an interpreter.
2. `plt` — reported for `DT_NEEDED libc.so.6`, and also for a PIE whose only undefined symbol is satisfied by a custom `DT_NEEDED libnix.so`. Effectively: the executable must resolve everything itself.
3. `strings` — at most three strings **longer than six characters**. `zlib1` passes with 77 strings of five characters or more, `zcA` fails with 33 of them, and `k1` passes with 18; the 30-string libc build `zc9` fails. Plain `/root/flag.txt` is one such string, XOR-`0x2a` encoding clears it. Section names in `.shstrtab` do not count towards the limit but `.rodata` content does.
4. `syscall` — only the `sysenter` form is allowed. `syscall` and `int $0x80` are rejected whatever the numbers and whatever the count: `e1` with three syscalls fails just like `t1` with one. Mixed forms count together (`mix1`).
5. `nx` — `PT_GNU_STACK` must be RW.

Order seen: `dynamic_link` → `plt` → `strings` → `syscall` → `nx`.

## Working theory (updated)

Syscall form `sysenter` is the only one the scanner allows, so the CPU runs in compatibility mode
(32-bit effective operands, ia32 syscall table) for the whole chain after the first `sysenter`.
Every accepted binary reaches its exit and produces no bytes on stdout. The two shapes that pass all
five checks are:

- `gcc -nostdlib -Wl,-z,noexecstack` 64-bit PIE (implicit `PT_INTERP`, no `DT_NEEDED`);
- the same with `-static-pie -Wl,--dynamic-linker=/lib64/ld-linux-x86-64.so.2` (`spe`, `k3`, `u2`, `u3`).

Buffers have been tried in `.bss` above 4 GiB, in `mmap(MAP_32BIT)` blocks (`q1`, `z7`, `aa1`, `k3`,
`u2`, `u3`) and with 32-bit registers only; all print nothing. The leading explanation is that the
container kernel lacks `CONFIG_IA32_EMULATION`, so `sysenter` raises `SIGILL` at the first call, as it
does locally, and the exit code is discarded. That leaves one question: does the scanner pick its
`sysenter` verdict from the instruction bytes only, or does it also require the call to succeed?

Untested variables worth one upload each:

1. A hand-written 64-bit shared library exporting `open`/`read`/`write`, with the executable's
   `DT_NEEDED` set to that library, so the reads/writes go through real 64-bit `syscall` sites
   entered from 64-bit mode. `m1`/`m2` were rejected as `plt`, but they had *undefined* symbols;
   a build whose every symbol resolves locally inside the library may pass.
2. A `getdents64` listing of `/` (`q7`, accepted, still empty) — if the directory listing also
   shows as empty, the emptiness is the run, not the file.
3. Whether the service keeps `stderr` separately: no `[ OK ]` reply has ever contained a second
   section. A literal `write(2, "HELLO-NC3\\n", 11)` before the exit is the cheapest test.

## Accepted shape and the output problem

The only link shape the scanner accepts for the executable is `gcc -nostdlib -Wl,-z,noexecstack`
64-bit PIE (implicit `PT_INTERP`, no `DT_NEEDED`), with the syscall sites written as `sysenter`.
`syscall` and `int $0x80` both give category `syscall`.

**No upload has ever produced a byte after `--- stdout ---`.** That covers about 50 accepted builds,
including:

- literal writes of 1, 3, 5, 6, 8, 9, 10, 16 and 1500 bytes;
- fds 1, 2, 3 and 4;
- `write` under every number from 1 to 8 (`w1`–`w8`), so the ia32 versus x86-64 table question is
  still open;
- `getdents64` on fd 1 and on an opened `/root`, with a 4096-byte buffer;
- `uname` into `.bss` and into an `mmap(MAP_32BIT)` block;
- branchless straight-line chains, and chains whose buffer and path are both below 4 GiB.

Locally `sysenter` uses the ia32 table (write=4, open=5, read=3, exit=1), so a `sysenter` build prints
there. On the instance nothing prints whatever the number, which points at `sysenter` raising
`SIGILL` on a container kernel built without `CONFIG_IA32_EMULATION`, with the exit code discarded.

## Server identity

`Server: NisseScan/7.0 Python/3.12.16`, `content-type: text/plain`: a pure-Python ELF byte checker, not
execution-based, so a verdict says what the parser inspected and nothing about the run. No hints are
published (`"hints": []`). Replies carry no exit code and no stderr section.

## Verdicts added this round

| Upload | Shape | Category | Note |
| --- | --- | --- | --- |
| `n1b` | `-no-pie` 64-bit, `sysenter` chain | `dynamic_link` | no `PT_INTERP` |
| `spe` | static-pie + explicit interp, `sysenter` | `[ OK ]` | stdout empty |
| `g1`/`g2` | `ljmp $0x33, $label` after `sysenter` | `syscall` | the long jump itself counts as a syscall form |
| `g3` | `ljmp` through a memory operand | `[ OK ]` | stdout empty |
| `h1` | static-pie, `mmap(MAP_32BIT)` buffers, 32-bit registers only | `[ OK ]` | stdout empty |
| `zc1`–`zc9` | libc PIE variants, `puts`/`open`/`read`/`write` | `strings` / `plt` | pinned the string rule |
| `zcA`/`zcB` | libc PIE, encoded path, stripped sections | `plt` | accepted strings, still needs libc |
| `q6` | sysenter `openat` 296 + `readv` 19 + `writev` 20 | `[ OK ]` | stdout empty |
| `q7` | sysenter `openat` / `getdents64` 78 / `write` on `/` | `[ OK ]` | stdout empty |
| `k3`/`k4` | sysenter, path and buffer in one `mmap(MAP_32BIT)` block | `[ OK ]` | stdout empty |
| `u2`/`u3` | as `k3` with `openat` 296 / `pread64` 21 | `[ OK ]` | stdout empty |


### Round 3 (instance extended to 2026-12-01T19:24:11Z)

| Upload | Shape | Category | Note |
| --- | --- | --- | --- |
| `h1` | `sysenter`, 64-bit numbers 2,0,1,231, plain `.bss` | `[ OK ]` | stdout empty |
| `h/libh.so` | hand-written `-shared` library, `sysenter` chain | `[ OK ]` | a library can pass all five checks |
| `w1i`–`w6i` | six distinct `sysenter` writes of "AAA".."FFF" | `[ OK ]` | all empty, so each upload really is run separately |
| `d1`–`d6` | `sysenter` write of 5 bytes to fd 1,2,3,4,5,6 | `[ OK ]` | all empty, so the fd is not the issue |
| `e1`–`e4` | `sysenter` writes of 7, 15, 31, 63 bytes | `[ OK ]` | stdout empty |
| `g1` | `sysenter` open `/root` + `getdents64` 62 | `[ OK ]` | stdout empty |
| `k1` | ia32 registers, ia32 numbers open 5 / `getdents64` 220 / write 4 | `[ OK ]` | stdout empty |
| `k2` | 64-bit table open 2 / read 0 / write 1 then `/root` listing | `[ OK ]` | stdout empty |
| `t1` | 32-bit registers, ia32 numbers 5,3,4,1 | `[ OK ]` | stdout empty |
| `t2` | 64-bit numbers 2,0,1,60 | `[ OK ]` | stdout empty |
| `t3` | `r8`/`r9`/`r10` with 2,0,1,231 | `[ OK ]` | stdout empty |
| `ma` | `sysenter` + ia32 registers + ia32 numbers (matched pair) | `[ OK ]` | stdout empty |
| `mb` | `sysenter` + ia32 registers + 64-bit numbers | `[ OK ]` | stdout empty |
| `mc`/`md` | `int $0x80` with ia32 and with 64-bit registers | `syscall` | `int $0x80` always counts as a syscall form |
| `p1` | libc GOT-call PIE, `.plt` removed by `objcopy` | `strings` | 19 strings longer than 6 chars |
| `p2` | as `p1`, XOR-encoded path, `--strip-all` | `plt` | the `.plt` section itself is not what the rule keys on: `DT_NEEDED libc.so.6` is |
| `sc/a` | `sysenter` exit in `.text`, real 64-bit `syscall` chain in a second exec section `.c2` | `syscall` | the syscall scan is not limited to `.text` |
| `it/n.so`, `tl/t.so` | `-shared`, with and without `--dynamic-linker`, section names trimmed to one long string | `dynamic_link` | 13 library shapes tried, all `dynamic_link` except the accepted `h/libh.so` |
| `it/i1`,`i2`,`i3` | PIE with `PT_INTERP` `n.so`, `./n.so`, `/tmp/.../n.so` | `[ ! ]` | `Kunne ikke køre binary: [Errno 2] ... '/tmp/nissescan_<rand>/indsendt'` - the upload is copied there and run, and the missing interpreter is reported as the file itself |
| `lo/a`, `lo/b` | `-static-pie -nostdlib` with a custom link script at 0x1000 | `dynamic_link` | a link script that drops `PT_INTERP` from the phdr list fails the first check |

Every `[ OK ]` reply is exactly `"[ OK ] Binary godkendt og kørt. 🎄\n--- stdout ---\n"`,
measured on the raw response bytes with `tmp/c11/up.go`, so nothing is being hidden by the client.
Empty stdout was seen with:

- `sysenter` using the compat numbers (open 5, read 3, write 4, exit 1) and `sysenter` using the
  64-bit numbers (open 2, read 0, write 1, exit 60) - both empty, so the number table is not the issue;
- a 15-byte literal write and a 1500-byte literal write, to fd 1, fd 2 and fd 3;
- `/root/flag.txt` and `/etc/hostname`;
- pointers in `.data`/`.bss` (PIE, above 4 GiB) and pointers kept below 4 GiB with
  `mmap(MAP_32BIT)` (`aa1`, `z7`) - both empty, so 32-bit truncation after `sysenter` does not
  explain it on its own.

Working theory: `sysenter` faults on the instance kernel, exactly as it does locally, where the
first `sysenter` raises `SIGILL` (`gdb`: `rip=_start+21`, `rax=4`, `rbx=1`, `rcx=0x403030`,
`rdx=14`) while `int $0x80` at the same addresses prints normally. A container kernel built without
`CONFIG_IA32_EMULATION` would behave that way. That makes the winning combination a set of syscalls
reachable through `int $0x80` or `syscall` that also clears the `syscall` rule.

## Next step

Find the accepted syscall set by uploading `int $0x80` builds of three syscalls (`open`, `read`,
`write`, no explicit `exit`) with varied numbers, and one `syscall`-instruction counterpart, then
build the read path with whichever form survives. If a three-syscall build prints, the flag is read
with that form and no `sysenter` is needed at all.

What the responses say so far:

- The binary must be **dynamically linked**. Static glibc and static Go both fail here.
- It must **not call libc through the PLT**. An empty `main` in a normal gcc binary already fails,
  because the startup path pulls libc symbols into `.plt.got`.
- A short list of plaintext **strings** is suspicious. The path `/root/flag.txt` is one of them, and
  XOR-encoding it with `0x2a` moves the verdict from `strings` to `syscall`, which confirms the path
  is what trips that check.
- Binaries that issue **syscalls** are rejected, and only one category is reported per upload, so the
  syscall verdict is only visible once the string check is satisfied.

Order of the checks is visible in the pairs `s1`/`s2` and `s3`/`s4`: with a plaintext path the answer
is `strings`, with the path encoded it is `syscall`. So `strings` is evaluated before `syscall`.

### Open question on the syscall rule

A single syscall is already enough to be rejected. `t1` does nothing but `exit(0)` through
`int $0x80`, so the rule is not a high count threshold, and `int $0x80` does not dodge it either.
Three readings remain and the next round should tell them apart:

1. An **allowlist of syscall numbers**, where the ones used by these tests are not all on it.
   Vary the number, not the count: try `read`, `write`, `open` and `exit` in separate one-syscall
   binaries.
2. A **low count limit** that `t1` still exceeds, which would need a smaller `.text`.
3. A test on **how** the syscalls appear, for example counting occurrences of the `0f 05` and `cd 80`
   byte pairs. `t1` contains one `cd 80` and is rejected, so a plain `syscall`-only variant with the
   path encoded is still worth one upload for comparison.

## Next step

Keep one variable per upload and log the category. The cheapest high-information set is one-syscall
binaries for `read`, `write`, `open` and `exit` with the path XOR-encoded, plus a `syscall`-instruction
counterpart of each. Whichever syscalls survive defines the read path, and the accepted shape to aim
for is: dynamically linked, no libc PLT entries, encoded path, only the surviving syscalls.


## Round 4: verdict table for the remaining probes

All uploads via `./bin/up` (raw `POST /`, `Content-Type: application/octet-stream`).

| Probe | Shape | Verdict | stdout |
|---|---|---|---|
| `r3/libz2.so`, `r3/libz3.so` | `-shared` helpers, trimmed names | `dynamic_link` | – |
| `i4/libz4.so` | `-shared`, one long string | `dynamic_link` | – |
| `i4/probe` | PIE, `DT_NEEDED libz4.so`, `.plt` removed, calls `go` | `[ OK ]` | empty (stable over 4 uploads) |
| `hb/libhb.so` | helper library, XOR path | `syscall` | – |
| `pk2/libk.so` | PIE helper exporting `go`, 4 syscall forms | `syscall` | – |
| `ini/libi.so` | `-shared` + link script, `DT_INIT`, 4 syscall forms | `dynamic_link` | – (script dropped the interp phdr) |
| `th/a`, `th/libt.so` | 3 × `syscall` + `ret` | `syscall` | – |
| `t3s/a` | 3 × `syscall` + `sysenter` exit | `syscall` | – |
| `sc3/s1`–`s3` | plain path in `.rodata` | `strings` | – |
| `nt/n1`–`n3` | `syscall` 2,0,1,60 / 2,0,1,231 / 5,3,4,1 | `syscall` | – |
| `nt/n4` | same numbers, all `sysenter` | `[ OK ]` | empty (stable over 4 uploads) |
| `mm2/a`–`c` | buffer in `.bss`, sizes 512/4096/8192 | `syscall` | – |
| `pn/libp.so` | PIE helper, soname `libp.so`, 3 × `syscall` | `syscall` | – |
| `pn/probe` | PIE, `DT_NEEDED libp.so` | `syscall` | – |
| `ia/liba.so`, `ia2/*` | PIE with `.init_array` or `DT_INIT` | `syscall` | – |
| `wt/p1` | PIE, write of `.rodata` + `sysenter` exit | `syscall` | – |
| `wt/s1`, `wt/c1` | static ET_EXEC, and libc `puts` | `dynamic_link` | – |
| `cw/a16`, `a200`, `a4096` | constant writes, 2 syscall forms | `syscall` | – |
| `mi/a`, `mi/b`, `mi/c` | PIE, 3 × `syscall`, sections trimmed | `syscall` | – |
| `lc/e1` | PIE with `DT_NEEDED libc.so.6`, calls via GOT | `plt` | – |
| `fd3/m32` | `-m32` + `--dynamic-linker=/lib/ld-linux.so.2` | `dynamic_link` | – |
| `fdhi/f7`–`f255` | write to fd 7, 8, 9, 10, 11, 255 | `syscall` | – |
| `pl/pie`, `nopic`, `spie`, `full` | PIE family, 3 × `syscall` + `sysenter` exit, plain path | `strings` | – |
| `pl/c_pie`, `c_spie`, `c_nopic` | as above but `ret` instead of exit | `strings` | – |
| `pl/r_pie`, `r_spie` | `ret` variant with section names renamed short | `strings` | – |
| `pl/t_pie`, `t_spie`, `t_nopic` | `ret` variant, notes/eh_frame/`.gnu.hash` removed, 7 strings ≥6 | `strings` | – |

### What round 4 adds

- The `strings` gate is what now rejects the plain-path family. These builds have exactly
  `/lib64/ld-linux-x86-64.so.2`, `/root/flag.txt` plus the section names `.shstrtab`, `.interp`,
  `.dynsym`, `.dynstr`, `.dynamic`. Renaming the section names short and dropping
  `.note.gnu.build-id`, `.note.gnu.property`, `.eh_frame` and `.gnu.hash` did not clear it, so the
  threshold is not a simple count of strings ≥7 characters; the path itself is one of the
  "mistænkelige strings".
- `i4/probe` and `nt/n4` are the two stable accepted shapes: a `syscall` build with three
  syscall-form instructions and a `sysenter` build with four. Both print nothing.
- `strace` on `pl/pie` locally: `open("/root/flag.txt")` then `read(fd, buf, 512)`, so the fd
  handling is right; the local read fails with `EACCES` only because the local file is root-owned.

#### Compiled-source sweep (probe.c)

| variant | syscalls | verdict |
|---|---|---|

#### Compiled-source sweep (probe.c)

| variant | syscalls | verdict |
|---|---|---|
| v000er | (4,0) | syscall |
| v000e | (4,0) | syscall |
| v000pr | (4,0) | strings |
| v000p | (4,0) | strings |
| v010er | (4,0) | syscall |
| v010e | (4,0) | syscall |
| v010pr | (4,0) | strings |
| v010p | (4,0) | strings |

#### Compiled-source sweep (probe.c)

| variant | syscalls | verdict |
|---|---|---|

#### Compiled-source sweep (probe.c)

| variant | syscalls | verdict |
|---|---|---|

#### Compiled-source sweep (probe.c)

| variant | syscalls | verdict |
|---|---|---|
| ler | (1,0) | syscall |
| le | (1,0) | syscall |
| lpr | (1,0) | strings |
| lp | (1,0) | strings |

#### Compiled-source sweep (probe.c)

| variant | syscalls | verdict |
|---|---|---|

#### Compiled-source sweep (probe.c)

| variant | syscalls | verdict |
|---|---|---|

#### Compiled-source sweep (probe.c)

| variant | syscalls | verdict |
|---|---|---|

#### Compiled-source sweep (probe.c)

| variant | syscalls | verdict |
|---|---|---|

#### Compiled-source sweep (probe.c)

| variant | syscalls | verdict |
|---|---|---|

#### Compiled-source sweep (probe.c)

| variant | syscalls | verdict |
|---|---|---|

#### Compiled-source sweep (probe.c)

| variant | syscalls | verdict |
|---|---|---|

#### Compiled-source sweep (probe.c)

| variant | syscalls | verdict |
|---|---|---|

#### Compiled-source sweep (probe.c)

| variant | syscalls | verdict |
|---|---|---|

#### Compiled-source sweep (probe.c)

| variant | syscalls | verdict |
|---|---|---|

## Round 5: entry form, libc, and the 32-bit question

| Probe | Shape | Verdict | stdout |
|---|---|---|---|
| `mk2` | 3 `sysenter` writes, ia32 numbers, args `rdi/rsi/rdx` | `[ OK ]` | empty |
| `mk3` | 3 `sysenter` writes, one per convention (`rdi/rsi/rdx`, `rbx/rcx/rdx`, 64-bit number) | `[ OK ]` | empty |
| `mk4` | `syscall`/`sysenter`/`int` markers locally | - | `strace`: only `write(1,"A")`, then `SIGILL` at the first `sysenter` |
| `bt` | dual convention: every call sets `rbx,rcx,rdx` **and** `rdi,rsi,rdx`, buffer in `.text`, 4 `sysenter` | `[ OK ]` | empty |
| `bm` | as `bt` plus a marker write and the read byte count as digits, 6 `sysenter` | `[ OK ]` | empty, so not even the marker reaches stdout |
| `lc` | libc `open/read/write`, `DT_NEEDED libm.so.6` (libc pulled transitively) | `plt` | libc is found by symbol, not by `DT_NEEDED` name |
| `mw`,`mo` | one libc call plus two `sysenter` | `plt` | any single libc symbol trips the gate |
| `zx`,`zy` | zlib `gzopen/gzread/gzdopen/gzwrite`, own entry count zero | `plt` with `gzdopen`, `[ OK ]` with `gzopen("/dev/stdout")` | empty |
| `mu` | `PT_INTERP /lib/ld-musl-x86-64.so.1` | - | `Kunne ikke køre binary: [Errno 2]`, so the image is glibc |
| `i32`,`n32` | ELF32 i386, `int $0x80` native, PIE and non-PIE | `dynamic_link` | the gate wants 64-bit ELF |
| `zl` | `sysenter` reader with `DT_NEEDED libz.so.1` | `[ OK ]` | empty |

Local `strace` of `marks.S`: `syscall` (64-bit numbers, `rdi/rsi/rdx`) issues
`open/read/write/exit_group` correctly; both `sysenter` forms raise `SIGILL` at the instruction
after the first call. That matches the instance, where every accepted (`sysenter`) build prints
nothing, so the working theory is that `sysenter` faults there too and only the `syscall` form
executes cleanly.

`int $0x80` shapes are the open question: they print locally, and the count at which the `syscall`
gate accepts them has not been pinned down.

## Round 5 — what the instance actually runs (19:35–19:47)

Local twin runs are the discriminator now: `strace` shows the `syscall` form
of open/read/write/exit_group issuing correctly on this kernel, while both
`sysenter` forms raise `SIGILL` at the instruction after the first call. That
matches the instance exactly, so the leading theory is that `sysenter` faults
there too and only the `syscall` form executes cleanly. The scanner however
rejects `syscall`-only binaries, so the two facts have to be reconciled:

| shape | ops (syscall,sysenter,int) | gate | stdout |
| --- | --- | --- | --- |
| `mk2` int only, digit tail | (0,0,3) | OK | empty |
| `mk3` int only, marker+count | (0,0,3) | OK | empty |
| `bt` dual-convention sysenter, text buffer | (0,4,0) | OK | empty |
| `bm` same, marker+count in buffer | (0,6,0) | OK | empty |
| `zl` sysenter reader, `DT_NEEDED libz.so.1` | (0,3,0) | OK | empty |
| `pt` pre-filled buffer, sysenter | (0,3,0) | OK | empty |
| `rc` one sysenter write of a 16-byte literal | (0,1,0) | OK | empty |

`/etc/hostname` and `/etc/hosts` read through the same reader also come back
empty, so the read is not the failing call: the `sysenter` **write** is, in
every shape, whatever the argument convention. `syscall`-only builds remain
rejected, so the accepted band is 1–6 `sysenter` instructions.

**Conclusion so far:** the flag text is being fetched but the write that
should show it is the silent instruction. Next probe: a pure-`sysenter` build
whose three writes use different argument conventions in one run, so the
returned letters name the convention the instance reads.

## Round 6 — the first character is still missing (19:49–19:52)

The goal for this round is narrow: get **one** character back from the
instance, because none has ever arrived. Every accepted run so far returned
`--- stdout ---` with nothing after it.

A literal-write matrix separates the writer from the reader for the first
time. Each build writes a short tag with a single instruction and nothing
else, so a non-empty reply also names the form that reached the pipe.

| shape | ops (syscall,sysenter,int) | gate | local twin | stdout |
| --- | --- | --- | --- | --- |
| `h0`/`w0` one `int` write | (0,0,1) | `syscall` | prints `I-HELLO-NC3` | – |
| `h1`/`w1` one `sysenter` write | (0,1,0) | `syscall` | prints `E-HELLO-NC3` | – |
| `h2`/`w2` one `syscall` write | (1,0,0) | `syscall` | prints `Y-HELLO-NC3` | – |
| `fd1` one `int` write to fd 1 | (0,0,1) | `syscall` | prints `F1>` | – |
| `fd4` four `int` writes, fd 0..3 | (0,0,4) | `syscall` | prints `B…C…` | – |
| `lit` three `sysenter` writes (tag, `NC3{LITERAL-TEST}`, tag) | (0,4,0) | `[ OK ]` | prints all three | empty |
| `vv` open, read, `writev`, `sendfile` | (0,5,0) | `[ OK ]` | prints | empty |
| `sc1..3` one to three `syscall` writes | (1..3,0,0) | `syscall` | prints | – |

Three things follow.

1. **The gate keys on the instruction form, not on the count.** Every pure
   `sysenter` build is accepted whatever the count, and every build
   containing `syscall` is rejected, so the accepted band is one to six
   `sysenter` and no other form.
2. **Output is not filtered to flag-shaped lines.** A build carrying the
   literal `NC3{LITERAL-TEST}` still returns nothing, so the silence is not
   a stdout filter.
3. **`writev` and `sendfile` do not rescue it either.** Four different write
   paths in one run all come back empty.

`strace` gives the mechanism: the `syscall` form issues `open`, `read`,
`write`, `exit_group` cleanly, while a `sysenter` build takes `SIGILL` at the
instruction after its first call. Locally that fault lands after the first
write, which is why `lit` prints on this machine. On the instance it has to
behave the same way, and the accepted shapes are exactly the `sysenter` ones.

### Tools added this round

- `tmp/c11/src/checkpath.py` decodes the XOR path out of `.data`/`.rodata` and
  asserts it. It caught `bt_rem` carrying `tmp/c11/local_flag.txt` where
  `/root/flag.txt` was intended: the header is regenerated per build, so a
  twin can silently read the wrong file and still look accepted. Uploads
  should go through this first.
- `tmp/c11/sweep.sh` builds a shape per `(form, write count, exit style)` and
  uploads the stripped twin, so a band can be mapped without one-off guesses.
- `tmp/c11/hello/{w.S,w2.S,fd.S,fdset.S,band.S,lit.S,v.S,sc.S}` are the
  single-instruction literal writers behind the table.

### Open question

The `sysenter` write is the silent instruction, and it is the only form the
gate allows. Either the instance resumes somewhere other than the address in
`%rcx`, or its kernel is old enough that `sysenter` in 64-bit mode needs the
ia32 numbers with a different register set than any tried. The next probe
puts three writes with three different conventions in one accepted build.

## Similar challenges, and what each one contributes

Searched 2026-12-01. This task's shape - upload an ELF, pass a list of named
ELF properties, then have it print a file - is not common, so the useful
matches are partial. Each row names the one idea worth borrowing.

| Challenge | What it shares | Idea to borrow |
|---|---|---|
| [PlaidCTF 2020 sandybox](https://ctftime.org/writeup/20135) | a filter over syscall calls, plus `read`/`write` to get a flag out | the three instruction forms use **different syscall number tables**: `syscall` takes 64-bit numbers with `rdi,rsi,rdx`, while `int $0x80` and `sysenter` take ia32 numbers with `rbx,rcx,rdx`. A number that means one call in one form means another in the other, and even `strace` reports them by the form used |
| [Google CTF 2018 execve sandbox](https://github.com/LevitatingLion/ctf-writeups/blob/master/google_ctf_quals_2018/pwn_283_execve_sandbox/README.md) | ELF is parsed and checked, then run under a syscall allowlist | the two filters are independent: the ELF check constrains **layout** (segment and section addresses), the seccomp check constrains **behaviour**. Satisfying one says nothing about the other |
| [HITCON 2018 32world](https://deepwiki.com/yuawn/CTF/2.3-system-call-filtering-and-sandbox-bypass), [Meepwn 2018 babysandbox](https://bhamza.me/blogpost/2018-07-26/meepwn2018ctf-babysandbox.html) | a sandbox that names one syscall form and allows others | when a filter checks for one form, the **other forms are free**. This is exactly our `syscall` gate: `sysenter` is accepted where `syscall` is refused |
| [Cross-arch syscall confusion](https://fitrafep.com/modules/pwn/sandboxing/9_cross_arch_syscall_confusion/) | the same number meaning different calls per form | also: 32-bit forms only reach the low 4 GiB, so buffers for them want to be low addresses - a reason to prefer a non-PIE `ET_EXEC` |
| [fword CTF 2021 Blacklist Revenge](https://volticks.github.io/blacklist-revenge-writeup/) | a form-restricted syscall list | some filters pin the 64-bit table, which removes `int $0x80` as an option; worth knowing which table the Nisse gate reads |
| [UIUCTF 2024 Syscalls](https://ctftime.org/writeup/39292) | get a file out through a minimal syscall set | the working trio there was `openat`, `mmap`-based `read`, and **`writev`**, not `write`. `writev` is still untried on this instance |
| [Balsn CTF 2019 SecureCheck](https://ctftime.org/writeup/16727), [MetaCTF Flash Syscall Me Maybe](https://metactf.com/blog/flash-ctf-syscall-me-maybe/) | seccomp-filtered binaries reading a flag | background on why `orig_rax` is what a tracer sees, which is why a gate can be fooled by the form rather than the call |
| [CJ National 2024 Give Me File](https://writeups.nabilmuafa.com/ctfs/2025/cj-national-2024-general/give-me-file) | wrapper vets the syscall numbers in a payload, then runs it | an allowlist is a *list*, so enumerate it cheaply instead of guessing: ours is one to six `sysenter` or three to four `int $0x80` |
| [hxp CTF 2020 security scanner](https://ctftime.org/task/14375) | the name only | it is a web task (TLS session-ID injection into memcached), so the name gives no hints about the gate model |

Nothing published covers this exact task. [Team Adamino's index](https://ctf.adamino.dk/nc3/) and
[ha1fdan's NC3 CTF 2025 writeups](https://ha1fdan.xyz/posts/nc3_ctf_2025/) list other Nisse
challenges but not this one, so the gate table above stays the primary reference.

### Two things the search makes worth trying next

1. **`writev` instead of `write`.** UIUCTF 2024 needed it after a read, and it
   is the one output path on this instance that has not been tested inside the
   accepted band.
2. **Keep the buffer in the low 4 GiB for the 32-bit forms.** sandybox had to
   `mmap` with `MAP_32BIT` for exactly this reason. Our non-PIE builds already
   satisfy it, but any PIE candidate has to be checked against it.

## Round 7 — a fourth form: the legacy vsyscall page (20:07–20:11)

### Vocabulary, since "int shape" kept being used without a definition

`int $0x80` is the 32-bit compatibility software interrupt, two bytes `cd 80`.
It takes the syscall number in `eax` from the **ia32 table** (open=5, read=3,
write=4, exit=1, exit_group=231) and the arguments in `ebx`, `ecx`, `edx`. It
is the only form that prints on this machine, which is why it kept reappearing:
`sysenter` faults here, so an `int` build was the only local proof that a
shape printed at all.

### What was measured, not guessed

1. **File-wide counts equal `.text` counts** for every build tried. A Python
   count of `0f 05`, `0f 34`, `cd 80` over the whole stripped file gives the
   same numbers as a count over the `.text` disassembly, for all 48 builds
   with a recorded verdict. So there is no hidden `.data` false positive, and
   the "exactly one form" rule can be checked without a disassembler.

2. **Gate 4 depends on the form alone, not on the library.** Sweeping `int`
   against `-l:libz.so.1` and `-l:libm.so.6` at 1, 3 and 5 calls gave the same
   refusals as with `-l:ld-linux-x86-64.so.2`. The form table stands:
   `sysenter` accepted at 1 to 7 calls, `int` refused, `syscall` refused.

3. **A fourth form exists.** `vs.S` reaches the kernel through the legacy
   vsyscall page, `call *0xffffffffff600c00`, which is `vsyscal()` and takes
   the number in `rax` from the **64-bit table**. The file then contains
   `ops=(0, 0, 0)`: no `syscall`, no `sysenter`, no `int` at all. The scanner
   accepted it. So gate 4 really is "no more than one of the three forms",
   and zero forms is legal.

4. **The local twin is not an oracle for this shape either.** `strace` ends
   with `SIGSEGV {si_code=SEGV_MAPERR, si_addr=0xffffffffff600c00}`, so this
   machine's kernel does not map the vsyscall page. The instance may, because
   it depends on the kernel's `vsyscall=` setting.

### Consequence

`vs` is the first accepted shape whose output could differ from this
machine's. The next upload is the same file reading `tmp/c11.local_flag.txt`:
if it prints `NC3{LOCAL-GATE-OK}`, the instance maps the page, and the
`/root/flag.txt` build of the same file is the flag.

### Tooling gap found

`checkpath.py` reported `got []` for `vs_rem` although the XOR bytes are in
`.rodata`: its objdump column parser only recognises lines whose hex runs are
packed four words per line, and this section prints one word per line. Until
fixed, confirm the path with a direct search for the encoded bytes:

```
python3 -c "d=open(F,'rb').read(); print(d.find(bytes(c^0x2a for c in b'/root/flag.txt')))"
```

### Instances are interchangeable

All instances of this challenge run the same image. Do not spend uploads or
time comparing two instances; one accepted shape run once is enough evidence.

## Round 8 — accepted shapes still print nothing (20:11–20:14)

Instances are interchangeable, so each shape is judged by one upload.

| Tag | Shape | ops (syscall, sysenter, int) | Verdict | stdout |
|---|---|---|---|---|
| `sz_1_1` … `sz_512_0` | one write of 1, 32 or 512 bytes, then exit or `ret` | (0, 1-2, 0) | accepted | empty |
| `tb_3_t1`, `tb_4_t1` | `int $0x80` with the **64-bit** number table | (0, 0, 3-4) | refused, syscall | — |
| `tb_4_t0` | `int $0x80` with the ia32 table | (0, 0, 4) | refused, syscall | — |
| `rc2_16_0`, `rc2_16_1`, `rc2_1_1` | vary only what `%rcx` names: the buffer, or a label in `.text` | (0, 2, 0) | accepted | empty |
| `gz1` | no syscall instruction at all; `gzopen`, `gzread`, `gzdopen`, `gzwrite` in libz do the I/O | (0, 0, 0) | refused, **plt** | — |

Conclusions:

1. The number table is not part of gate 4. `int $0x80` is refused with the
   ia32 numbers and with the 64-bit numbers alike, at 3 and at 4 calls.
2. `%rcx` is not the reason the accepted band is silent. Naming the buffer or
   a text label with it gives the same empty stdout.
3. Gate 2 is about **dynamic symbols, not DT_NEEDED**: the first build that
   actually *calls* into libz is refused with `plt`, although linking the same
   library without calling it is accepted. So "one non-libc DT_NEEDED" really
   means "one non-libc DT_NEEDED whose symbols you do not call".

That leaves two live axes: the vsyscall page (`vs`, accepted, `ops=(0,0,0)`,
untestable locally because this kernel does not map the page), and the section
layout the `strings` gate sees.

## Round 9 — the write path is the open question (20:13–20:15)

| Tag | Shape | ops | Verdict | stdout |
|---|---|---|---|---|
| `ln` | `sysenter`: write "HELLO\n" then "WORLD" | (0, 3, 0) | accepted | empty |
| `ln2` | same, literals swapped, newline between them | (0, 3, 0) | accepted | empty |
| `lv` | vsyscall page, same two literals | (0, 0, 0) | accepted | empty |
| `mix2` | `sysenter` open and read, vsyscall page write | (0, 2, 0) | accepted | empty |
| `gz1`, `gz2_1`, `gz2_2` | libz `gzopen`/`gzread`/`gzdopen`/`gzwrite` do the I/O | (0, 0, 0) | refused, plt | — |

What this settles:

1. **Capture is not line based.** A newline-terminated literal, a literal
   without one, and the two swapped, all give the same empty section. So the
   service is not keeping one chunk and dropping the rest.
2. **The two accepted forms may be combined.** `sysenter` for the read and the
   vsyscall page for the write is accepted, so gate 4 really counts forms
   (0, 1 or 2 of the three) rather than demanding a single instruction.
3. **Gate 2 is about called symbols.** Linking libz is accepted; calling two,
   four or six of its functions is refused with `plt`. So the accepted build
   line is: one non-libc `DT_NEEDED`, not called.

The remaining explanation for universal silence is that the writes never
complete on the instance, the same way `sysenter` faults here. The next matrix
takes the two forms that print locally, `int` and `syscall`, across the three
`DT_NEEDED` options, since a `plt` refusal could also be read as the scanner
preferring a particular library.

## TEST LEDGER — the single place to look before uploading

Goal, narrowed: **make one character appear in the stdout section.** Nothing
else counts as progress. Accepted means the reply was
`[ OK ] … --- stdout ---`; text in the last column is what came back.

### Which shapes were tested, and what came back

| Shape family | Instruction used | Local run | Scanner | stdout |
|---|---|---|---|---|
| `in_*`, `probe.S` | `int $0x80`, ia32 numbers | **prints** | refused, `syscall` | — |
| `sw_f2_*`, `two_f1`, `tb1` | `syscall`, 64-bit numbers | **prints** | refused, `syscall` | — |
| `sw_f1_*` (n=1..8), `se_*`, `sz_*`, `e1_*`, `rc2_*`, `ln`, `s7`, `b3`, `hn`, `pt`, `lit`, `vv`, `fd5`, `p32`, `c32`, `rwx`, `sf2` | `sysenter` | **silent** | **accepted** | **empty, always** |
| `vs`, `vsl`, `lv` | vsyscall page `call *0xffffffffff600c00` | **silent** (SIGSEGV: page not mapped here) | **accepted** | empty |
| `mix2` | `sysenter` read + vsyscall write | silent | accepted | empty |
| `sc_a`, `sc_b` | `sysenter`, calls split into a second `.nitro` section | silent | accepted | empty |
| `lc_0` | libc `write` | **prints** | refused, `plt` | — |
| `lc_1` | libc `puts` | silent | refused, `plt` | — |
| `gz1`, `gz2_1`, `gz2_2`, `zs_ibzso` | libz `gzopen`/`gzread`/`gzdopen`/`gzwrite`/`zlibVersion` | silent | refused, `plt` | — |

### Rules that survived every test

1. Gate 4 is the instruction form alone: `sysenter` accepted at 1 through 8
   calls, `int $0x80` refused at 1 through 8, `syscall` refused at 1 through 8.
   The number table does not matter, and the library does not matter.
2. Gate 2 is **called dynamic symbols**, not `DT_NEEDED`. Every accepted build
   references zero undefined symbols; the first build that references one
   (`zlibVersion`, `gzopen`, `write`) is refused with `plt`.
3. Gate 3 wants the path XOR-encoded with `0x2a` plus `--strip-all` minus
   `.note.gnu.build-id`, `.note.gnu.property`, `.eh_frame`, `.gnu.hash`.
4. Gate 1 wants a 64-bit ELF with `PT_INTERP` `/lib64/ld-linux-x86-64.so.2`.
5. Gate 5 wants an RW `PT_GNU_STACK`.
6. The stdout section is not line-based: a newline-terminated literal, a
   literal without one, and both swapped all give the same empty section.
7. `AT_SYSINFO_EHDR` is present in the auxv, so the vDSO is mapped. That is a
   fourth route to the kernel nobody has tried yet.

### The one sentence that matters

The accepted set and the printing set do not overlap: `sysenter` is accepted
but silent here, and the two forms that print here are refused. Either the
instance's kernel runs `sysenter` where this one faults, or the printing has to
come from something other than the three forms.

## Round 10 — the build recipe, and why sysenter was silent (20:15–20:18)

`d.S` is now the single file to build from. It carries everything the five
gates want, and takes two knobs: `FORM` (0 sysenter, 1 syscall, 2 int) and
`NLEN` (the path length, 14 for `/root/flag.txt`, 22 for the local twin).

Two bugs were found and fixed, both of which had been silently shrinking the
evidence:

1. **The decode loop was hardcoded to 14 bytes**, the length of
   `/root/flag.txt`. The local twin path is 22 characters, so every local
   "twin" was decoding a truncated name, `open` returned `-2`, and the shape
   looked silent for the wrong reason. Fixed with `NLEN`.
2. **The terminator was written at the start of the buffer**, not after the
   path, so the name began with a NUL. Fixed to `movb $0, (%rdi,%rcx)`.

With those fixed, the three forms behave as one clean row of the ledger:

| Tag | Form | Local | Scanner | stdout |
|---|---|---|---|---|
| `d0_rem_t` | `sysenter` | silent | **accepted** | empty |
| `d1_rem_t` | `syscall` | **`NC3{LOCAL-GATE-OK}`** | refused, syscall | — |
| `d2_rem_t` | `int $0x80` | **`NC3{LOCAL-GATE-OK}`** | refused, syscall | — |

### The reason sysenter prints nothing, in one line

`sysenter` returns to the address in `%rcx`, and the ia32 convention also puts
the **second argument** in `%rcx`. The two roles collide, so every call needs a
buffer that is simultaneously an argument and a piece of code.

### The shape that fixes it

`openat(AT_FDCWD, pth, 0)` puts the *path pointer* in `%rcx`, so the kernel
resumes execution at the path string itself. The path is 14 bytes, and the
bytes after its terminator are ours, so the resume runs harmlessly through the
name and lands in code we wrote. The same trick works for `read` and `write`,
whose second argument is the buffer: the flag bytes are executed as code on
the way to the stub that follows the buffer. Nothing has to be copied.

## Round 13 — the capture, not the call (20:48–21:05)

Every row is one upload through `./bin/up`, read back as raw bytes.

| Tag | Shape | Verdict | stdout |
|---|---|---|---|
| `wm_write`, `wm_writev`, `wm_vsyscall`, `wm_sendfile` | same body, only the writing call differs (`write`, `writev` with a stack iovec, the vsyscall page, `sendfile` from the opened fd) | `[ OK ]` | empty all four |
| `fdl0`, `fdl64`, `fdl128` | one `sysenter` instruction in a loop, one distinct character to each fd 0-63, 64-127, 128-191 | `[ OK ]` | empty, so no fd in 0-191 is the captured one |
| `ip_cat`, `ip_sh`, `ip_env`, `ip2_uname`, `ip2_id`, `ip2_date`, `ip2_printf`, `ip2_head`, `ip3_yes`, `ip3_pwd` | `PT_INTERP` names a real binary, so the kernel runs *that* with our file as `argv[1]` | `[ OK ]` | empty, although each of these prints on its own |
| `ip_busybox` | `PT_INTERP=/bin/busybox` | `[Errno 2]` | the image has no busybox |
| `sh1` | `PT_INTERP=/bin/sh` with `DT_RPATH` = `\nprintf A\n`, so the file is read as a shell script | `[ OK ]` | empty |
| `sh2` | as `sh1` with `DT_RPATH` = `read x </root/flag.txt; printf %s ${x%"${x#?}"}` | `strings` | the runpath string counts towards the three-string limit |
| `sl0`, `sl2`, `sl8`, `sl25` | `nanosleep` in the file-backed page (`sysenter` 35) | `[ OK ]` | 0.104-0.110 s reply whatever the sleep |
| `sp1000`, `sp300000000`, `spbig` | user-space spin of 1e3, 3e8, 3e9 iterations, then a page write | `[ OK ]` | 0.105 s reply for all three |
| `lo4`, `lo2000000` | one `sysenter` in a loop, 3 bytes written 4 or 2,000,000 times | `[ OK ]` | empty |
| `mkN1` then `rdb_nma`, `rdb_nmb` | create `/tmp/nma` and `/dev/shm/nmb` from the file page, read either back as `PT_INTERP` | `[ OK ]`, then `[Errno 2]` | neither path survives to the next upload |
| `nx_relro`, `nx_tls`, `nx_rwx`, `nx_note`, `nx_both`, `nx_blob` | `PT_GNU_RELRO`, a `.tbss` (`PT_TLS`), an `awx` section, a custom `.note.nisse`, a 1 MiB trailing blob | `[ OK ]` | empty; drop `-z noexecstack` and all six read `nx`, so gate 5 also looks at RWX `PT_LOAD`, not only `PT_GNU_STACK` |
| `hd1`, `hd2`, `hd3` | file carries **no** syscall instruction at all (`ops=(0,0,0)`), the whole open/read/write body lives in the NOBITS page as `syscall`; `hd2` first writes a literal `Z`, `hd3` also dups `/dev/stdout` | `[ OK ]` | empty, although the same file prints `LOCAL-GATE-OK` on this machine |

Response headers are the same for every shape (`server: NisseScan/7.0 Python/3.12.16`,
`x-deployment-id`, `x-team-id: 38`, `x-terminal-id: ctf`), so there is still no second
channel besides the reply text.

### What the timing settles

The reply arrives in about 0.105 s whether the process spins a million times or three
billion, sleeps 25 s, or writes two million times. The service therefore reads the
captured stream **once, immediately**, and does not wait for the run. That single fact
covers every empty stdout so far: one burst write, a write loop, and ten different
interpreters that all print on their own are indistinguishable.

So the question is no longer which syscall form prints. It is how to have bytes sitting
in the capture when the service looks.

### Next step

Get a run that is still writing when the service reads, and one that is long-lived:
`yes`-style continuous output, a run that writes before the dynamic loader is asked
for anything, and a shape whose first instruction is the write.

## Round 14 — output channels, one variable per upload (21:06–21:14)

Every write route that had been tried sat in the file-backed page or in a body that
could die at the first fault. This round separated the routes that could not fail from
the descriptors that could.

| Upload | Shape | Category | What came back |
| --- | --- | --- | --- |
| `af0`, `af1` | hidden body installs a handler for SIGILL and SIGSEGV, then writes one letter per call form: `sysenter`, `syscall`, `int $0x80`, the vsyscall page | `[ OK ]` | empty, so no single form reaches the capture |
| `af2`, `af3` | as `af0`/`af1` but the handler also covers SIGBUS, SIGFPE and SIGSYS, the fault a seccomp filter raises | `[ OK ]` | empty with all four forms still attempted |
| `fa0`, `fa1` | read the flag once, then offer its first byte to every descriptor 0-1023 and 1024-2047, `syscall` and `sysenter` per descriptor | `[ OK ]` | empty, so no descriptor up to 2047 is the captured stream |
| `big` | one `write` of 4096 `A`, to beat a pipe that is read only once | `[ OK ]` | empty |
| `dv1`..`dv6` | open candidate channels by name and write one distinct character into each: `/dev/null`, `/dev/console`, `/dev/tty`, `/dev/stdout`, `/dev/stderr`, `/proc/self/fd/1`, `/proc/self/fd/2` | `[ OK ]` | empty; `dv6_t` prints `35` on this machine, so the shape is sound |
| `ml1` | the one `DT_NEEDED` names a library the image lacks | `[ OK ]` | empty, so stderr is not merged into the reply |
| `cw1` | handlers installed, flag read, then 400 000 consecutive writes of its first byte | `[ OK ]` | empty |
| `ex0`, `ex1`, `ex7` | leave with exit status 0, 1 or 7, to see whether the status is reported | `[ OK ]` | identical replies, so the status is not an oracle |
| `sg_now`, `sg_sysvhash`, `sg_both`, `sg_sepc`, `sg_prop`, `sg_origin`, `sg_pie`, `sg_sframe`, `sg_buildid` | `DT_FLAGS(NOW)`, sysv or both hash styles, separate code segments, `PT_GNU_PROPERTY` from IBT and shadow stack, `DF_1_ORIGIN`, PIE, SFRAME, build-id note | `[ OK ]` | every one accepted, every one 53 bytes |
| `sg_bigpage` | 2 MiB page alignment, which inflates the file | `For stor en pakke til nissens slæde (max 4 MB).` | a **sixth rule** outside the five gates: the package must be at most 4 MB |

Two rules outside the five gates are now recorded, both read before or after them:

- A package that does not begin with the ELF magic for Linux x86-64 gets
  `Det ligner ikke en ELF-binary. Send en Linux x86-64 binary.` with no category line.
  A 60-byte truncated ELF still passes as an ELF and is refused `dynamic_link`.
- The package may not exceed 4 MB.

The instance answers `GET /` with an ASCII nisse banner that says `POST /scan` takes the
raw body and that **the scanner's own stdout is returned directly**, and
`PS: Udgående netværk er blokeret -- ingen hjemkald muligt`. Every path answers the same
banner, so `/scan` is the only route besides the root.

Builder changes this round, all in `tmp/c11/buildmem/main.go`:

- `-defs NAME=value,...` passes defines to both the body and the host compile, so one
  assembly file can be swept over a range (descriptor ranges, counters).
- The body is now assembled with `-x assembler-with-cpp`, so `#if` in a body file works.
  Before this, `#if`/`#else` were read as comments and both branches were emitted.
- `-lib NAME` chooses the single extra `DT_NEEDED`, with `-Ltmp/c11/lib` added so a
  name the image lacks can still be linked.
- `-ld "…"` appends any extra linker flags, which is how the segment sweep above was run.

## Round 15 — solved: the needed library decides whether the write survives (21:14–21:15)

The sweep that found the 4 MB rule also tested `DT_NEEDED` counts. Two of those uploads
came back with a character, and the character was the body's own tag:

| Upload | The one extra `DT_NEEDED` | Reply |
| --- | --- | --- |
| `nd2` | `libz.so.1` plus `libm.so.6` | `Q` |
| `nd3` | `libz.so.1` plus `libm.so.6` plus more | `Q` |
| `sg_now` | `ld-linux-x86-64.so.2` (the previous recipe) | empty |

So the rule that had hidden behind gate 2 is **which** library the one `DT_NEEDED`
names. When it names the loader itself, the run is accepted and its stdout is lost.
When it names a library the loader actually has to map, the body's `write` of
`/root/flag.txt` arrives in the reply.

The solving build, with the generated body (open, read, write, exit through `syscall`):

```sh
./bin/buildmem -form 1 -htag=false -lib libz.so.1        # or -lib libm.so.6
./bin/up "$(cat tmp/c11.url)" tmp/c11/pv/fl2_t
```

```
[ OK ] Binary godkendt og kørt. 🎄
--- stdout ---
NC3{sn3dig_elf_crypt3r_bypass3s_nissens_av_scanner}
```

Read three times with the same result (`fl2_t` twice, `ct2_t` with `libm.so.6` once), and
`-Wl,-z,now` with `libz.so.1` behaves the same. Submitted 2026-12-01 21:15Z, `Correct`.

### What mattered

Thirteen rounds of write-side variation (four call forms, four write modes, a
2048-descriptor sweep, named devices, a 4 KiB burst, a continuous writer) all read empty.
The variable was on the *load* side: the single `DT_NEEDED` had to name a real library.
