# Nissehemmeligt — notes

Challenge 52, Reversing, 694 points (dynamic), tags `insane` and `cursed`.
14 of 50 accounts had solved it at the time of writing.

## What the handout is

`rev_nissehemmeligt.zip` holds one file, `rev_nissehemmeligt/ekstra_sikker`,
139,840 bytes. It is a 64-bit PIE ELF, **not stripped**, 54 symbols, and it has
**no DWARF sections at all** — no source lines, no types, no local names. The
only trace of the build is `.comment`: `GCC: (Debian 15.2.0-7) 15.2.0`, and the
string `main.c`.

The zip is clean: two entries, a zero-length directory and the file itself,
comment length 0, and the end-of-central-directory record plus its comment ends
exactly at the file size. No trailing bytes, no second file.

## Nothing is appended after the ELF

The file is `0x22240` bytes. The ELF header says `e_shoff = 0x21a80` with 31
sections of 64 bytes, so the section header table occupies `0x21a80..0x22240`
and ends exactly at the file size. **Trailing bytes after the section table:
zero.** The 326 nonzero bytes that sit after the last section (`0x21a7c`) are
the section header table itself, not extra data. The two gaps inside the LOAD
segments (`0x1f245..0x20000` and `0x20408..0x20dd0`) are all-zero padding.

So there is no appended payload, no second file, no zip comment and no overlay.

## Symbol layout

| Symbol | Address | Size |
| --- | --- | --- |
| `sha256_blok` | `0x11b9` | 956 |
| `sha256` | `0x1575` | 546 |
| `main` | `0x1797` | 490 |
| `sikker_kode_01` | `0x1981` | 11557 |
| `sikker_kode_02` | `0x46a6` | 7938 |
| `sikker_kode_03` | `0x65a8` | 11126 |
| `sikker_kode_04` | `0x911e` | 11639 |
| `sikker_kode_05` | `0xbe95` | 17209 |
| `sikker_kode_06` | `0x101ce` | 14893 |
| `sikker_kode_07` | `0x13bfb` | 11497 |
| `sikker_kode_08` | `0x168e4` | 14502 |
| `sikker_kode_09` | `0x1a18a` | 11855 |
| `sikker_kode_10` | `0x1cfd9` | 8802 |
| `flag_sha256` | `0x20020` | 32 |
| `K256` | `0x20040` | 256 |

`.text` is `0x10d0..0x1f23b` (123,243 bytes). The ten modules are 96 % of it.

## `.rodata` is fully accounted: 694 of 694 bytes

| Range | Bytes | What |
| --- | --- | --- |
| `0x20000..0x20004` | 4 | `_IO_stdin_used` |
| `0x20004..0x20020` | 28 | zero padding to align `flag_sha256` |
| `0x20020..0x20040` | 32 | `flag_sha256` |
| `0x20040..0x20140` | 256 | `K256`, the 64 SHA-256 round constants |
| `0x20140..0x20177` | 55 | the banner rule, plus alignment padding |
| `0x20177..0x201a0` | 41 | `NISSERNES SIKKERHEDSAGENTUR (NSA)` |
| `0x201a0..0x201d0` | 48 | `Flagtjekker v2.0 - nu med EKSTRA SIKKER KODE` |
| `0x201d0..0x201f8` | 40 | `Klassifikation: NISSEHEMMELIGT` |
| `0x201f8..0x2022a` | 50 | `Initialiserer %d sikkerhedsmoduler... OK (%08x)\n\n` |
| `0x2022a..0x20231` | 7 | `Flag: ` and its NUL |
| `0x20231..0x20234` | 3 | `\r\n\0`, the `strcspn` delimiter set |
| `0x20234..0x20238` | 4 | alignment padding |
| `0x20238..0x20278` | 64 | `Adgang givet. Nisse-Nora nikker anerkendende. Glædelig jul!` |
| `0x20278..0x202b6` | 62 | `Adgang nægtet. Hændelsen er indrapporteret til julemanden.` |

There is no hidden payload. Every other section is equally clean: `.data` is 16
bytes, `.bss` 32, `.comment` the GCC string, `.init_array` one entry
(`frame_dummy`), `.fini_array` one entry (`__do_global_dtors_aux`).

## `main`, decompiled

```c
setvbuf(stdout, NULL, _IOLBF, 0);
puts(banner); puts(NSA); puts(FLAGTKHECKER); puts(KLASSIFIKATION); puts(banner);

ebx = sikker_kode_01(0x2413);
ebx ^= sikker_kode_02(0x2414);
ebx ^= sikker_kode_03(0x2415);
ebx ^= sikker_kode_04(0x2416);
ebx ^= sikker_kode_05(0x2417);
ebx ^= sikker_kode_06(0x2418);
ebx ^= sikker_kode_07(0x2419);
ebx ^= sikker_kode_08(0x241a);
ebx ^= sikker_kode_09(0x241b);
ebx ^= sikker_kode_10(0x241c);

printf("Initialiserer %d sikkerhedsmoduler... OK (%08x)\n\n", 10, ebx);
printf("Flag: ");
fgets(line, 0x80, stdin);
line[strcspn(line, "\r\n")] = 0;
sha256(line, strlen(line), digest);
if (memcmp(digest, flag_sha256, 32) == 0) puts("Adgang givet...");
else                                      puts("Adgang nægtet...");
```

Both outcome messages are printed **after** the compare, so the binary is an
exact oracle: "Adgang givet" means the line hashed to `flag_sha256`.

`ebx` is a running XOR, not a buffer of ten chunks. The ten partial values are
`8000c668, 000c66e0, a745cbdf, 69def396, 67e8000c, 000c6840, c0006344,
68f0000c, 948000c6, c2d3f2d8`, and their XOR is `d7d061db`, the value the
binary prints. None of them reads as text.

`flag_sha256` = `4fdcc6c1ee2c85a8a3463d391243426dce0344a1f53ba87cc55298f5372021e2`.
`sha256` and `sha256_blok` are the standard algorithm: standard IV, standard
padding, the standard rotate set, and `cmp tail,0x37; jbe` to skip the padding
branch. Verified against the disassembly.

## The ten modules: the maze

Each module has the same shape, and it is a maze in three stages:

1. **Entry.** `mov eax,edi` (the input) and `xor ecx,ecx`.
2. **Decision tree.** A chain of `test eax,<mask>` / `jne <target>` nodes.
   Module 1 has 28 of them over 19 distinct bit positions; the counts per module
   are 28, 23, 28, 28, 41, 37, 28, 37, 28, 23.
3. **Leaf and chain.** A leaf is `movabs R,<const>` then `add ecx,eax` then
   `jmp <next>`. The next blocks repeat that, so one path walks a long chain of
   `movabs`/`add`/`jmp` blocks. Module 1's chains run 11 to 75 blocks.
4. **Rotate tail.** The chain's last `jmp` lands in a block of `rol ecx,<n>`
   instructions. Module 1 has 28 of them; each path runs 4 to 5 of them and
   then `mov eax,ecx; ret`.

The constants are the maze's walls: module 1 holds 765 of them, and the ten
modules together hold **8,013 distinct 32-bit constants**. Per module:

| Module | Constants | Decision nodes | Text bytes |
| --- | --- | --- | --- |
| `sikker_kode_01` | 765 | 28 | 11557 |
| `sikker_kode_02` | 514 | 23 | 7938 |
| `sikker_kode_03` | 733 | 28 | 11126 |
| `sikker_kode_04` | 772 | 28 | 11639 |
| `sikker_kode_05` | 1144 | 41 | 17209 |
| `sikker_kode_06` | 992 | 37 | 14893 |
| `sikker_kode_07` | 761 | 28 | 11497 |
| `sikker_kode_08` | 962 | 37 | 14502 |
| `sikker_kode_09` | 790 | 28 | 11855 |
| `sikker_kode_10` | 580 | 23 | 8803 |

### The ten modules are one generated family

Every module obeys the same invariant, which is what shows they came from one
generator with a size parameter:

| Module | `test` | `rol` | `jne` | `test - rol` | `test - jne` |
| --- | --- | --- | --- | --- | --- |
| 01 | 28 | 28 | 26 | 0 | 2 |
| 02 | 23 | 23 | 20 | 0 | 3 |
| 03 | 28 | 28 | 26 | 0 | 2 |
| 04 | 28 | 28 | 26 | 0 | 2 |
| 05 | 41 | 41 | 38 | 0 | 3 |
| 06 | 37 | 37 | 32 | 0 | 5 |
| 07 | 28 | 28 | 26 | 0 | 2 |
| 08 | 37 | 37 | 32 | 0 | 5 |
| 09 | 28 | 28 | 26 | 0 | 2 |
| 10 | 23 | 23 | 20 | 0 | 3 |

`test` and `rol` counts are always equal, and every module has exactly two
`mov` and one `ret`. So the module size is the only thing that varies: N
decision nodes, N rolls, and N minus two, three or five conditional jumps.
That is a generator emitting the same maze shape at ten different sizes, which
is why the whole 96 % of `.text` can be understood from one function's shape.

## The decompilation

Every add in every chain targets `ecx`, and the operand is either `eax` (the
input) or a constant loaded by the preceding `movabs`. So for a given input the
module computes

```
f(x) = rol_seq( sum of the chain's eleven addends )
```

where the eleven addends and the rotate sequence are both fixed once the
decision tree has chosen a path. Verified over 4,000 random module-runs with
zero mismatches.

The path is a function of the tested bits only: over 20,000 random inputs, no
two inputs sharing the same tested-bit pattern ever took different paths.

Module 1 on the input `main` actually uses, `x = 0x2413`:

```
add ecx, 0x2413   (eleven times)      -> ecx = 0x00018cd1
rol ecx, 31                          -> 0x8000c668 ...
rol ecx, 17
rol ecx, 3
rol ecx, 29
rol ecx, 15                          -> f(0x2413) = 0x8000c668
```

Modules 3, 4 and 10 take a path whose chain mixes constants with `x`, for
example `sikker_kode_03(0x2415)` adds `0x2415` twice, then `0x4aa62f9e` six
times, then `0x5be9d55b` three times.

The ten modules on the inputs `main` uses:

| Module | x | chain sum | rotate sequence | result |
| --- | --- | --- | --- | --- |
| 01 | `2413` | `00018cd1` | 31, 17, 3, 29, 15 | `8000c668` |
| 02 | `2414` | `00018cdc` | 27, 8, 23, 14, 27 | `000c66e0` |
| 03 | `2415` | `d3a2e5ef` | 16, 20, 17, 22, 22 | `a745cbdf` |
| 04 | `2416` | `ef39669d` | 24, 26, 21, 6, 7 | `69def396` |
| 05 | `2417` | `00018cfd` | 11, 23, 19, 16, 16, 30 | `67e8000c` |
| 06 | `2418` | `00018d08` | 22, 23, 23, 11, 16, 4 | `000c6840` |
| 07 | `2419` | `00018d13` | 17, 14, 14, 5, 12 | `c0006344` |
| 08 | `241a` | `00018d1e` | 18, 17, 23, 18, 28, 11 | `68f0000c` |
| 09 | `241b` | `00018d29` | 14, 5, 2, 3, 31 | `948000c6` |
| 10 | `241c` | `c6169f96` | 12, 5, 31, 19, 2 | `c2d3f2d8` |

## What the maze actually computes

The eleven addends are not a fixed table. Each one is either `x` itself or a
constant loaded by the preceding `movabs`, and **which** of the two depends on
the input's bits. Over 3,000 random inputs module 1 shows exactly five shapes:

| Shape | Share |
| --- | --- |
| `xxxxxxxxxxx` (all eleven add `x`) | 35 % |
| `xxccccccccc` | 44 % |
| `xxxcccccccc` | 12 % |
| `xxxxxxccccc` | 6 % |
| `xxxxxcccccc` | 3 % |

For module 1 the constants only appear once `x >= 0x20000`; below that every
addend is `x`. That is why the decompilation is clean for the ten inputs
`main` actually uses — `0x2413..0x241c` are all below `0x20000`, so all ten
modules run the all-`x` chain. The constants are the maze's walls, and they
only bite on inputs whose high bits are set.

The constants are functions of `x`, not fixed values: two inputs with the same
shape get different constants. The map is deterministic (same `x` always gives
the same addends) but it is not a simple arithmetic relation — `c - x` and
`c ^ x` are both irregular across samples.

`f(x) = rol_seq( sum of the eleven addends )` still holds exactly, and was
verified on 4,000 random module-runs across all ten modules with zero
mismatches.

## The input window, and what `0x2412` would mean

`main`'s ten calls are hard-coded, one per module, in order:

```
sikker_kode_01(0x2413)   sikker_kode_06(0x2418)
sikker_kode_02(0x2414)   sikker_kode_07(0x2419)
sikker_kode_03(0x2415)   sikker_kode_08(0x241a)
sikker_kode_04(0x2416)   sikker_kode_09(0x241b)
sikker_kode_05(0x2417)   sikker_kode_10(0x241c)
```

`0x2412` appears nowhere in the file as an immediate, and neither does `0x241d`.
So the window is exactly those ten consecutive values.

Read as dates, `0x2412` is 24 December and `0x2413` is 25 December — Christmas
Day. `main` therefore starts on the 25th and never touches the 24th. The
reading is tempting but the series does not stay a date: it runs to `0x241c`,
which is not a day of any month. It is ten consecutive integers, and the date
coincidence is a hex artefact rather than semantics. Running the modules over
`0x2412..0x241b` instead gives an XOR of `13e1c0ae`, which appears nowhere in
the digest.

## What is on the real path, and what is not

For each module on the input `main` uses, the path executes exactly **eleven
`add ecx,eax`** and then four to five `rol`. The constants loaded by `movabs`
are operands for those adds, so only the ones the path actually reaches matter:

| Module | adds of `x` | other `rax` ops | constants on path |
| --- | --- | --- | --- |
| 01 | 11 | 0 | 11 |
| 02 | 11 | 0 | 11 |
| 03 | 11 | 19 | 28 |
| 04 | 11 | 16 | 25 |
| 05 | 11 | 0 | 11 |
| 06 | 11 | 0 | 11 |
| 07 | 11 | 0 | 11 |
| 08 | 11 | 0 | 11 |
| 09 | 11 | 0 | 11 |
| 10 | 11 | 8 | 18 |

That is **148 constants** on the ten real paths, out of 8,013 in the binary.
Seven modules never touch `rax` at all; modules 3, 4 and 10 do, which is the
transform that produced `0x6c02242`-style values earlier.

Module 1's whole arithmetic, by destination register: 297 `add ecx`, 178
`add rax`, 174 `sub rax`, 171 `xor rax`, 28 `rol ecx`, 1 `xor ecx`. So the
module has five times more arithmetic than any single path uses. The other four
paths' worth is dead code for these inputs.

## The tested-bit sets

Across the whole binary the decision trees use **31 distinct masks**, covering
bit positions 0 to 30. **Bit 31 is never tested by any module.** Each module
tests its own subset, and all ten subsets are distinct:

| Module | bits tested | count | mask |
| --- | --- | --- | --- |
| 01 | 0,1,2,3,4,6,7,11,12,16,17,18,19,20,23,24,26,27,30 | 19 | `4d9f18df` |
| 02 | 0,2,5,6,11,13,14,15,18,23,24,25,26,27,29 | 15 | `2f84e865` |
| 03 | 0,4,5,7,8,9,12,14,15,16,18,19,21,22,24,27,29,30 | 18 | `696dd3b1` |
| 04 | 0,1,3,4,5,6,9,10,11,13,15,16,17,19,22,23,25,30 | 18 | `42cbae7b` |
| 05 | 5,6,7,8,9,11,12,13,15,17,18,19,21,23,24,25,27,28,29,30 | 20 | `7baebbe0` |
| 06 | 0,2,3,4,5,6,8,9,10,13,15,19,21,23,24,26,27,29 | 18 | `2da8a77d` |
| 07 | 0,3,4,6,7,8,9,10,13,14,15,17,19,21,27,28,29,30 | 18 | `782ae7d9` |
| 08 | 4,5,6,7,8,10,13,14,15,17,18,19,20,21,22,23,24,27,28,29 | 20 | `39fee5f0` |
| 09 | 0,1,4,5,6,7,8,9,12,14,16,17,19,20,21,23,25,26,27,29 | 20 | `2ebb53f3` |
| 10 | 0,1,4,6,7,8,9,10,11,13,14,21,23,24,25,26,28 | 17 | `17a06fd3` |

On the real path each module tests five or six of them — 5, 5, 5, 5, 6, 6, 5,
6, 5, 5, totalling 53.

## What has been tried against the digest

Every extraction I could think of, hashed against `flag_sha256`:

- The 148 path constants, as 64-bit little- and big-endian, as 32-bit, as the
  high half, under every byte shift 0 to 56, under every single bit position,
  and mod 256/128/64/32/16/8/4/2.
- The 53 rotate counts on the real paths, as characters through four alphabets,
  as a base-32 number, and per layer of the rotate ladder.
- The 53 decision masks and their bit positions, packed into bytes at 5, 6, 7
  and 8 bits, and through four base-64 alphabets.
- The ten modules' tested-bit masks, in both byte orders.
- The ten module outputs, in eight encodings, through the binary itself.
- Roughly 100 theme phrases, all 48 known CTF flags plus inner text and
  lower-cased forms, `d7d061db` in four spellings, and the digest's own hex.

None matches. The rotate tail is also worth recording on its own: it is a
five-layer ladder of 1, 2, 4, 7 and 14 nodes, and each path runs one node per
layer, so the rotate sequence is chosen by which node the chain lands on.

## The maze does not depend on what you type

`main` runs the ten modules **before** it reads the line, on the fixed inputs
`0x2413..0x241c`. Four different inputs were run through the binary — empty,
`A`, `NC3{test}`, `zzzz` — and every one printed

```
Initialiserer 10 sikkerhedsmoduler... OK (d7d061db)
```

So `d7d061db` is a constant of the program, not a function of the answer. The
user's line feeds only `sha256` and the `memcmp`.

That makes the maze a **decoy**: 96 % of `.text`, ten generated functions,
8,013 constants, and a value the program prints and then forgets. It relates to
`flag_sha256` in no way tested — not as a packed integer in four encodings, not
as a hex substring, and not through the digest's first four bytes.

The modules are also bijections on 32 bits (20,000 distinct outputs over 20,000
inputs), so every value is attainable from some input. Searching for a
meaningful one found nothing: of the 64 windows of ten consecutive inputs in
`0x2400..0x243f`, exactly one gives an XOR whose four bytes are all printable
ASCII, and it reads `QW*'`. Module 1 alone has 2,644 inputs below 200,000 whose
output is four printable bytes, and none reads as a word.

So the challenge is not to find inputs or outputs of the modules. The program
*is* the agency's reversing tool: you run `Flagtjekker v2.0`, type a line, and
it answers. The manual analysis tells you the answer is not stored anywhere;
the flag has to be produced, not read.

## Tooling

`tmp/nissehemmeligt/` holds the analysis harness:

- `build_map.py` parses `objdump -d -M intel` into `byaddr.pkl`.
- `emu.py` is a small x86-64 emulator over that map. `run(start, x)` returns
  `(status, eax, steps)`; `MODULES` and `MAIN_INPUTS` list the ten entries and
  the inputs; `chain()` reproduces `d7d061db`.

Two objdump quirks the harness works around:

- `movabs` is printed as five bytes with the last three on a continuation line
  that has an address but no mnemonic. Merging those back gives the true
  10-byte instruction, and then every byte of `.text` is covered.
- `objdump` mis-decodes some padded byte runs; the emulator snaps across gaps
  within 12 bytes.

`cmd/nissehemmeligt/main.go` is the Go solver (`-max N` brute force,
`-wordlist FILE`).

## What is still open

The flag is the SHA-256 preimage of `flag_sha256`, and the binary never writes
it down. Roughly forty themed candidates, all 48 flags from the other writeups
(also as bare inner text and lower-cased), `d7d061db` in four spellings and as
a packed 32-bit integer, and every encoding of the 8,013 constants have been
hashed or run through the oracle; all say "Adgang nægtet". No byte window of
the file hashes to the target either.

So the maze is fully understood and the flag is still unknown. The remaining
honest options are a bounded wordlist through the oracle, or moving to
challenge 53 (Lokkemad) or 26 (the web server).