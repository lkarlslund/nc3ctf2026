# Støvledans — writeup

| | |
| --- | --- |
| CTF | NC3CTF 2026 |
| CTFd id | 18 |
| Category | Forensics (tag hard) |
| Difficulty | hard |
| Points | 984 (dynamic) |
| Flag | `NC3{gl3m_th3_tr0uble_4nd_7he_b0vl}` |

Solved by teammate Allan; this writeup reconstructs the chain from the artifact and
re-verifies it with `bin/stovle`.

## Premise

"Someone has bundled all their shoes together in one long *extended* kæde." The artifact is a
single disk image, `stoevledans.img`: 483840 bytes = 945 sectors of 512, with one partition
whose type is `0x0f` — an **extended** partition, starting at sector 1 and spanning 944.
That is the pun: the shoes are chained through the extended partition's linked list.

## What is in the image

- Sector 0: MBR, one entry, type `0x0f`, start LBA 1, 944 sectors.
- 272 extended boot records (EBRs). Each carries the same 355-byte filler text
  ("That's a very good partition, Hansi. Maybe we can use that in another afsnit..."), so the
  text identifies a shoe but says nothing about its order.
- Each EBR has two partition entries, and those 14 bytes are the only bytes that differ
  between shoes:
  - entry 0: the shoe's own drive, type `0xda`, one sector at EBR+1
  - entry 1: the next EBR, type `0x0f`

## Following the kæde

The next-EBR pointer in entry 1 is relative to the **partition start**, not to the EBR that
holds it. Taking it as an absolute LBA gives a chain of two and stops; taking it relative to
sector 1 walks all 272 shoes and ends where entry 1 is zero:

```
shoe 0: ebr=1   → next rel 147 → ebr=148
shoe 1: ebr=148 → next rel 434 → ebr=435
shoe 2: ebr=435 → next rel 680 → ebr=681
...
shoe 271: ebr=290 → entry 1 empty, end of chain
```

## "Can it boot?"

Every EBR ends in `0x55 0xAA` at offset 510, so the signature does not discriminate. What does
is the **boot indicator** byte at offset 0 of entry 0, the classic active flag: `0x80` for a
shoe that can boot, `0x00` for one that cannot. Across the chain, 145 of 272 shoes are active.

Read those flags in chain order as bits, most significant bit first, and the 272 bits are
exactly 34 ASCII bytes:

```
01001110 01000011 00110011 01111011 ...
NC3{gl3m_th3_tr0uble_4nd_7he_b0vl}
```

## Tool

`bin/stovle` (source `challenges/Støvledans/solver/stovle/main.go`, stdlib only):

```sh
GOPROXY=off go build -o bin/stovle ./tmp/stovle
./bin/stovle challenges/Støvledans/work/forensics_stovledans/stoevledans.img
```

```
partition starts at sector 1, image has 945 sectors
chain: 272 shoes, 145 can boot
boot bits as ascii: NC3{gl3m_th3_tr0uble_4nd_7he_b0vl}
```

`-json` emits the whole walk — per shoe: EBR sector, logical sector, partition type, next
pointer, whether the sector carries the `0xAA55` signature, and the filler text.

## What mattered

- The order lives only in the EBR link field, and reading it relative to the partition start is
  what turns a set of 272 identical sectors into a sequence.
- The obvious "boot" test (the `0xAA55` word) is constant, so it is a decoy; the boot indicator
  of the shoe's own partition entry is the payload.
- The count is the hint that the bits are the flag: 272 shoes × 1 bit = 34 bytes, and the first
  byte is already `N`.

## Artifacts

- Image: `challenges/Støvledans/raw/forensics_stovledans.zip` → `stoevledans.img`
- Extracted: `challenges/Støvledans/work/forensics_stovledans/stoevledans.img`
- Tool: `challenges/Støvledans/solver/stovle/main.go` → `bin/stovle`
- Notes: `challenges/Støvledans/notes.md`
