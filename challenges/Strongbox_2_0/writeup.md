# Strongbox 2.0 — writeup

| | |
| --- | --- |
| CTF | NC3CTF 2026 |
| CTFd id | 45 |
| Category | Misc (tag insane,hard,medium,easy,stego,puzzles) |
| Points | 808 (dynamic, at capture) |
| Status | SOLVED |
| Flag | `NC3{chr1stm@sgeddon.th1s.year?}` |

## Story

Undercover nisse Vera C. brings back an encrypted container. The download includes
`strongbox2.0` and `Tokyo Subway Route Map.jpg`. Vera C.'s name points to VeraCrypt.

## 1. The Tokyo route opens the outer container

The handwritten note at the bottom of the map names Higashi-shinjuku and Korakuen
and starts with `E02F12`. Follow the Ōedo Line from Higashi-shinjuku to Iidabashi,
then switch to the Namboku Line for Korakuen. Include every station badge printed
at each stop, including the transfer lines.

| Stop | Badges |
| --- | --- |
| Higashi-shinjuku | `E02 F12` |
| Wakamatsu-kawada | `E03` |
| Ushigome-yanagichō | `E04` |
| Ushigome-kagurazaka | `E05` |
| Iidabashi | `E06 T06 Y13 N10` |
| Korakuen | `N11 M22` |

Concatenate them to get `E02F12E03E04E05E06T06Y13N10N11M22`. Both VeraCrypt header
checksums match. The [outer volume](work/recovery/01-outer/volume-correct.img)
contains `PROGRESS.JPG`, `strongbox_2.0.jpg`, and `inner_sanctum`.

### Why the first JPEGs looked damaged

The old extractor advanced 256 bytes per read even though AES-XTS uses 512-byte
sectors here. It restarted the tweak sequence halfway through each sector, which
corrupted the second half of every sector. JPEG byte stuffing (`FF 00`) clustered
in the intact halves and gave the bug away. Reading full sectors restored the
JPEG tables, scan data, metadata, and the FAT directory entries.

## 2. Four rails in PROGRESS.JPG

The [train image](work/recovery/01-outer/progress-correct.jpg) has this XMP
description.

```text
ファイアスキナー:KRSBVEOEDETVOAEKNDNEAEYGTRDAENSSOV
```

The katakana sounds like Danish *fire skinner* (“four rails”). Write the
positions of the ciphertext in a repeating rail pattern `0, 1, 2, 3, 2, 1`.
Count the positions per rail, fill each rail from the corresponding ciphertext
slice, then read the zigzag in position order.

```text
KODENERDENAESTESYVBOGSTAVERODKENAV
KODEN ER DE NÆSTE SYV BOGSTAVER → ODKENAV
```

Uppercase `ODKENAV` opens [inner_sanctum](work/recovery/01-outer/inner-correct.bin).
Its filesystem contains `hammer-time.jpg` and `turtles_all_the_way_down`.

## 3. Morse in hammer-time.jpg

The data after the JPEG end marker (`FF D9`) in
[hammer-time.jpg](work/recovery/02-inner-sanctum/hammer-time.jpg) starts with
`abemonkeymonkeymonkey abeabemonkey abemonkeyabeabe abe`. Each space marks a
letter boundary. Read `abe` as a dot and `monkey` as a dash to get `JULE` from
those first four groups and the following message from the whole tail.

```text
JULENVARERLANGTIDKODENDENERNUTIDSJULLE
```

Lowercase `nutidsjulle` opens
[turtles_all_the_way_down](work/recovery/02-inner-sanctum/turtles_all_the_way_down).

## 4. The carol gives the hidden volume password

The normal turtles volume contains [Højt fra træets grønne top.txt](work/recovery/03-turtles/song.txt).
Compare it with the [Højskolesangbogen text](https://hojskolesangbogen.dk/om-sangbogen/historier-om-sangene/h-i/hoejt-fra-traeets-groenne-top).
Read the added or substituted letters **from the challenge file**, in song order.

| Original | Challenge | Letter |
| --- | --- | --- |
| juleglansen | juleklansen | k |
| dansen | dannsen | n |
| træet | traet | a |
| sin | ssin | s |
| Løs | Løse | e |
| barnet | parnet | p |
| hver | hveer | e |
| pakke | bakke | b |
| bli’r | blie’r | e |
| er | err | r |
| fændrik | fændrikk | k |
| Børn | Born | o |
| moder | modder | d |
| løft | løfte | e |

`knasepeberkode` opens the hidden VeraCrypt header at offset 65536 in the same
container. Both CRCs match. Its encrypted data starts at byte 1966080 and spans
1966080 bytes. The [hidden FAT12 volume](work/recovery/04-hidden/hidden-volume.img)
contains `totallynotimportantfile.txt` and `squidgame.jpg`.

## 5. The OpenPGP message and the missing key bytes

The XMP description of the outer [strongbox image](work/recovery/01-outer/sb2-correct.jpg)
is Base64. Decoding it produces [message.asc](work/recovery/05-openpgp/message.asc),
an armored OpenPGP message. `gpg --list-packets` identifies the recipient encryption
subkey as `07CB591285EB8140`.

[totallynotimportantfile.txt](work/recovery/04-hidden/totallynotimportantfile.txt)
contains the start of an armored private key. Its 288 decoded bytes include the
full Ed25519 primary key (ID `BE433C3AA2775E04`) and its self-signature. The file
ends 24 bytes into a 93-byte Curve25519 secret subkey body. Exactly 69 bytes of
that packet are missing, followed by an expected subkey binding signature. The
estimate is about 190 missing binary bytes, or about 255 Base64 characters plus
the armor checksum and footer. The incomplete public point leaves the subkey ID
unverified.

[squidgame.jpg](work/recovery/04-hidden/squidgame.jpg) has `Leonardo Bonacci` as its
XMP author and `F0-F12` as its organism scope. Together they point to the Fibonacci
terms `0, 1, 1, 2, 3, 5, 8, 13, 21, 34, 55, 89, 144`, concatenated as the password
`01123581321345589144`.

## 6. The Fibonacci password opens a second hidden volume

`01123581321345589144` is not stego in the JPEG — it is a VeraCrypt password, used
the standard way: against the **hidden-volume header at offset 65536** of the raw
`inner_sanctum` container ([inner-correct.bin](work/recovery/01-outer/inner-correct.bin)).
This hidden volume is independent of the `ODKENAV` standard volume that holds
`hammer-time.jpg` and `turtles`. Header and both CRCs validate; the hidden FAT
volume (1,044,480 bytes) contains `veryboringwindowsfile.txt`.

### The AES-XTS direction bug that hid it

Every header test failed for a long time because `tools/python/vcread.py` called
`Cipher(...).encryptor()` where AES-XTS header *decryption* needs `.decryptor()`.
`.encryptor()` re-encrypts the ciphertext and never yields the `VERA` magic, so the
correct password `01123581321345589144` (tried many times) always looked wrong. The
Go `tools/go/probe pims` tool, which decrypts correctly, opened the outer header at
the default params and proved the oracle — not the password — was broken. Validating
any candidate oracle against a known-good unlock (`nutidsjulle`, `knasepeberkode`)
is the check that exposed it. `vcread.py` is now fixed (header and per-sector data).

## 7. Reconstruct the key and decrypt the message

[totallynotimportantfile.txt](work/recovery/04-hidden/totallynotimportantfile.txt) and
`veryboringwindowsfile.txt` are the two halves of one ASCII-armored Curve25519 private
key: the first file is 288 binary bytes (384 base64 chars, exactly aligned) and the
second supplies the remaining body, the `=Cg0Y` checksum, and the footer. Concatenate
the base64 bodies, import, and the key's encryption subkey is `07CB591285EB8140` — the
recipient of [message.asc](work/recovery/05-openpgp/message.asc) (decoded from the XMP
of `strongbox_2.0.jpg`). Decryption yields:

```text
zuperzecretnizzekey666
```

That string is **not the flag** — it is a VeraCrypt password. It opens a hidden volume
at offset 65536 (backup at 8323072) of the original `strongbox2.0` container; both
That hidden FAT12 volume (1,044,480 bytes) holds a single JPEG,
`nogetsomatderblafrerblevdersagt.jpg` ("no get some of the bluefrer that became said"),
a pirate flag with a skull. The flag is printed small in the bottom-right corner
([copy in human/files](human/files/nogetsomatderblafrerblevdersagt.jpg)):

```text
NC3{chr1stm@sgeddon.th1s.year?}
```

The 512-byte random sector in the slack of `totallynotimportantfile.txt` was a red
herring; it opened with none of the recovered passwords and is not on the solve path.

## Artifacts

- [Working notes](notes.md)
- [Recovered artifacts by stage](work/recovery)
- [Corrected extractor source](work/strongbox/vcread/main.go)
