# Strongbox 2.0 — writeup

| | |
| --- | --- |
| CTF | NC3CTF 2026 |
| CTFd id | 45 |
| Category | Misc |
| Points | 808 (dynamic, at capture) |
| Status | Three normal volumes and one hidden volume opened |
| Flag | Pending OpenPGP decryption |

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
terms `0, 1, 1, 2, 3, 5, 8, 13, 21, 34, 55, 89, 144`. Direct file offsets and a
short list of Steghide passphrases derived from the sequence yielded no key
fragment. The next milestone is to recover the subkey, confirm its ID against the
message, and decrypt the plaintext.

## Artifacts

- [Working notes](notes.md)
- [Recovered artifacts by stage](work/recovery)
- [Corrected extractor source](work/strongbox/vcread/main.go)
