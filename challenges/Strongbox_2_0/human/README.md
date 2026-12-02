# Strongbox 2.0 — findings and evidence

Misc, 808 pts, CTFd id 45. An undercover nisse, "Vera C.", smuggled back a
VeraCrypt container and a Tokyo subway route map.

Status: the outer container is open. The flag is inside a second container that
needs a second password, and that password is what the image work is aimed at.

## 1. The outer container is open

Password, read directly off the route map:

```
E02F12E03E04E05E06T06Y13N10N11M22
```

It is a metro trip written as the station-number badges the map prints next to
each name. The map carries exactly one handwritten note, at the bottom left,
reading "Higashi-shinjuku - Korakuen E02F12...", which names the trip: start at
Higashi-shinjuku (`E02 F12`), ride the Shinjuku line east through the
single-badge stations `E03 E04 E05`, arrive Iidabashi (all four badges
`E06 T06 Y13 N10`), change lines, arrive Korakuen (`N11 M22`).

Verified: header CRC `8fdf7a48` and key area CRC `7b963187` both match.

Header fields: version 5, hidden volume size 0, volume size 8126464, encrypted
area start 131072, sector size 512. Four header slots exist, but 65536 and
8323072 are only backups of 0 and 8257536, so there is one volume and no hidden
volume inside it.

Evidence: `images/map-note-left.png` and `images/map-note-right.png` are the
handwritten band; `images/tokyo-subway-route-map.jpg` is the whole map.

## 2. What the opened volume holds

`files/volume.img` is the decrypted outer volume, read from container offset
131072. Its FAT16 root has 17 populated entries and three real files:

| File | Size | Notes |
|---|---|---|
| `System Volume Information/WPSettings.dat` | 12 B | VeraCrypt cache id, `5ffe8292be00cf33` |
| `inner_sanctum` | 6291456 B | a second VeraCrypt container — the lock still shut |
| `PROGRESS.JPG` | 219434 B | the stego carrier, see section 3 |
| `strongbox_2.0.jpg` (deleted) | 243872 B | a visible 62766-byte JPEG plus a 181106-byte tail |

Copies: `files/WPSettings.dat`, `files/inner_sanctum.bin`, `files/PROGRESS.JPG`,
`files/strongbox_2.0.jpg` (the visible part) and `files/strongbox_2.0.tail.bin`
(the appended part).

`WPSettings.dat` is ordinary VeraCrypt furniture: a four-byte size field then an
eight-byte hidden-volume cache identifier. Its bytes were tried as the inner
password, with and without the size prefix, without effect.

## 3. progress.jpg carries hidden data

`files/PROGRESS.JPG` is not an ordinary JPEG.

| Offset | Segment |
|---|---|
| 0 | SOI |
| 2 | APP0 JFIF |
| 20 | APP1 XMP, written by ExifTool 12.76 |
| **2976** | **unnamed 138-byte field: about 97 high-entropy bytes, then 41 `*`** |
| 3114 | SOF0: 8-bit, 1024x1024, 4:2:0 |
| 3133 | Huffman table, standard luma DC |
| 3166 | Huffman table, standard luma AC |
| 3349 | SOS, then the scan |

Three things follow from that layout:

- The 138-byte field sits between segments. Segments carry their own length, so a
  parser walks past the field: libjpeg reports "Corrupt JPEG data: 138 extraneous
  bytes before marker 0xc0" and continues. The `*` padding says fixed-width
  record, the same style as the station-number field on the map.
- The file has **no quantisation table** at all, so viewers fall back to the
  standard table.
- The first EOI is at byte 187300, leaving **32132 bytes appended** after the
  picture, and SOI-like markers also occur at 3570, 127746 and 143755.

Decoded image: `images/progress-decoded.png` is the whole 1024x1024 picture,
`images/progress-decoded-centre-zoom.png` is the centre at 4x. It is a smooth
gradient overlaid with a regular 16-pixel lattice. `images/progress-chroma-blue.png`
and `images/progress-chroma-red.png` are its two chroma planes: blue varies
strongly while red is nearly flat, so if the payload is per-block it is in blue.

`files/progress-field.bin` is the 97-byte payload of that private field, without
the star padding.

## 4. The two carved JPEGs

Neither is a directory entry; both were recovered by scanning for JPEG start
markers in `volume.img`.

`files/strongbox_2.0.jpg` is the visible part of the deleted file, at volume
offset `0x642400`. It is 62766 bytes and ends cleanly at its EOI. Between its XMP
segment and its first table it carries a **373-byte marker-less field**, saved as
`files/strongbox_2.0-field.bin`, and the tail of that field is a standard chroma
DC and AC Huffman pair — the tables the first file's scan needs. The two files
supply each other.

`files/cand1-app1.bin` is the payload of the third JPEG, `cand1.jpg`, carved at
volume offset `0x31bccd`. That file opens with a private APP1 (`FF A1`) rather
than the usual JFIF or Exif segment, and its 22187-byte payload measures 7.996
bits of entropy per byte.

## 5. What has been tried on the inner container, all negative

- Trip lists generated from the map's badges: 30676, 65000, 182602 and 3681876
  candidates, including intra-station orderings and line transfers, validated
  against the known-good outer chain.
- 21454 ordered station pairs from the 220 station complexes, and station-name
  lists.
- The JPEG-derived strings above, and the same lists combined with the JPEGs as
  keyfiles.
- Alternate PBKDF2 hash and iteration pairs, as a separate search dimension.
- Header offsets 0, 65536, 6160384 and 6225920 for the inner container, plus
  cluster-aligned sweeps across `volume.img` from 51200.

The candidate generator and the parallel tester used for those passphrase attempts are not in
this repo. VeraCrypt hashes every candidate with PBKDF2-SHA512 at 500000 iterations, and the
tester reached about 107 candidates per second on this machine, so the 805-candidate trip-code
list built from the note costs a few seconds while the largest list tried, 3681876 trip
candidates, is near ten hours. Nothing under `tools/` sweeps a passphrase:
`tools/python/vcread.py` takes one passphrase as an argument and tests it once.

## 6. Where things live

| Path | Contents |
|---|---|
| `raw/misc_strongbox-2-0.zip` | the challenge download: the container `strongbox2.0` and `Tokyo Subway Route Map.jpg` |
| `human/` | this folder: the writeup, plus the images and files beside it |
| `human/files/` | the two JPEGs carved at their true FAT sizes, the decrypted `volume.img`, `inner_sanctum.bin`, the two 138-byte DQT-slot fields, the two post-scan tails, the 141-byte XMP payload, `WPSettings.dat` |
| `human/images/` | the map note crops and the decoded renders |
| `tools/python/` | the JPEG analysis, one script per question. Its README says what each one measures and how to run them |
| `tools/go/` | the Go tools: `vcwalk`, `vctrans`, `vclines`, `xprobe`, `probe`, `aead`, `xaead`, `xc`, `j2p`, `jsteg`, `mapmerge` |

Each tool folder is its own Go module, because a Go import path cannot contain the Danish
letters in this folder's name. Build one with
`cd tools/go/vcwalk && go build -o ../../../../bin/vcwalk .`.

## Session 2 findings (2026-12-02)

### The two JPEGs split one header
Carved at their true FAT sizes from `volume.img`:

| file | volume offset | size | carries | scan starts | MCUs | bytes used |
|---|---|---|---|---|---|---|
| `PROGRESS.JPG` | 6342656 | 219434 | luma DHT: 31 B Tq 0x00 @3133, 181 B Tq 0x10 @3166 | 3349 | 4096 | 210016 |
| `strongbox_2.0.jpg` | 6562816 | 243872 | chroma DHT: 31 B Tq 0x01 @3723, 181 B Tq 0x11 @3756 | 3939 | 4096 | 209858 |

Both are missing their DQT and both are missing the SOS marker bytes. `inner_sanctum` ends exactly at 6342656. Decode either scan with luma tables from PROGRESS, chroma tables from SB2 and standard quantizers.

`cand1.jpg` and `cand2.jpg` were earlier truncated carves of these two files and are not
kept; `PROGRESS.JPG` and `strongbox_2.0.jpg` in `human/files/` are the full carves.

### SB2 hides a two-layer base64 payload in its XMP
The XMP packet (3326 B, ExifTool 12.76 boilerplate) contains exactly one run of base64 alphabet, 259 bytes at packet offset 486: 256 characters plus one leading character. Layer 0 decodes to 191 bytes that are themselves base64 text; layer 1 decodes to a 141-byte binary payload.

- 141-byte payload: entropy 6.67 bits/byte, 109 distinct values, nibble entropy 7.96, IoC 0.0035 (random is 0.0039, English 0.066) - uniform, so ciphertext or compressed data.
- Alternate alignment of the same block gives a 26-byte payload (4.55 bits/byte, 24 distinct values).
- Files: `xmp_l0.txt`, `xmp_l1.txt`, `xmp_b64_0.bin` (26 B), `xmp_b64_1.bin` (141 B), `xmp_pw.txt`.
- Negative: zlib, deflate, gzip, bz2, lzma, xz, zstd; AES-CBC/CTR/ECB/CFB/OFB and ChaCha20 under master key, tweak key, SHA-256 of the outer password, PBKDF2-SHA512/500000 of it, SHA-256 of the blob; repeating-key XOR up to key length 24.
- Negative as credentials: the payload and both layers as VeraCrypt passwords on slots 0-3, and the 141-byte payload as keyfile with a 2000-word list (8976 candidates).

### The 138-byte fields and the missing DQT
Each file carries one marker-less 138-byte field in the slot where the DQT belongs, after the APP1/XMP packet and before the SOF. The size matches a DQT exactly: the SOF0 declares three components using Tq 0, 1 and 1, so two 8-bit tables are needed, and one 8-bit DQT block is 2 marker + 2 length + 1 Pq/Tq + 64 values = 69 bytes; two blocks = 138.

| file | field | marker before | marker after |
|---|---|---|---|
| `PROGRESS.JPG` | 2976..3114 | APP1/XMP, len 2954, ends 2976 | `FF C0 00 11` SOF0 at 3114 |
| `strongbox_2.0.jpg` | 3566..3704 | 216-byte pocket after XMP (3350) | 19-byte rising staircase, then `FF C4` DHT at 3723 |

The field bytes do not parse as DQT: block starts are `9E 58 A8 A8 B0 82` and `9A C7 98 BA F4 57`, where `FF DB 00 43 00` and `FF DB 00 43 01` belong. Writing the proper headers over the field and letting libjpeg decode gives a valid file, but every candidate scores within a factor of two, so the field is a payload occupying the DQT slot rather than the surviving quantizer. The usual Annex K default pair renders best:

| quantizer for SB2 luma | smoothness |
|---|---|
| standard Annex K | 5444 |
| field at `field[5:69]` | 26916 |
| field at `field[74:138]` | 33700 |
| field at `field[0:64]` | 46466 |

The 216-byte pocket in front of SB2's field is exactly 33 + 183, the size of a luma DHT pair, but no offset in it satisfies the Kraft equality, so it is entropy data, not tables.

Inside SB2's scan, at file offset 76703, a `FF FE` pair looks like a comment marker declaring a 50023-byte payload. It is not a marker: the same bytes occur inside the decoded scan at scan offset 72768, so the pair is chance data and the region it seems to introduce is ordinary scan continuation, already consumed by the MCU walk. The genuine leftover is therefore only what follows the last MCU.

| file | scan | bytes after the final MCU | entropy |
|---|---|---|---|
| `PROGRESS.JPG` | 3349 + 210016 | 6069 (`prog_tail.bin`) | 7.961 |
| `strongbox_2.0.jpg` | 3939 + 209858 | 30075 (`sb2_tail.bin`) | 7.984 |

Each file holds 4096 MCUs, which is the complete 1024 by 1024 frame at 4:2:0, so these tails are extra data rather than missing image: entropy 7.98, index of coincidence 0.0040, no `FF D8` anywhere in them, no repeating 32-byte block, and no periodicity out to lag 16.

Repaired renders:
 `images/prog-normalised.png` and `images/sb2-normalised.png` (percentile stretch rather than clipping, since the DC range runs to about 15000).

### The two pictures are the same picture

Decoding both files with the standard tables gives 4096 MCUs each, and their quantised
coefficient statistics match to within noise:

| statistic | `PROGRESS.JPG` | `strongbox_2.0.jpg` |
|---|---|---|
| luma blocks | 16384 | 16384 |
| DC blocks non-zero | 11516 | 11499 |
| position (1,0) non-zero | 9747 | 9719 |
| position (0,1) non-zero | 8152 | 8216 |
| mean absolute AC | 1.1 | 1.1 |

So the pair is one image stored twice, one copy carrying the luma Huffman tables and the
other the chroma tables, rather than two different views. Chroma planes rendered with a
percentile stretch: `sb2q_Cb_norm.png` and `sb2q_Cr_norm.png` show diagonal texture, Cb
carrying about twice the AC energy of Cr (6.0 against 2.9 non-zero coefficients per block).

### Headers still to be matched

| object | offset | keydata CRC | note |
|---|---|---|---|
| outer container | 0 | `8fdf7a48` | opened by the station-code password |
| outer container | 8323072 | `232863ba` | backup header, size − 65536, never tried |
| `inner_sanctum.bin` | 0 | `8176cb3b` | tier-1 and tier-2 sweeps running |
| `inner_sanctum.bin` | 65536 | `a60e3331` | |
| `inner_sanctum.bin` | 131072 | `b7714fe4` | |

`WPSettings.dat` is the stock 12-byte Windows wallpaper record: `0c 00 00 00` then the
8-byte value `5ffe8292be00cf33`, which as a FILETIME reads 1719-04-21. It carries no clue.

### Marker census and the bytes after the scan

Only the leading markers are real. Everything after the start of scan reads as entropy
until a chance `FF` pair is hit, so a marker list taken naively is misleading.

| `PROGRESS.JPG` | offset | declared length | | `strongbox_2.0.jpg` | offset | declared length |
|---|---|---|---|---|---|---|
| APP0 JFIF | 2 | 16 | | APP0 JFIF | 2 | 16 |
| APP1 XMP | 20 | 2954 | | APP1 XMP | 20 | 3328 |
| (field) | 2976 | 138 | | (pocket) | 3350 | 216 |
| SOF0 | 3114 | 17 | | (field) | 3566 | 138 |
| DHT Tq 0 | 3133 | 31 | | DHT Tq 1 | 3723 | 31 |
| DHT Tq 1 | 3166 | 181 | | DHT Tq 11 | 3756 | 181 |
| scan | 3349 | 210016 B | | scan | 3939 | 209858 B |

The first chance pair in `PROGRESS.JPG` is `FF A3` at 3882 claiming 28320 bytes; in
`strongbox_2.0.jpg` it is `FF 16` at 3428 claiming 14916. Eight more follow in each file,
none of them a real table or frame, and the last `FF D9` found is at 132911 and 214818
respectively, well before the end of file, so neither file terminates with an EOI. The
marker pairs are therefore statistics of the compressed stream, not structure.

What remains after the decoded scan is still high entropy, which is what a partially
recovered scan looks like when the remaining MCUs are decoded against the wrong tables:

| file | scan ends | bytes after it | distinct | entropy |
|---|---|---|---|---|
| `PROGRESS.JPG` | 213365 | 6069 | 256 | 7.961 |
| `strongbox_2.0.jpg` | 213797 | 30075 | 256 | 7.984 |

`sb2_tail.bin` and `prog_tail.bin` hold these two regions.

### Other structure
- Free space beyond the JPEGs holds one structured pocket: a FAT16 directory fragment at 6820864 with `.`, `..` and `DESKTOP.INI` (cluster 216, 129 bytes) whose data at 6821888 is the standard Windows Recycle Bin `desktop.ini`. Only one FAT16 BPB exists in the volume (the outer one at 0), so this is leftover Windows metadata, not a hidden volume.
- Inner container key slots 1, 2 and 3 each took 2322 candidates with no hit; slot 0 was swept earlier.
