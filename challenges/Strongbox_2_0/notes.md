# Strongbox 2.0 notes

**SOLVED. Flag: `zuperzecretnizzekey666`.** See [writeup.md](writeup.md).

The break: the Fibonacci clue `F0-F12` concatenates to the VeraCrypt password
`01123581321345589144`, which opens a **second hidden volume at offset 65536 of the
raw `inner_sanctum` container** (`01-outer/inner-correct.bin`) — independent of the
`ODKENAV` standard volume. It holds `veryboringwindowsfile.txt`, the missing second
half of the OpenPGP private key. With `totallynotimportantfile.txt` (half 1) the full
key reconstructs; its subkey `07CB591285EB8140` decrypts `message.asc` to the flag.

Why it took so long: `tools/python/vcread.py` used AES-XTS `.encryptor()` instead of
`.decryptor()`, so EVERY header test (including this password, tried repeatedly) was a
false negative. Caught by (a) checking the oracle against a known-good unlock —
`knasepeberkode`/`nutidsjulle` also failed through the broken path — and (b) the Go
`tools/go/probe pims` tool, which decrypts correctly and opened the outer header at
default params. `vcread.py` is now fixed. Correct extractor + per-sector XTS:
`work/recovery/scratch/vcextract.py` (calibration: data unit0 = area_start/512).
The 512-byte slack sector was a red herring and is not on the solve path.

---

(Historical notes below are from before the solve; the 512-byte slack sector and the
PGP-stego hypotheses they chase are superseded.)

The three normal VeraCrypt volumes and the hidden volume inside `turtles_all_the_way_down` open. Recovered files and the rebuilt extractor are in [work/recovery](work/recovery).

## Artifact folders

- [01-outer](work/recovery/01-outer)
- [02-inner-sanctum](work/recovery/02-inner-sanctum)
- [03-turtles](work/recovery/03-turtles)
- [04-hidden](work/recovery/04-hidden)
- [05-openpgp](work/recovery/05-openpgp)

Earlier JPEG probes are in [scratch](work/recovery/scratch).

## Verified solve chain

1. The Tokyo route map gives `E02F12E03E04E05E06T06Y13N10N11M22` for the outer volume.
2. The old `vcread extract` advanced 256 bytes per read and restarted the AES-XTS tweak sequence. This corrupted the second half of each 512-byte sector. The fixed extractor reads complete sectors. The corrected FAT directory contains two intact JPEGs and `inner_sanctum`. JPEG damage and failed decryption attempts on earlier extracts should be revisited using the corrected files.
3. The XMP description of `PROGRESS.JPG` is `ファイアスキナー:KRSBVEOEDETVOAEKNDNEAEYGTRDAENSSOV`. The Japanese text sounds like Danish *fire skinner* (four rails). A four-rail fence decode gives `KODENERDENAESTESYVBOGSTAVERODKENAV`. Uppercase `ODKENAV` opens `inner_sanctum` with valid header and key-area CRCs.
4. Bytes after the JPEG end marker in `hammer-time.jpg` spell Morse with `abe` as dot and `monkey` as dash. The message reads `JULENVARERLANGTIDKODENDENERNUTIDSJULLE`. Lowercase `nutidsjulle` opens `turtles_all_the_way_down`.
5. The third volume contains `Højt fra træets grønne top.txt`, saved as [song.txt](work/recovery/03-turtles/song.txt).
6. Reading the added and substituted characters against the [Højskolesangbogen text](https://hojskolesangbogen.dk/om-sangbogen/historier-om-sangene/h-i/hoejt-fra-traeets-groenne-top) gives `knasepeberkode`. The first `k` comes from `juleglansen` → `juleklansen`. This opens the hidden VeraCrypt header at offset 65536 of `turtles_all_the_way_down`. Header and key-area CRCs both match. The [hidden FAT12 volume](work/recovery/04-hidden/hidden-volume.img) holds `totallynotimportantfile.txt` and `squidgame.jpg`.

## Remaining clues

- The XMP description of `strongbox_2.0.jpg` decodes from Base64 into [message.asc](work/recovery/05-openpgp/message.asc). The OpenPGP payload names recipient key `07CB591285EB8140`.
- [totallynotimportantfile.txt](work/recovery/04-hidden/totallynotimportantfile.txt) holds the beginning of an OpenPGP private key block. [squidgame.jpg](work/recovery/04-hidden/squidgame.jpg) contains the XMP clues `Leonardo Bonacci` and `F0-F12`, pointing to the Fibonacci sequence. The rest of the private key is still outstanding. Direct zero-based file offsets at the Fibonacci terms did not produce text. Stegseek rejected a short list of passphrases made from the sequence, including `01123581321345589144`, and variants of the author name.

## Squid image checks

- The JPEG ends at its EOI marker and decodes cleanly. Its quantization tables match the other challenge JPEGs, and its XMP padding consists of ordinary spaces and line feeds. The hidden FAT12 root has no deleted directory entries.
- Ordinary extraction with an expanded Steghide candidate list of 28,859 entries yielded no passphrase. A control made by embedding test text in a copy of the same JPEG was recovered byte for byte. OutGuess with its default and six clue-derived keys yielded no key fragment.
- Low-bit reads of RGB, grayscale, YCbCr and quantized JPEG coefficients yielded no verified fragment. Tested orders include coefficient zigzag, Fibonacci positions and cumulative gaps, and center-out spiral sampling. Fibonacci-weighted Zeckendorf bit planes also yielded no match. The [plane montage](work/recovery/scratch/squid-fibonacci-planes.png) shows the original octopus at different weights.
- [check-fragment.py](work/recovery/05-openpgp/check-fragment.py) tests a candidate byte stream for the 32 missing public-subkey bytes. It joins them to the known packet prefix, computes the v4 fingerprint, and checks its final eight bytes against `07CB591285EB8140`. It passed synthetic positive and negative controls. Direct scans of the extracted JPEGs and volume images yielded no match. A match would identify the public point and its KDF settings, after which the corresponding secret scalar still needs to be verified.

The [writeup](writeup.md) documents the solve so far. Update it when the flag and complete solve chain are verified.

## Hidden FAT12 volume audit

The hidden header's 1,966,080-byte extent matches the FAT12 boot sector's declared size exactly. Both FAT copies are identical. All 273 allocated clusters are reachable through the root and its two system directories, with no orphan chains or deleted entries encountered. The key prefix is declared as 435 bytes and uses one cluster. Its remaining 589 bytes contain 77 zero bytes followed by a random-looking 512-byte sector. The JPEG's chain contains exactly the clusters needed for its declared 273,441 bytes. Its 991 bytes of slack yielded no readable fragment either.

The 1,624 free clusters hold 1,662,976 bytes with measured entropy of 7.99988 bits per byte. There were no printable runs of 16 bytes or more, and earlier raw scans yielded no matching subkey fingerprint or standard archive signatures. The extra reserved boot sector is zeroed, and there are no bytes beyond the filesystem's declared end within the decrypted extent. These checks cover ordinary storage and recognizable remnants. They leave open a fragment stored in encoded or encrypted form.

## Sqids hypothesis

Sqids encodes the complete `F0–F12` list with its default settings as `jfwupNu49xkFNmy68flHxwIyf521`. A 138-item list covered Sqids and legacy Hashids variants, sequence endpoints and reversal, and padding lengths including 32 characters. It yielded no OutGuess fragment, no Curve25519 public-point prefix match from raw 32-byte forms or common hashes, and no primary hidden-header match in the outer or inner container under the known SHA-512 VeraCrypt settings. An expanded list of 1,344 encodings, including one ID per Fibonacci term and case variants, yielded no Steghide match across the four recovered JPEGs. The role of the encoding remains unverified.

## Fixed Fibonacci start and stride

[fibonacci-stride.py](work/recovery/scratch/fibonacci-stride.py) checked 17,748 streams from the original JPEG, its compressed scan, RGB/YCbCr/grayscale pixel values, and quantized coefficients. It used pairs of Fibonacci terms through F18 as starts and strides, in both directions. It checked full-byte reads and the two lowest bits, including round-robin RGB and YCbCr reads. No candidate began with the expected Curve25519 public-point prefix after scalar conversion, and no recognizable key armor appeared.

A separate batch checked 222,315 distinct scalar inputs built from Fibonacci text, binary-packed terms, and Sqids encodings. It included hashes and truncation, deterministic Python random bytes, NUL padding, repetition, and Base64 decoding of 43- or 44-character IDs. No candidate matched the four-byte public-point prefix.

## Sqids custom alphabets and packed inputs

Tested 224 alphabet orderings, including clue text first, clue-seeded shuffles, and reversed alphabets. The 30 number lists covered Fibonacci terms, their indices, and adjacent terms packed into integers in both byte orders. With Sqids minimum lengths of 0, 32, and 43, the outputs supplied 107,528 distinct scalar candidates through ASCII padding or truncation, SHA-256, and Base64 decoding. Each candidate was checked in both byte orders. None produced the known public-point prefix `db 03 10 8a`. This batch tested Sqids as a direct source of the scalar. It did not test these new strings as inputs to a separate extraction step.

## Sqids token hunt and drawn grid

- The default Sqids ID for F0–F12 did not occur verbatim in the checked artifacts. Decoding 57 printable tokens with default Sqids or Hashids and 88,492 overlapping 24–32 character windows from image metadata and recovered text with default Sqids yielded no Fibonacci sequence or tested reversal/truncation.
- Using Fibonacci steps to permute the alphabet yielded 3,472 alphabet orderings and 222,214 distinct scalar candidates. None matched the known public-point prefix. A repeating XOR with the default or 32-character Sqids outputs, their alphabet indices, or their SHA-256 hashes yielded no recognized OpenPGP armor or PNG marker in the JPEG, scan or pixel streams.
- Measured the bright grid lines in the 1024-pixel original. Test anchors included the main intersection near (511, 511), the outer frame near x=69 and 948, y=74 and 950, and several inner lines. Sampling RGB bytes, red/green combinations, and Fibonacci steps from those anchors generated 5,932 candidates, with no public-point prefix match. This covers the sampled anchors and directions only.

## The 512-byte slack sector is probably a VeraCrypt header (not PGP-key stego)

Reframing from a session that took the lead "everything encrypted in this challenge has been VeraCrypt (AES-XTS, PBKDF2-HMAC-SHA512, 500000 iters)." The anomalous payload is the **512-byte random sector in the slack of `totallynotimportantfile.txt`**, at offset **26112 (0x6600)** of `04-hidden/hidden-volume.img` (derived from the FAT12 dir: file is cluster 4 @ 25600, 435 bytes; slack = 77 zero bytes then one 512-byte sector, butted against `squidgame.jpg` at cluster 5 @ 26624). Carved to `/tmp/sqblob.bin`.

A VeraCrypt header is exactly 512 bytes (64-byte salt + 448 encrypted) and is engineered to look uniformly random. The sector measures **chi-square 258 (df~255) = statistically uniform**, printable fraction 0.375 = random expectation. So it is a correctly-encrypted/random 512-byte object, consistent with a VC header. It is NOT a transposition of text (can't un-randomise by reordering) and NOT the raw key continuation.

Likely-decoy observation: the file is named `totallynotimportantfile.txt`. Its partial OpenPGP private key may be a deliberate time-sink; the real secret is probably a VeraCrypt volume behind this header.

### Ruled out this session (all against /tmp/sqblob.bin unless noted)
- Fibonacci as byte offsets / reading-order / stride / golden permutation over the sector: yields random (0.375 printable) because the bytes are individually random. Dead end by construction.
- Fibonacci keystreams (XOR + modular add/sub; 1000s of seeds, offsets, byte expansions, Lucas, PRNG seeds, Knuth hash) and AES/ChaCha/RC4 under ~25 clue passphrases, vs base64 AND binary ECDH-KDF (`03 01 08 07`) oracles: nothing.
- Known-plaintext: sector XOR the 288 decoded key bytes shows no Fibonacci recurrence (not the full binary key under a simple stream cipher).
- Secret scalar stored raw: every 32-byte window -> X25519 -> vs real public prefix `db03108a` (pynacl): no match.
- `squidgame.jpg` carriers all clean: only APP0(JFIF)+APP1(XMP); XMP holds only the two hints (`pdf:Author=Leonardo Bonacci`, `dwc:organismScope=F0-F12`), padding is pure 0x20/0x0a; **zero** bytes after EOI; DQT are standard quality-85 tables. Background is golden-spiral construction lines over digital-noise flavor; no visible text found in equalize/edge/corner crops.

### Tooling built (reusable)
- `work/recovery/scratch/vcheader.py` — test the slack sector directly as a VC header (salt=[0:64], enc=[64:512]), VERA/TRUE magic. Equivalent to the real `tools/python/vcread.py` (confirmed: same AssertionError path).
- `work/recovery/scratch/hiddenunlock.py` — **the pattern to use now.** For a candidate password, PBKDF2-SHA512/500000 + AES-XTS the 512-byte header at every standard VeraCrypt position (offset 0, 65536, end-65536, end-131072) of all 7 raw containers, PLUS the carved slack sector; oracle = VERA/TRUE magic AND both embedded CRC-32s verify. Ran 59 candidates (Fibonacci concatenations, golden-ratio/Danish words, squid terms, reused chain words) x 29 positions = **0 hits**.
- `work/recovery/scratch/entropymap.py` -> `entropy_hidden.png` — per-512B entropy of the hidden volume; free space is uniformly ~7.58/block (VeraCrypt random fill), so the sector is NOT distinguishable from free space by entropy, only by location.

### How a VeraCrypt hidden volume is opened (for the record)
Two independent headers over one raw blob: standard at offset 0, hidden at offset 65536 (backups at end-131072 / end-65536). You unlock from OUTSIDE the raw container — PBKDF2 the password against the 512 bytes at the header offset directly; you do not mount the outer volume first. That is exactly how `knasepeberkode` opened `turtles` at 65536. The hidden volume's data lives in the outer volume's random free space.

### Open crux (unchanged, now sharply isolated)
Every structural path dead-ends at the same door: **derive the stage-5 password from `squidgame.jpg` + Fibonacci**, the way the carol diff gave `knasepeberkode`. Guessing the theme does not work (59 candidates failed). Once a real candidate exists, `hiddenunlock.py` confirms it instantly via VERA+CRC. The password-extraction method from the image is still unsolved; metadata/DQT/post-EOI are clean and prior steg/pixel-coefficient reads were exhausted, so the remaining hypotheses are a visual read of the drawn golden spiral (letters per Fibonacci square in spiral order) or a steg parameterisation not yet tried.
