# Strongbox 2.0 notes

The three normal VeraCrypt volumes and the hidden volume inside `turtles_all_the_way_down` open. The flag is still outstanding. Recovered files and the rebuilt extractor are in [work/recovery](work/recovery).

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
