# OP REDNOSE 4: Det er det indre, der tæller — writeup

| | |
| --- | --- |
| CTF | NC3CTF 2026 |
| CTFd id | 30 |
| Category | OP REDNOSE — OSINT / Reversing (tag medium,reversing,malware) |
| Difficulty | medium |
| Points | 1000 (dynamic) |
| Flag | `NC3{slaedens_rute_stod_i_konfigurationen}` |

## Idea

"It's what's inside that counts": the payload carries an encrypted configuration blob, and the
flag is a field in the decrypted config. Two samples of the same malware (**GranLoader**, the
CTF's Gootloader analogue) exist — a Windows `gavekort.exe` from the gated blog page and a
Mac `build/santa` from the pinned README link in `northpolesec/santa`. Both decrypt to the
same config, and **field 8 of the decoded TLV is the flag**.

## Getting the samples

```sh
./bin/ctf instance 30 create           # same deployment as 27/28/29: blog- and search- hosts
# Windows: /downloads/gavekort.exe (132116 B, application/x-msdos-program)
# Mac:     https://github.com/northpolesec/santa/raw/ffe7a23191b25d420cd92083e04380b41ea6c96d/build/santa
```

`build/santa` is a Mach-O x86_64 PIE with a private `__glcfg` section and symbols
`_decrypt_config`, `_check_configuration`, `_CONFIG_BLOB`, `_BUILD_KEY`.

## The container format

Both binaries start the same way: read a blob, check a header, decrypt, validate, run.

- Windows: the blob is `RT_RCDATA` (type 10) resource **101**, read with
  `FindResourceA`/`LoadResource`/`LockResource`; the AES key lives in `.rdata` at RVA
  `0x140005000` (file offset `0x2e00`).
- Mac: the blob is the `__glcfg` section and the key is the `_BUILD_KEY` symbol, mapped
  through the section `Addr`/`Offset` table.

Header and crypto:

```
00  4  "GLCF" magic
04  u16 version              (1 = Windows sample, 2 = Mac sample)
06  u32 payload length
08  ...                      version 1: 16-byte CBC IV at blob[10:26], AES-128-CBC, no padding
version 2: RC4, no IV, ciphertext = blob[10 : 10+len]
```

`_check_configuration` then sums the plaintext and requires `byte0 == 1` and
`(sum & 0xff) == 0xfb` before calling `run_client(buf, len)`.

The payload is a TLV stream of **u16 type + u16 length + value** — the u16 length is the
detail that breaks a first attempt that assumes u32.

## Decoder

`bin/glcf` (source
`challenges/OP_REDNOSE_2_Paa_den_groenne_gren/solver/glcf/`) handles both platforms: it
locates the blob (PE resource directory or Mach-O section), finds the key (RVA lookup or
`_BUILD_KEY` symbol), decrypts with the right algorithm for the version, and prints the TLV
fields.

```sh
./bin/glcf -path work/gavekort.exe -out tmp/glcf.json     # AES-128-CBC, key at RVA 0x5000
./bin/glcf -path work/santa                                # RC4, key from _BUILD_KEY
```

Decrypted Mac config, 198 bytes, eight fields, nothing trailing:

| type | value |
| --- | --- |
| 1 name | `GranLoader` |
| 2 version | `2.6.1` |
| 3 id | `GL-PUB-6A90` |
| 4 campaign | `RR-0426` |
| 5 install | `RR-SANTA-26` (Windows: `RR-GAVEKORT-26`) |
| 6 pubkey | `0a40b234d8195d42fc7dd61c53b677814c0a0757ccbbf4067a815b9c8ee6534a` (32 B) |
| 7 c2 | `https://strikkenissen.gavepapir.nc3/juleproxy.php` (Windows also lists `pebernoedder`) |
| **8 flag** | **`NC3{slaedens_rute_stod_i_konfigurationen}`** |

## Notes

- The `*.gavepapir.nc3` C2 names do not resolve locally, and `/juleproxy.php` 404s on both
  web hosts, so the config is the end of the road for this challenge — but it is what feeds
  OP REDNOSE 5, where `juleproxy.php` becomes reachable.
- The strings `C{&W`, `Mhe?`, `]Dq6i;O`, `< NB7` in `__const`/`__cstring` are unexplained and
  may be a second blob; `_show_text` and `_process_jobs` were not fully read.

## Artifacts

- Decoder: `challenges/OP_REDNOSE_2_Paa_den_groenne_gren/solver/glcf/` → `bin/glcf`
- Samples: `work/gavekort.exe`, `work/santa`
- Notes: `challenges/OP_REDNOSE_2_Paa_den_groenne_gren/notes.md` (sections "The Mac sample"
  and "GranLoader config format")
