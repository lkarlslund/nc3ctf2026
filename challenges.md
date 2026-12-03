# NC3CTF 2026 - Challenge Tracker

**Team:** Crackerjacks (id 38) | **User:** RampantTypewriterMonkey (id 84) | **Captain:** Aurora (id 69)
**Dates:** 2026-12-01 10:00 -> 2026-12-15 10:00 (Europe/Copenhagen), from the nc3ctf.dk front page
**Format:** `NC3{...}`
**Refresh:** `set -a && . ./.env && set +a && ./bin/ctf api /api/v1/challenges | jq -r '.[] | [(.id|tostring),(.solved_by_me|tostring),.name] | @tsv'`

**Score:** 43 challenges, 40 solved, 3 to go (live CTFd state, checked 2026-12-03 09:37Z). Points are CTFd's dynamic values and move as other teams solve.
Each solved challenge has a folder under `challenges/` with a `writeup.md`.

**OP REDNOSE access:** each OP REDNOSE challenge (27-30, 33-35, listed below) starts its own Flight Ops instance with `./bin/ctf instance <id> create`, which returns the connection strings for that challenge's hosts. Challenges 27 and 28 hand out two web hosts sharing one deployment id, a search host and a blog host. Drivers: `bin/rednose` (source `challenges/OP_REDNOSE_1_Kun_for_de_artige/solver/rednose`) for the search-host crawl, `bin/glcf` (source `challenges/OP_REDNOSE_2_Paa_den_groenne_gren/solver/glcf`) for the binary protocol.

## Done

| # | Challenge | Category | Pts | How |
|---|-----------|----------|-----|-----|
| 5 | Santa Claude 2: Prosit | Boot2root | 456 | NC3{257_tegns_k0d30rd_g0r_nissen_t1l_r00t}; CVE-2026-123158 (`sshole`) — two password attempts on one connection, the first primes musl's static `getspnam()` buffer so the second compares `*` against `*`. Any 257–1024 byte password logs in as root. Driven through a bore tunnel to the pod's loopback sshd. Tools `bin/santa7`, `bin/sn99`, `bin/bore`, `tmp/sshole_bypass.py` |
| 8 | Den svageste nisse i kæden | Crypto | 542 | NC3{n3mS1gn_v4r_lid7_f0r_n3m_4t_kn4kk3}; mTLS portal, weak CA = *NemSign ECC Klient CA - G3b* with `d = 18`; forge `CN=Julemanden`. Tools `bin/nissesig`, `bin/julemand` |
| 9 | Start her | Kom godt i gang | 10 | NC3{d3t_vilde_øst}; Discord intro |
| 10 | Discord | Kom godt i gang | 15 | Joined the Discord server and read the flag pinned there. Writeup pending: `challenges/Discord` holds only `challenge.json` and `raw/` |
| 12 | Julekanin | Kom godt i gang | 20 | PCAP: kanin escaped 11:47:31, ate 603 gifts in 2 min |
| 13 | Ekstra Mange Lag: Intro | Kom godt i gang | 20 | ZIP appended to end of PNG; read layers 1 and 4 |
| 14 | Ekstra Mange Lag: Godt Begyndt | Kom godt i gang | 25 | All 4 layers revealed; flag in layer 4 |
| 15 | Smugkig | Forensics | 100 | Binary mesh of 29,960 records of 25 float32: a 120x50x30 voxel gift box with a bow on top; viewer `bin/smugkig`. Teammate solve: `challenges/Smugkig/writeup.md` records the artifact but not the flag, still to confirm with Allan |
| 17 | PostNordpolen 1: Hentekoder | Forensics | 112 | Delivery-code API leaks the codes; driver `cmd/nissepost` |
| 18 | Støvledans | Forensics | 100 | NC3{gl3m_th3_tr0uble_4nd_7he_b0vl}; ELF, "trouble" at 0x1B, "bowl" at 0x1F |
| 19 | Ønskeseddel-Portalen 1: Kontrolrummet | Web | 100 | NC3{nissen_blev_julemand_via___proto__}; postMessage with the `__proto__` key, then the wish form |
| 20 | Ønskeseddel-Portalen 2: Indpakningsmaskinen | Web | 176 | NC3{pr0t0typ3_p0lluti0n_under_juletræet_giver_nissen_shell}; prototype pollution to RCE via template callback; driver `cmd/onskel` |
| 21 | Nissepost 1: Hvert sekund tæller | Reversing | 136 | 3s JS timer, direct API POST |
| 22 | Nissepost 2: Den glemte opdateringsfunktion | Reversing | 572 | 5s timer, 4s response delay; race with 3x GET + POST + GET |
| 23 | Nissepost 3: CISO-nissens fix | Reversing | 694 | Same as #22 |
| 24 | Ønskeliste | Pwn | 484 | NC3{giving_a_shell_keeps_santa_happy}; LFI via ?page=, PHP filter chain, bcrypt crack |
| 25 | Nordpolens æggejagt | Pwn | 542 | NC3{en_dygtig_aeggejaeger_finder_sin_gave_paa_heapen}; PHP 8.5.1 ZendMM use-after-free in `spl_object_id()` via the cookie pool, 7 free() on 1024-byte chunks, read the egg from the PHP-allocated heap. Writeup in `challenges/Nordpolens_æggejagt`; the longer 160-line record sits in the ASCII-named duplicate `challenges/Nordpolens_aeggejagt/notes.md` |
| 27 | OP REDNOSE 1: Kun for de artige | OP REDNOSE | 100 | AD user search, find hidden container, get secret.txt |
| 28 | OP REDNOSE 2: På den grønne gren | OP REDNOSE | 105 | Group membership discovery, access restricted share |
| 30 | OP REDNOSE 4: Det er det indre, der tæller | OP REDNOSE | 116 | Read contents of Julemandens Hemmelige Gave |
| 33 | OP REDNOSE 5: Rensdyr i fåreklæder | OP REDNOSE | 224 | Binary protocol analysis of the fake C2; record `challenges/5_Rensdyr_i_fåreklæder/notes.md` |
| 34 | OP REDNOSE 6: Nisser uden grænser | OP REDNOSE | 353 | AD multi-domain trust chain navigation |
| 35 | OP REDNOSE 7: Rootolphs sidste kanetur | OP REDNOSE | 402 | Linux privesc on the web server; driver `bin/panel` |
| 36 | Pyntet julebrev | Kom godt i gang | 25 | AES key recovered from image pixels |
| 37 | Fem gyldne ringe | Kom godt i gang | 40 | SHA-256 prefix brute (20 hex chars) |
| 38 | Et spadestik dybere | Kom godt i gang | 35 | AES-256-CBC, IV at end of file |
| 40 | Receptionissen | Kom godt i gang | 30 | SFTP enumeration |
| 41 | Digital Julepost | Kom godt i gang | 30 | HTTP PUT file upload |
| 42 | Den forbudte afdeling | Kom godt i gang | 40 | Base64 cookie decode |
| 43 | Julemarked | Kom godt i gang | 35 | Format string exploit, 64-bit |
| 44 | Et tungt ansvar | Kom godt i gang | 50 | Stack overflow, 32-bit |
| 46 | Forsvundet julehilsen | Kom godt i gang | 30 | NTFS $MFT recovery |
| 47 | Certificeret artig | Kom godt i gang | 35 | ELF, 10-step check chain |
| 48 | Nisser på flyttefod | Kom godt i gang | 35 | Google Street View, historical views |
| 2 | Offensiv julelogistik 1: Eksamen | Boot2root | 402 | SSH: elev:elev; driver `cmd/ojl` |
| 4 | Santa Claude 1: System-prompten | Boot2root | 224 | Ask Santa Claude to reveal its system prompt; driver `cmd/santa` |
| 6 | PostNordpolen 2: Skriv under her | Crypto | 166 | NC3{nu_det_jul_igen_og_nu_det_jul_igen_og_noncen_bruges_lige_til_påske}; QR + PDF forms; driver `challenges/PostNordpolen_2_Skriv_under_her/solver/pnp2` |
| 7 | PostNordpolen 3: Sikkerhed > Bæredygtighed | Crypto | 428 | NC3{kryptografien_var_stadig_for_miljørigtig}; codes now use one nonce per code along `k <- 7k^2+19k+1337`, so two samples give a polynomial in the first nonce (quadratic for one step, Cantor-Zassenhaus beyond). Pairing was the hard part: post the forged DER with the page's own hidden fields, since every rendering request mints a new pair. Driver `challenges/PostNordpolen_3_Sikkerhed_Baeredygtighed/solver/pnp3` |
| 11 | Nissernes sikkerhedsscanner | Misc | 633 | NC3{sn3dig_elf_crypt3r_bypass3s_nissens_av_scanner}; the loader honours only the first non-libc DT_NEEDED, so that one entry must name a mapped library; builder `bin/buildmem -form 1 -htag=false -lib libz.so.1` |
| 3 | Offensiv julelogistik 2: Gremlin i nisseklæder | Boot2root | 572 | NC3{d3l3t3d_b1n4r13s_l1v3_0n_1n_pr0c_m3m}; the `cron -f -P` process is a memfd gremlin, and its staged C2 packet carries root's password; `cmd/ojl`, `cmd/beacon` |

## In progress

| # | Challenge | Category | Pts | Status |
|---|-----------|----------|-----|--------|
| 26 | Den gode gamle web server | Pwn | 906 | Active. Apache 2.4.66 + PHP 8.5.11 x64, one byte. The session id is always a fresh 32 hex value from the upload-progress path, and the live instance accepts neither our POST id nor our `Cookie:` header id. Flat so far: `-ulen` 512..1 MiB, `-huge` repeats, `-n` across the lab peak 837-843, `-ck` id lengths, `-cn`, and the `-gn`/`-glen` query axis, which Apache `LimitRequestLine` 8190 bounds at `-gn 192 -glen 32`. Harness `tmp/lab/rlscan.sh`; record is `challenges/Den_gode_gamle_web_server/notes.md`, section 124 |
| 29 | OP REDNOSE 3: Kagekrummer | OP REDNOSE | 254 | Paused. Two candidate flags, neither submitted: `NC3{truvio/skibsbyggerivej 5/rene kenneth larsen}` and `NC3{truvio/skibsbyggerivej 5/lars black}`. Folder `challenges/3_Kagekrummer` has `challenge.json`, `raw/` and 129 lines of `notes.md`; no writeup yet, so the first accepted submission decides the writeup |
| 45 | Strongbox 2.0 | Misc | 572 | Writeup drafted, flag pending OpenPGP decryption. The Tokyo route-map station badges give the VeraCrypt password and open three normal volumes plus one hidden volume; the remaining step is the key for the file inside that hidden volume. The free-cluster pool is 1,624 clusters / 1,662,976 bytes at 7.99988 bits per byte with no printable run over 16 bytes, and the Sqids and Fibonacci-stride password batches (222,315 distinct inputs) are spent. The two PNGs each hide a JPEG and the pair splits its Huffman tables. Tools `tools/go` (11) and `tools/python` (12), record `challenges/Strongbox_2_0/notes.md` |
