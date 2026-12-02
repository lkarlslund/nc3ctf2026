# NC3CTF 2026 - Challenge Tracker

**Team:** Crackerjacks (id 38) | **User:** RampantTypewriterMonkey (id 84) | **Captain:** Aurora (id 69)
**Dates:** 2026-12-01 10:00 -> 2026-12-15 10:00 (Europe/Copenhagen), from the nc3ctf.dk front page
**Format:** `NC3{...}`
**Refresh:** `set -a && . ./.env && set +a && ./bin/ctf api /api/v1/challenges | jq -r '.[] | [(.id|tostring),(.solved_by_me|tostring),.name] | @tsv'`

**Score:** 43 challenges, 38 solved, 5 to go (live CTFd state, checked 2026-12-02 14:31Z). Points are CTFd's dynamic values and move as other teams solve.
Each solved challenge has a folder under `challenges/` with a `writeup.md`.

**OP REDNOSE access:** each OP REDNOSE challenge (27-30, 33-35, listed below) starts its own Flight Ops instance with `./bin/ctf instance <id> create`, which returns the connection strings for that challenge's hosts. Challenges 27 and 28 hand out two web hosts sharing one deployment id, a search host and a blog host. Drivers: `bin/rednose` (source `challenges/OP_REDNOSE_1_Kun_for_de_artige/solver/rednose`) for the search-host crawl, `bin/glcf` (source `challenges/OP_REDNOSE_2_Paa_den_groenne_gren/solver/glcf`) for the binary protocol.

## Done

| # | Challenge | Category | Pts | How |
|---|-----------|----------|-----|-----|
| 8 | Den svageste nisse i kæden | Crypto | 664 | NC3{n3mS1gn_v4r_lid7_f0r_n3m_4t_kn4kk3}; mTLS portal, weak CA = *NemSign ECC Klient CA - G3b* with `d = 18`; forge `CN=Julemanden`. Tools `bin/nissesig`, `bin/julemand` |
| 9 | Start her | Kom godt i gang | 10 | NC3{d3t_vilde_øst}; Discord intro |
| 10 | Discord | Misc | 15 | Joined the Discord server and read the flag pinned there |
| 12 | Julekanin | Forensics | 20 | PCAP: kanin escaped 11:47:31, ate 603 gifts in 2 min |
| 13 | Ekstra Mange Lag: Intro | Forensics | 20 | ZIP appended to end of PNG; read layers 1 and 4 |
| 14 | Ekstra Mange Lag: Godt Begyndt | Forensics | 25 | All 4 layers revealed; flag in layer 4 |
| 15 | Smugkig | Forensics | 100 | Binary mesh of 29,960 records of 25 float32: a 120x50x30 voxel gift box with a bow on top; viewer `bin/smugkig` |
| 17 | PostNordpolen 1: Hentekoder | Misc | 157 | Delivery-code API leaks the codes; driver `cmd/nissepost` |
| 18 | Støvledans | Misc | 112 | NC3{gl3m_th3_tr0uble_4nd_7he_b0vl}; ELF, "trouble" at 0x1B, "bowl" at 0x1F |
| 19 | Ønskeseddel-Portalen 1: Kontrolrummet | Misc | 105 | NC3{nissen_blev_julemand_via___proto__}; postMessage with the `__proto__` key, then the wish form |
| 20 | Ønskeseddel-Portalen 2: Indpakningsmaskinen | Misc | 238 | NC3{pr0t0typ3_p0lluti0n_under_juletræet_giver_nissen_shell}; prototype pollution to RCE via template callback; driver `cmd/onskel` |
| 21 | Nissepost 1: Hvert sekund tæller | Web | 198 | 3s JS timer, direct API POST |
| 22 | Nissepost 2: Den glemte opdateringsfunktion | Web | 723 | 5s timer, 4s response delay; race with 3x GET + POST + GET |
| 23 | Nissepost 3: CISO-nissens fix | Web | 860 | Same as #22 |
| 24 | Ønskeliste | Web | 542 | NC3{giving_a_shell_keeps_santa_happy}; LFI via ?page=, PHP filter chain, bcrypt crack |
| 25 | Nordpolens æggejagt | Pwn | 633 | NC3{en_dygtig_aeggejaeger_finder_sin_gave_paa_heapen}; PHP 8.5.1 ZendMM use-after-free in `spl_object_id()` via the cookie pool, 7 free() on 1024-byte chunks, read the egg from the PHP-allocated heap |
| 27 | OP REDNOSE 1: Kun for de artige | Misc | 100 | AD user search, find hidden container, get secret.txt |
| 28 | OP REDNOSE 2: På den grønne gren | Misc | 150 | Group membership discovery, access restricted share |
| 30 | OP REDNOSE 4: Det er det indre, der tæller | Misc | 166 | Read contents of Julemandens Hemmelige Gave |
| 33 | OP REDNOSE 5: Rensdyr i fåreklæder | Reversing | 353 | Binary protocol analysis of the fake C2; record `challenges/5_Rensdyr_i_fåreklæder/notes.md` |
| 34 | OP REDNOSE 6: Nisser uden grænser | Misc | 484 | AD multi-domain trust chain navigation |
| 35 | OP REDNOSE 7: Rootolphs sidste kanetur | Misc | 542 | Linux privesc on the web server; driver `bin/panel` |
| 36 | Pyntet julebrev | Crypto | 25 | AES key recovered from image pixels |
| 37 | Fem gyldne ringe | Crypto | 40 | SHA-256 prefix brute (20 hex chars) |
| 38 | Et spadestik dybere | Forensics | 35 | AES-256-CBC, IV at end of file |
| 40 | Receptionissen | intro | 30 | SFTP enumeration |
| 41 | Digital Julepost | Web | 30 | HTTP PUT file upload |
| 42 | Den forbudte afdeling | Web | 40 | Base64 cookie decode |
| 43 | Julemarked | Pwn | 35 | Format string exploit, 64-bit |
| 44 | Et tungt ansvar | Pwn | 50 | Stack overflow, 32-bit |
| 46 | Forsvundet julehilsen | Forensics | 30 | NTFS $MFT recovery |
| 47 | Certificeret artig | Reversing | 35 | ELF, 10-step check chain |
| 48 | Nisser på flyttefod | Osint | 35 | Google Street View, historical views |
| 2 | Offensiv julelogistik 1: Eksamen | Boot2root | 603 | SSH: elev:elev; driver `cmd/ojl` |
| 4 | Santa Claude 1: System-prompten | Misc | 353 | Ask Santa Claude to reveal its system prompt; driver `cmd/santa` |
| 6 | PostNordpolen 2: Skriv under her | Misc | 238 | NC3{nu_det_jul_igen_og_nu_det_jul_igen_og_noncen_bruges_lige_til_påske}; QR + PDF forms; driver `challenges/PostNordpolen_2_Skriv_under_her/solver/pnp2` |
| 11 | Nissernes sikkerhedsscanner | Misc | 723 | NC3{sn3dig_elf_crypt3r_bypass3s_nissens_av_scanner}; the loader honours only the first non-libc DT_NEEDED, so that one entry must name a mapped library; builder `bin/buildmem -form 1 -htag=false -lib libz.so.1` |
| 3 | Offensiv julelogistik 2: Gremlin i nisseklæder | Boot2root | 808 | NC3{d3l3t3d_b1n4r13s_l1v3_0n_1n_pr0c_m3m}; the `cron -f -P` process is a memfd gremlin, and its staged C2 packet carries root's password; `cmd/ojl`, `cmd/beacon` |

## In progress

| # | Challenge | Category | Pts | Status |
|---|-----------|----------|-----|--------|
| 5 | Santa Claude 2: Prosit | Misc | 781 | Driver `cmd/santa`. Paused on whether the stack canary is constant across connections |
| 26 | Den gode gamle web server | Pwn | 984 | Apache + PHP 8.5.11 x64, one byte. The producer/consumer cookie exchange corrupts a single free-list next pointer; the aim is `php_printf` printing `/etc/flag.txt`. Ruler sweep done: the ini array is fixed at `0x7ffff7002018` and only its top end moves with the `.htaccess` value length (24/40/64 -> `0x2500`/`0x26d0`/`0x2838`), and with `-cklen 40` the bin head is `0x7ffff7003818` with links at `0x3848`/`0x3898`. At ruler 64 the ini entries sit every `0x50`, so changing only the second byte `0x38 -> 0x22` points the bin at an ini entry's own value chunk. Next: check which of those links is a real `next_free_slot` and drive the pop. Harness `tmp/lab/rlscan.sh`, record section 78 of `challenges/Den_gode_gamle_web_server/notes.md` |
| 29 | OP REDNOSE 3: Kagekrummer | Misc | 484 | Paused. Two candidate flags, neither submitted: `NC3{truvio/skibsbyggerivej 5/rene kenneth larsen}` and `NC3{truvio/skibsbyggerivej 5/lars black}` |
| 45 | Strongbox 2.0 | Reversing | 694 | Two PNGs each hide a JPEG and the pair splits its Huffman tables; decoder work in `work/strongbox` |

## Open

| # | Challenge | Category | Pts | Notes |
|---|-----------|----------|-----|-------|
| 7 | PostNordpolen 3: Sikkerhed > Bæredygtighed | Misc | 513 | Unlocked after PostNordpolen 2. Reuse the `solver/pnp2` driver on a new instance: `./bin/ctf instance 7 create`. Notes: `challenges/PostNordpolen_3_Sikkerhed_Bæredygtighed/notes.md` |
