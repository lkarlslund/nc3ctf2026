# NC3CTF 2026 - Challenge Tracker

**Team:** Crackerjacks (id 38) | **User:** RampantTypewriterMonkey (id 84) | **Captain:** Aurora (id 69)
**Dates:** 2026-12-01 10:00 -> 2026-12-15 10:00 (Europe/Copenhagen), from the nc3ctf.dk front page
**Format:** `NC3{...}`
**Refresh:** `set -a && . ./.env && set +a && ./bin/ctf api /api/v1/challenges | jq -r '.[] | [(.id|tostring),(.solved_by_me|tostring),.name] | @tsv'`

**Score:** 51 challenges, 48 solved, 3 to go (live CTFd state, checked 2026-12-07 09:54Z). Points in the tables are the value at solve time and move down as other teams solve, so a Done row can show more than CTFd's current value. Nissehemmeligt is worth 694 now, down from 1000, and Den gode gamle web server 808.
Each solved challenge has a folder under `challenges/` with a `writeup.md`.

**OP REDNOSE access:** each OP REDNOSE challenge (27-30, 33-35, listed below) starts its own Flight Ops instance with `./bin/ctf instance <id> create`, which returns the connection strings for that challenge's hosts. Challenges 27 and 28 hand out two web hosts sharing one deployment id, a search host and a blog host. Drivers: `bin/rednose` (source `challenges/OP_REDNOSE_1_Kun_for_de_artige/solver/rednose`) for the search-host crawl, `bin/glcf` (source `challenges/OP_REDNOSE_2_Paa_den_groenne_gren/solver/glcf`) for the binary protocol.

**OP OMSTILLING (53-57, new 2026-12-05):** OSINT-style smishing investigation series, no flight-ops instances. Folders use numbered prefixes like OP REDNOSE: `challenges/1_Lokkemad` … `challenges/4_Hjem_til_jul`.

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
| 29 | 3: Kagekrummer | OP REDNOSE | 166 | NC3{gremtek mørkeforsyning/kulvej 13/gorm grumkær}; persona research. The culprit is Rootolph's leader, moniker `kaptajnklejne`; the gremlin persona is `gorm grumkær`, workplace `mørkeforsyning`, home `kulvej 13`. About 120 workplace guesses were spent before `mørkeforsyning` landed. Writeup `challenges/3_Kagekrummer/writeup.md`, record `notes.md` in the same folder |
| 45 | Strongbox 2.0 | Misc | 290 | NC3{chr1stm@sgeddon.th1s.year?}; Tokyo station badges → outer volume; katakana rail-fence → `ODKENAV` → inner_sanctum; Morse tail → `nutidsjulle` → turtles; carol diff → `knasepeberkode` → hidden volume with the split OpenPGP key and squidgame.jpg; Fibonacci password `01123581321345589144` → second hidden volume of inner_sanctum with `veryboringwindowsfile.txt`; the two key halves concatenate and decrypt message.asc to `zuperzecretnizzekey666`, a VeraCrypt password (not the flag) opening a hidden volume at offset 65536 of the original container, holding the pirate-flag JPEG with the flag in its corner. Writeup `challenges/Strongbox_2_0/writeup.md`, flag artifact `work/recovery/06-flag/` |
| 49 | Nissernes Trykkeri Del 1: Mester-koden | Web | 272 | NC3{rasmus_koden_var_kun_hemmelig_for_browseren}; the `Sagsbehandler` index desync lets one sub-request's parameters reach another handler, and `saniter` keeps undeclared fields raw, so a raw `udelad_trykker` string hits the dead `else` branch of the `NOT IN` list; a UNION synthesises the missing `skabelon_forslag` row, `cacheForhaand` caches it, `skabelon_forhandsvis` reads it and calls `Auth::visSom(rasmus)`, which opens the `trykmester` gate on `skabelon_upload`. A PHP template then reads `indstillinger`. Writeup `challenges/Nissernes_Trykkeri_Del_1_Mester_koden/writeup.md`, notes with the mermaid call-flow map in the same folder |
| 50 | Nissernes Trykkeri Del 2: Server-adgang | Web | 290 | NC3{selvudnaevnt_trykmester_med_rod_adgang}; same instance as Del 1. The flag is `/flag.txt`, outside the webroot, mode `440 root:www-data`, so only Del 1's RCE shell (running as www-data) can read it. Delivered by uploading a base64 eval template through the same seven-sub-request batch. Writeup `challenges/Nissernes_Trykkeri_Del_2_Server_adgang/writeup.md` |
| 51 | Ekstra Mange Lag: 1000 ord | Kom godt i gang | 35 | Secret message hidden in a letter, image-based stego. CTFd accepts it (submit returns `already_solved`); no writeup written yet, folder `challenges/Ekstra_Mange_Lag_1000_ord` holds only `challenge.json` and `raw/` |
| 54 | OP OMSTILLING 2: Banke banke på | OP OMSTILLING | 290 | NC3{hov_glemte_du_ikke_at_vise_billet?}; the Det Centrale Nisseregister Flask app. Only `/`, `/static/npr.css`, `/docs` and `/api/openapi.json` exist; the token is the series' own and the CNR API v1.6.2 answers person-keyed queries. Karla Kogle's card gives her real CNR `CNR-2412-0421` and address, which is why the fake bank call knew them. Writeup `challenges/2_Banke_banke_på/writeup.md`, artifacts `work/docs.html` and `work/openapi.json` |
| 55 | OP OMSTILLING 3: Gremlin in the middle | OP OMSTILLING | 353 | NC3{you_wouldnt_steal_an_auth_token}; the app is the man-in-the-middle. Decrypt Karla's session box from `forloeb.db` (key `sha256("nc3.nisseconnect|2.7.4|bankvault")`, AAD `SAG-2412-018`, nonce from the row) → auth token → `GET /bank/konto` with `Cookie: bank_session=<token>` → Kontooverblik with the flag. APK decompiled with jadx. Writeup `challenges/3_Gremlin_in_the_middle/writeup.md`, notes `notes.md` in the same folder |
| 57 | OP OMSTILLING 4: Hjem til jul | OP OMSTILLING | 272 | Stealer-log passwords for the call panel (`runa.grimsen` / `kogleklokker_2412`); the panel's login log exposes the group's own IP despite their VPN/Tor habit, and the panel has a built-in IP checker. Solved 2026-12-05; no writeup yet, folder `challenges/4_Hjem_til_jul` holds only `challenge.json` and `raw/` |

## In progress

| # | Challenge | Category | Pts | Status |
|---|-----------|----------|-----|--------|
| 26 | Den gode gamle web server | Pwn | 808 | Active. Apache 2.4.66 + PHP 8.5.11 x64, one byte. The session id is always a fresh 32 hex value from the upload-progress path, and the live instance accepts neither our POST id nor our `Cookie:` header id. Flat so far: `-ulen` 512..1 MiB, `-huge` repeats, `-n` across the lab peak 837-843, `-ck` id lengths, `-cn`, and the `-gn`/`-glen` query axis, which Apache `LimitRequestLine` 8190 bounds at `-gn 192 -glen 32`. Harness `tmp/lab/rlscan.sh`; **Path surface exhausted 2026-12-07:** 84,924 Danish words with eight extensions, `--discover-backup` and directory form all return the same five hits (`/index.php` 200, `/libphp.so` 200, `.htaccess`/`.htpasswd`/`server-status` 403), so no hidden route remains. Notes section 163. Record `challenges/Den_gode_gamle_web_server/notes.md`, sections 124 and 163. |
| 52 | Nissehemmeligt | Reversing | 694 | In progress. `ekstra_sikker`: PIE ELF, not stripped, no DWARF, 139,840 bytes. `main` XOR-chains `sikker_kode_01..10` over inputs `0x2413..0x241c` into `d7d061db`, prints it, then SHA-256s the typed line and `memcmp`s against `flag_sha256` at `0x20020`. The maze is fully decompiled: a `test`/`jne` decision tree over the input's bits selects one of several chains of `movabs`/`add ecx,eax`/`jmp`, and `f(x) = rol_seq(sum of the chain's eleven addends)`, verified on 4,000 module-runs. The maze is a **decoy** — it runs before the line is read, so `d7d061db` is a constant of the program. `.rodata` is 694/694 bytes accounted, nothing is appended after the section header table, and the flag is not stored in the handout in any encoding tried. Notes `challenges/Nissehemmeligt/notes.md`, harness `tmp/nissehemmeligt/` |
| 53 | OP OMSTILLING 1: Lokkemad | OP OMSTILLING | 290 | The smishing form plus a Telegram bot. Only `/` and `/levering.js` exist; `POST /` is 405 because `levering.js` posts to Telegram instead, so the server holds no lead data. A fresh instance lets `getChat` read the supergroup `NisseConnect Leads` and `getUpdates` returns the complete lead (Karla Kogle, `SAG-2412-018`, `CNR-2412-0421`). The bot can read but never post, so the scammers' own messages are unreachable, and the register carries challenge 54's flag rather than a new one. Notes `challenges/1_Lokkemad/notes.md`, three passes |
