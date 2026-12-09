# OP REDNOSE 1: Kun for de artige — writeup

| | |
| --- | --- |
| CTF | NC3CTF 2026 |
| CTFd id | 27 |
| Category | OP REDNOSE — OSINT / Web (tag easy,web) |
| Difficulty | easy |
| Points | 781 (dynamic) |
| Flag | `NC3{gonna_find_out_who's_naughty_or_nice}` |

## Story

The analyst was looking for a gift-card template ("skabelon til gavekort"), landed on a
craft blog called *kreablog* that offered a gift-card generator called **GranLoader**, and
then could not find the page again. The hint — "Mon Rootolph blokerer uartige analytikere?"
("Is Rootolph blocking naughty analysts?") — says the page is gated, not gone.

## Instance

`./bin/ctf instance 27 create` gives two hosts that share one deployment id:

- search: `https://search-op-rednose-1-kun-for-artige-<deployment>-ctf.challs.challenges-nc3ctf.dk`
  ("Nissle - find det, du mangler til jul", `x-powered-by: PHP/8.4.28`)
- blog: `https://blog-op-rednose-1-kun-for-artige-<deployment>-ctf.challs.challenges-nc3ctf.dk`
  ("Juleklip - ideer til decemberdage")

## The gate

The blog's gift-card post `/julegavekort/` loads `/julegavekort/besoegsfilter.js`. That
630-byte script replaces the post with `download.php` only when three things hold at once:

1. `navigator.userAgent.includes("Polarulv/2412")` — Rootolph is the polar wolf.
2. `document.referrer`'s origin equals the `<meta name="search-origin">` value, i.e. the
   **search** host: you must arrive from the search engine.
3. No `julebesoeg` cookie yet — it only fires on a first visit.

One more wrinkle: `download.php` returns 404 unless the post was fetched first on the same
`PHPSESSID`, so both requests have to share a cookie jar.

```sh
SEARCH=https://search-op-rednose-1-kun-for-artige-<deployment>-ctf.challs.challenges-nc3ctf.dk
BLOG=https://blog-op-rednose-1-kun-for-artige-<deployment>-ctf.challs.challenges-nc3ctf.dk
UA='Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Polarulv/2412'

curl -A "$UA" -e "$SEARCH/?q=gavekort" "$BLOG/julegavekort/"          # starts the session
curl -A "$UA" -e "$BLOG/julegavekort/" -b jar -c jar "$BLOG/julegavekort/download.php"
```

The page that comes back is the missing one: eyebrow "Kun for de artige", heading
"Download gavekortsgenerator", a licence code, and a `Win+R` command that downloads
`/downloads/gavekort.exe` into `%TEMP%` and runs it. **The licence code on that page is the
flag.**

## Finding the page in the first place

The search engine at `GET /?q=...` matches whole words against a small fixed index, not
substrings (`jul`, `gav`, `mac` all return nothing). Queries that surface something:
`gavekort`, `skabelon`, `julegavekort skabelon`, `klip gavekort`, `gavekort print` (the
Juleklip pages) and `nice`, `sikkerhed`, `security`, `northpolesec` (the North Pole Security
entries). The home page suggests `julegavekort+skabelon`, `julemanden`, `papirstjerner`,
`pebernoodder`, `sikkerhed`.

`./bin/rednose -host <search>` (source `challenges/OP_REDNOSE_1_Kun_for_de_artige/solver/rednose`) BFS-expands query words taken from
result titles and snippets; it found 7 unique URLs and no hidden one, which is what told us
the page was gated rather than deleted.

## The payload, and the decoy

`work/gavekort.exe` (132116 bytes, sha256
`ff50b511ce3a2afaf00d464d6d66ef201e3a3dcf65b700c821650f74488db4ea`) is a PE32+ MinGW
console binary with 19 sections, DWARF and 146 functions — the CTF's Gootloader analogue.
`main` at `0x1400015A5` loads `RT_RCDATA` resource 101, checks a `GLCF` magic, version 1 and
a length field, takes a 16-byte IV from the blob, and AES-128-CBC-decrypts with a key stored
in `.rdata` (`0x140005000`), then calls `validate_configuration` and `run_client`, which
POSTs a JSON `checkin` and expects a `cmd` back.

`./bin/glcf -path work/gavekort.exe -out tmp/glcf.json` (source `challenges/OP_REDNOSE_2_Paa_den_groenne_gren/solver/glcf`) parses the PE
resource directory for type 10 / name 101, maps the RVA through the section table, pulls the
IV from the blob and the key from file offset `0x2e00`, and decrypts. The decoded config
holds `name=GranLoader`, `version=2.6.1`, `id=GL-PUB-6A90`, `campaign=RR-0426`,
`install id=RR-GAVEKORT-26`, the C2 list
`https://pebernoedder.gavepapir.nc3/juleproxy.php` and
`https://strikkenissen.gavepapir.nc3/juleproxy.php`, and a flag candidate.

**Note on the config flag:** `NC3{slaedens_rute_stod_i_konfigurationen}` from that config is
the flag for **OP REDNOSE 4** (id 30), not for 27. Both challenges share the instance and the
sample, so it is easy to submit the wrong one; for 27 the answer is the licence code printed
on the gated `download.php` page.

## Artifacts

- Notes: `challenges/OP_REDNOSE_1_Kun_for_de_artige/notes.md`
- Crawler: `challenges/OP_REDNOSE_1_Kun_for_de_artige/solver/rednose/` → `bin/rednose`
- Config decoder: `challenges/OP_REDNOSE_2_Paa_den_groenne_gren/solver/glcf/` → `bin/glcf`
- Payload: `work/gavekort.exe`; gate script: `tmp/besoeg.js`

## Related

The same `gavekort.exe` and its `GLCF` config carry into OP REDNOSE 2 and 4: the fork that
matters is the one whose pinned `build/santa` URL points at this config
(`challenges/OP_REDNOSE_2_Paa_den_groenne_gren/writeup.md`).
