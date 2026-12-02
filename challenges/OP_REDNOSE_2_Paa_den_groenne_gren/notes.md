# OP REDNOSE 2 — "På den grønne gren" (id 28)

Victim: a nisse infected while downloading well-known security software for her **Mac**
from an official repository. "Der er vist gremlins i mosen."
781 pts, 11 solves, tags `medium`, `osint`. Shares the instance with 27 and 30.

## Related challenges on the same instance

| id | name | state |
|----|------|-------|
| 27 | OP REDNOSE 1: Kun for de artige | solved — `NC3{gonna_find_out_who's_naughty_or_nice}` |
| 28 | OP REDNOSE 2: På den grønne gren | open |
| 29 | OP REDNOSE 3: Kagekrummer | open — needs the gremlin's workplace/address/name |
| 30 | OP REDNOSE 4: Det er det indre, der tæller | solved — `NC3{slaedens_rute_stod_i_konfigurationen}` |

Instance: `./bin/ctf instance 28 create` → two hosts on deployment
`op-rednose-1-kun-for-artige-962cec4267306914-ctf`, `expires_at` 2026-12-01T14:02:46Z.
`extend` returned the same `expires_at`, so re-check it after extending.

## The two web hosts

- `search-…`: PHP 8.4.28 "Nissle", a fake Danish search engine. Whole-word matching over a
  fixed index of 7 unique URLs, no pagination. Seeds `mac,apple,santa,sikkerhed,software,download,gremlins,mose,gren,grøn,driver,nisse,granloader,loader`
  return only those 7: Juleklip `/`, `/julegavekort/`, `/papirstjerner`, `/pebernoedder`,
  the pinned Santa README, `google/santa`, `santatracker.google.com`.
- `blog-…`: "Juleklip" WordPress-like site. `/julegavekort/` is gated by
  `/julegavekort/besoegsfilter.js`: UA must contain `Polarulv/2412`, `document.referrer`
  origin must equal the search host, and no `julebesoeg` cookie may be set.

Replay that passes the gate (`bin/dlprobe2 -blog <blog> -search <search>`):

```
GET /julegavekort/
User-Agent: … Polarulv/2412 …
Referer: https://<search-host>/?q=gavekort
Cookie: PHPSESSID=<fresh>          # no julebesoeg
```

→ 200, 1257 bytes, one page only: `licence=NC3{gonna_find_out_who's_naughty_or_nice}`,
`file=gavekort.exe`, `h1="Download gavekortsgenerator"`. Identical for Mac Safari,
Mac+Polarulv, Windows+Polarulv and bare `Polarulv/2412`, and for referer queries
`santa`/`mac`/`gavekort`, so there is a single gated licence page. Unknown paths under
`/julegavekort/` all return the 1233-byte gate page. `/downloads/` serves only
`gavekort.exe` (200, 132116 B, `application/x-msdos-program`); `santa`, `santa.bin`,
`gavekort-mac.exe`, `julegavekort.pkg`, `granloader.bin` are 404. `/juleproxy.php`
(the config C2 path) 404s with "404 page not found" on both hosts for `Host:` values
`strikkenissen.gavepapir.nc3`, `pebernoedder.gavepapir.nc3`, `gavepapir.nc3`, GET and POST.

## The Mac sample: `build/santa` in northpolesec/santa

README line 23 at the pinned commit links the prebuilt binary

```
https://github.com/northpolesec/santa/raw/ffe7a23191b25d420cd92083e04380b41ea6c96d/build/santa
```

`work/santa` — 8720 B, Mach-O x86_64 PIE. Sections `__text`, `__const`, `__cstring`,
`__glcfg`, `__LINKEDIT`. Symbols: `_run_client`, `_process_jobs`, `_post_to_proxy`,
`_show_text`, `_decrypt_config`, `_check_configuration`, `_CONFIG_BLOB`, `_BUILD_KEY`,
`_read_u32`, `_process_jobs.marker`. It is not upstream Santa (upstream ships Objective-C++
built with Bazel); the repo is an independent org project (`fork: false`, homepage
`https://northpole.dev`, 910 stars, created 2024-09-30), not a fork.

Three CTF-authored commits, none reachable from a branch, tag or PR — dangling commits
grafted in to host the binary:

| sha | subject | author | `build/santa` blob |
|-----|---------|--------|--------------------|
| `2e6e8b98` | Add prebuilt binary | **Rootolph `<kaptajnklejne@coldmail.nc3>`**, 2026-11-28 00:15 +0100 | `3b3ffccd…` (8736 B) |
| `ffe7a231` | build(deps-dev): bump julehygge 12.24.26 → 24.12.26 | dependabot[bot], 01:02 | `ed061899…` (8720 B) |
| `b44d2df` | build(deps-dev): bump gaveregn 1.2.23 → 1.2.24 | dependabot[bot], 01:10 | `ed061899…`; only README line 23 changes |

Both Mac blobs decrypt to the identical config. The binaries differ only in symbol naming
(`_run_client_model` vs `_run_client`) and one extra 4-byte string `3.aq`.
All 33 branches, 25 tags and all 1128 PR heads have no `build/` directory (only the top-level
Bazel `BUILD`). `origin/bur/detect-platform-binary-in-scan` and `origin/consistent-dir-names`
look CTF-authored but are genuine upstream changes. No `.github/CODEOWNERS` at `ffe7a23` or
`main`; `.github/` holds only `ISSUE_TEMPLATE` and `workflows`.

`santa` releases (25, `2024.10` … `2026.10`) each ship `.dmg`/`.pkg`/`.tar.gz`. `2026.10`
(2026-11-24) has asset `"label": ""` where every older release has `label: null`, so the
authors touched that release. `santa-2026.10.pkg` unpacks with `bsdtar -xf` (no `xar` here)
to `work/pkg/`; its gzip-cpio `Payload` extracts 41 files / 137 MB of stock Santa
(`var/db/santa/migration/Santa.app/…`, `MacOS/{sleigh,santactl,Santa,santabundleservice,santametricservice,santasyncservice}`
plus the systemextension daemon). `grep -rl -e GLCF -e GranLoader` finds nothing → stock.
The other org repos (`santa-dndump`, `presentations`, `protos`, `santa-osquery`,
`terraform-provider-nps`, `polaris`, `remote-risk-engine-plugin-demo`,
`santa-rule-importer`) have no release assets.

## GranLoader config format

`bin/glcf -path <bin>` (`challenges/OP_REDNOSE_2_Paa_den_groenne_gren/solver/glcf/`) reads
both platforms:

- **Windows** `gavekort.exe`: blob is RCDATA resource type 10, name 101, first language;
  key at RVA `-key` (default `0x5000`). Version 1 → AES-128-CBC, IV at `blob[10:26]`.
- **Mac**: blob is section `__glcfg`; key is symbol `_BUILD_KEY` mapped through the section
  `Addr`/`Offset` table. Version 2 → **RC4** (no IV), ciphertext `blob[10:10+len]`.
- Header: magic `G`,`L`,`C`,`F`, byte 2 = version, byte 3 = 0, payload length `u32` at +6.
  `_check_configuration` also sums the plaintext and requires `byte0 == 1` and
  `(sum & 0xff) == 0xfb`, then calls `run_client(buf, len)`.
- Payload TLV: **u16 type + u16 length + value** (not u32 length).

Decrypted Mac config, 198 bytes, 8 fields, nothing trailing:

| type | value |
|------|-------|
| 1 name | `GranLoader` |
| 2 version | `2.6.1` |
| 3 id | `GL-PUB-6A90` |
| 4 campaign | `RR-0426` |
| 5 install | `RR-SANTA-26` (Windows: `RR-GAVEKORT-26`) |
| 6 pubkey | `0a40b234d8195d42fc7dd61c53b677814c0a0757ccbbf4067a815b9c8ee6534a` (32 B) |
| 7 c2 | `https://strikkenissen.gavepapir.nc3/juleproxy.php` (Windows: `pebernoedder` + `strikkenissen`) |
| 8 flag | `NC3{slaedens_rute_stod_i_konfigurationen}` |

## Submissions for 28

| flag | result |
|------|--------|
| `NC3{slaedens_rute_stod_i_konfigurationen}` (×2, shared with 30) | Incorrect |
| `NC3{granlader_din_juleglede}` | Incorrect |
| `strikkenissen.gavepapir.nc3/juleproxy.php` | Incorrect |
| `RR-SANTA-26` | Incorrect |
| `GL-PUB-6A90` (×2) | Incorrect |
| `RR-0426` | Incorrect |
| `2.6.1` | Incorrect |
| `strikkenissen.gavepapir.nc3` | Incorrect |
| `northpolesec/santa` | Incorrect |
| `build/santa` | Incorrect |
| `NC3{never_use_a_fork_for_risengrød}` | **Correct** |

## Solved

The 28 flag is the GitHub **bio of `R00T0LPH`**, the account that forked
`northpolesec/santa` at `2026-11-27T23:12:02Z` and pushed the `build/santa` chain:
`NC3{never_use_a_fork_for_risengrød}`. Found with
`gh api repos/northpolesec/santa/forks?sort=newest` then `gh api users/R00T0LPH`.
Profile: name null, `company: Selvstændig`, `location: Nordpolen`, created 2025-11-20,
no followers, no gists, one repo (the santa fork).

## Open leads for 28

1. Field 8 is the usual flag shape here (30 used it), but the Mac build's field 8 equals the
   Windows one. A second Mac sample with its own field 8 would fit; none found in the org yet.
2. The strings `C{&W`, `Mhe?`, `]Dq6i;O`, `< NB7` in `__const`/`__cstring` are unexplained and
   may be a second encrypted blob — decompile `_show_text` / `_process_jobs` in Ghidra
   (`ghre.py <cmd> <target> <program>`, service on 127.0.0.1:8899).
3. `northpolesec/polaris` ("Statistics collection server for Santa") and
   `santa-rule-importer` ("Import Santa Rules from Moroz and Rudolph") match the `RR` prefix
   in `campaign RR-0426` / `install RR-SANTA-26`; worth a look for a payload or a rule file
   naming the gremlin.
4. `Rootolph <kaptajnklejne@coldmail.nc3>` is the author of `build/santa` and therefore the
    gremlin to pivot on for 29.

## Challenge 29 (Kagekrummer): selector census

Org repos (20) — CODEOWNERS exists in 9, and **every entry is a team, never an individual**:

| repo | CODEOWNERS path | owners |
| --- | --- | --- |
| rednose | root | `* @northpolesec/santa-team` |
| santa | root | `* @northpolesec/santa-team` |
| santa-osquery | root | `* @northpolesec/santa-team` |
| polaris | root | `* @northpolesec/santa-team` |
| santa-rule-importer | root | `* @northpolesec/workshop-team` |
| terraform-provider-nps | root | `* @northpolesec/workshop-team` |
| typesafe-go | root | `* @northpolesec/workshop-team` |
| required-workflows | root | `* @northpolesec/workshop-team` |
| protos | root | both teams |
| google-cloud-go | `.github/CODEOWNERS` | upstream `@googleapis/*` teams |

`northpolesec/cla` = the repo behind santa's `cla.yml` pin (`northpolesec/cla/.github/actions/cla@b1b3a870…`, cloned to `challenges/OP_REDNOSE_2_Paa_den_groenne_gren/work/cla-repo`). One commit only, authored **and** committed by Russell Hancox <russell@hancox.us> 2026-07-21. Fixtures in `cla.test.js` are alice/bob/carol. No person data, no sweets words.

Public org members = 2: `pmarkowsky` (Pete Markowsky, `@northpolesec`, NYC) and `russellhancox` (Russell Hancox, NYC). Team members are not public.

### Fork identity fields (`gh api repos/R00T0LPH/santa/commits`)

| sha | author | committer | subject |
| --- | --- | --- | --- |
| b44d2dfa | dependabot[bot] | dependabot[bot] | bump gaveregn 1.2.23 → 1.2.24 |
| ffe7a231 | dependabot[bot] | dependabot[bot] | bump julehygge 12.24.26 → 24.12.26 |
| 7c6f7645 | dependabot[bot] | dependabot[bot] | bump julehygge 12.24.25 → 12.24.26 |
| 2e6e8b98 | **Rootolph** <kaptajnklejne@coldmail.nc3> | same | Add prebuilt binary |
| 5d9cfbfb (base) | Matt W <436037+mlw@…> | GitHub | Santa 2026.10 source (#1271) |

Base commit body: `Part of SNT-711`, `Santa-Publish: snapshot source=0da894cf… tag=2026.10 tree=90d0e5ab…` and
`Co-authored-by:` **Eric Skram** (Vpr99), **Ian Langworth** (statico), **Matt W** (mlw), **Pete Markowsky** (pmarkowsky), **Sharvil Shah** (sharvilshah), **Tom Burgin** (tburgin) — the santa 2026.10 release crew.

### North Pole Security staff (authoritative: `https://northpole.security/about`, saved `tmp/nps-about.out`)

| name | title | bio |
| --- | --- | --- |
| Pete Markowsky | **CEO** | Co-founded/scaled Capsule8 (sold to Sophos); led all first-party security agent dev at Google, incl. Santa |
| Russell Hancox | **CTO** | One of two original Santa authors; 13+ yr Google staff engineer; ran Google's Mac build system and Mac ops |
| Tom Burgin | Founding Engineer | One of two original Santa authors; 8+ yr Google senior engineer; built/ran Google's Mac build system |
| Matt White | Founding Engineer | (author of the rules model) "Last Santa lead at Google" |

MSA2024 deck (`tmp/nps-msa2024.txt`, 72 pages, presenters Pete Markowsky + Matt White) team slide agrees, with Hancox/Burgin/White as Founding Engineer and White "Led Santa development". MacDevOpsYVR2025 deck = Russell Hancox alone (`tmp/mdoyvr-santa.txt`). **Neither deck contains toffee/klejner/caramel/fudge.** One screenshot leaks a `launchctl` env blob with `HOME=/Users/pe…` (Pete's Mac).

Personal sites both live: `russell.hancox.us` (1068 B) and `markowsky.us` (3132 B).

### Instance web targets (round 2)

- `northpole.dev` = public Docusaurus docs ("Nissle" search), 38 URLs in sitemap, no team/about/contact page.
- Blog host serves one 1193-byte Danish page for every path: "✦ Juleklip · små idéer til december", nav `/`, `/papirstjerner`, `/pebernoedder`; no authors, no klejner.
- Search host ("Nissle") needs UA `Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Polarulv/2412`, no cookie. Index has just those 4 pages: `?q=pebernødder` → /pebernoedder + root, `?q=gavekort` → /julegavekort/ + root + /papirstjerner, **`?q=klejner` → "Ingen resultater"**.
- C2 hosts `strikkenissen.gavepapir.nc3`, `pebernoedder.gavepapir.nc3` do not resolve (POST /juleproxy.php → 000).
- Bluesky `searchActors` for northpolesec / north pole security / santa macos → 0 actors.
- Web search `"kaptajnklejne" OR "coldmail.nc3"` → only unrelated noise.

## Submissions for 29

| # | flag | verdict |
| --- | --- | --- |
| 1 | `NC3{north pole security/540 court st #4040/matthew white}` | Incorrect |
| 2 | `NC3{selvstændig/nordpolen/rootolph}` | Incorrect |

## Open leads for 29

1. Read `tmp/nps-about.out` full staff bios for a sweets mention; check `russell.hancox.us` / `markowsky.us` bodies (fetched, unread) for the toffee/klejner fact that names "Rootolphs leder".
2. `R00T0LPH` gists, starred repos, followers — untested.
3. Address string format is unknown (example used `pebernødde allé 47`, street + number only). LinkedIn HQ reads `540 Court St #4040, Brooklyn, New York 11231`; Crunchbase/LinkedIn list founders Matthew White, Pete Markowsky, Russell Hancox, Tom Burgin.
4. Unexplained `__const`/`__cstring` fragments `C{&W`, `Mhe?`, `]Dq6i;O`, `< NB7` in `build/santa`: decompile `_show_text`/`_process_jobs` in Ghidra.


29 asks for the gremlin's `arbejdsplads/adresse/navn`, format
`NC3{<arbejdsplads>/<adresse>/<navn>}`, and says to pivot on "en selektor i repoet fra
OP REDNOSE 2". We have no moniker for Rootolph's boss, so the repo must hand us one.

Repo files that can carry a person, and what they say:

| file | content |
|------|---------|
| `.github/CODEOWNERS` | one line, `* @northpolesec/santa-team` — the only owner selector |
| `.github/workflows/cla.yml` | `uses: northpolesec/cla/.github/actions/cla@b1b3a87…` |
| `.github/ISSUE_TEMPLATE/*` | 4 templates + `config.yml` (contact link → northpole.dev); no assignees |
| `.lefthook.yml`, `.bazelrc`, `MODULE.bazel`, `deps/*`, `Makefile` | no person names |

The `santa-team` itself is hidden: `orgs/northpolesec/teams` needs `admin:org`, and
`orgs/northpolesec/teams/santa-team` returns 404; `organization.teams` (GraphQL) is `[]`.
Org public members are only `pmarkowsky` (Pete Markowsky, `@northpolesec`, New York) and
`russellhancox` (Russell Hancox, North Pole Security, NYC). People who actually review and
merge santa: `mlw` (Matt W, publishes all 25 releases), `sharvilshah`, `tburgin`,
`kallsyms` (Nick Gregory, `@NorthPoleSec`), `statico`, `Vpr99` (Eric Skram, "Eng
@northpolesec"). None of these names is in the Danish CVR register, so the workplace and
address do not come from the maintainers directly.

Other repo-side leads checked, all empty: commit statuses and check runs on the four CTF
commits (no CLA status), `search/commits?q=author-email:kaptajnklejne@coldmail.nc3` (0),
`search/issues?q=kaptajnklejne` (0), `search/users?q=rootolph` (0), the Mach-O has no
`__info_plist` and no embedded code signature (13 load commands, no `LC_CODE_SIGNATURE`),
`gavekort.exe` has no `VS_VERSION_INFO` strings.

`build/santa` is signed only ad-hoc style: `mosig` (new tool, `solver/mosig`) prints the
load commands; there is no certificate to mine for a name.

## Tooling added

- `solver/mosig/` → `bin/mosig -path <macho> -out <der>`: prints every load command and
  writes the embedded code signature when `LC_CODE_SIGNATURE` is present.

## 29 "Kagekrummer" — fork-mining round 2 (01.12, later this session)

### Fork `R00T0LPH/santa` is now fully mined
- Shallow clone in `work/fork` (1156 tracked files). Content = upstream `5d9cfbfb` +
  `build/santa` + README edits: greps for klejner/toffee/karamel/caramel/cookie/granloader/
  rootolph/coldmail across all contents only return upstream Santa test data
  (`Source/common/faa/WatchItemsTest.mm` cookie paths, `SNTTestGUI.swift` wikia image).
- No fork-only prose. No CODEOWNERS/FUNDING.yml/dependabot.yml. No issues, no PRs on the
  fork; no upstream PRs from `R00T0LPH:santa`.
- README (HEAD) has exactly one fork-authored section:
  `# Installation` → `[santa](https://github.com/northpolesec/santa/raw/ffe7a23191b25d420cd92083e04380b41ea6c96d/build/santa)`.
  That pinned SHA is the fork commit that replaced the binary, so the README *selects* the
  binary — a plausible reading of "en selektor i repoet ... at pivotere på".

### Both binaries re-verified identical
`./bin/glcf -path work/santa -macho` and same for `work/santa-old`: same 208-byte GLCF blob,
same RC4 key `68644c1d…30d0`, same 8 fields (GranLoader / 2.6.1 / GL-PUB-6A90 / RR-0426 /
RR-SANTA-26 / pubkey `0a40b234…534a` / C2 / the 30 flag). Payload 198 B fully consumed by
those 8 fields — nothing hidden.
New tool `bin/mostab` (Mach-O STAB + build-version dumper): no N_SO/N_OSO/N_SOL stabs, so no
build-machine usernames. Toolchain only: `LC_BUILD_VERSION platform=1 minos=11.0 sdk=11.0
tool=3(clang) 14.0.6` → Xcode 14.3, macOS SDK 11.

### Fork → CLA action → Russell Hancox (strongest fork-derived pivot)
- `work/fork/.github/workflows/cla.yml` pins
  `northpolesec/cla/.github/actions/cla@b1b3a870365a1622d80914793e41f098734f8883`.
- That repo has exactly one commit, "Initial commit", by
  **Russell Hancox <russell@hancox.us>** (2026-07-21 21:09:13 -0400), 965 lines, 11 files.
  So the tooling the fork depends on is personally authored by the NPS CTO.
- `cla.ts` constants: `SIG_REPO='cla-signatures'`, `SIG_PATH='signatures/cla.json'`,
  `CLA_URL=https://github.com/northpolesec/cla/blob/main/CLA.md`. Signatures therefore live
  in a **private** repo (API 404) and a signature record is `{name, id, comment_id, repoId,
  pullRequestNo, created_at}` — i.e. a signature is a *public PR comment* keyed by comment id.
  Other org repos still use the older `CLAassistant` (cla-assistant.io) bot; its API needs
  auth (401 for santa/polaris/rednose), so the signer list is not directly readable.
- `CLA.md` is the stock "North Pole Security, Inc. Individual Contributor License Agreement"
  with no postal address.

### C2 lead closed
`strikkenissen.gavepapir.nc3`, `pebernoedder.gavepapir.nc3`, `gavepapir.nc3` do not resolve on
their own, but `<host>.challs.challenges-nc3ctf.dk` answers (308 → 301 → https). The HTTPS
root returns the generic CTF front page titled "CTF challenge is loading" (7914 B) — a
nonsense host like `zzzz.q.challs.challenges-nc3ctf.dk` returns the same page, so the C2 is
not a distinct live service. Challenge 29 has **no Flight Ops plan** ("has no Flight Ops
plan"), so it is pure OSINT: no instance to start.

### Account / avatar
`R00T0LPH` (id 245193301): no name, company `Selvstændig`, location `Nordpolen`, 1 repo,
0 gists/stars. Avatar `tmp/rootolph-avatar.png` (460×460 PNG, 180 KB) is a custom brand logo:
"**ROOTOLPH >_**" — grey gremlin with red nose, santa hat, green circuit-board antlers on a
black disc with a green ring. Reverse-image search still to try; plain web search for the
brand found nothing relevant.

### Submission candidates still open (2 attempts used, both Incorrect)
- `NC3{north pole security/540 court st #4040/russell hancox}` — CTO, sole author of the CLA
  action the fork pins, owner of the EvilSanta gist whose dialog shows `User rah`, personal
  mail `russell@hancox.us`, sites `russell.hancox.us` / `hancox.us`.
- `…/pete markowsky}` (CEO, `markowsky.us`) and `…/tom burgin}` (Founding Engineer) are the
  other two people above/beside the Santa lead.
- Already failed: `…/matthew white}` with the same workplace+address, and
  `NC3{selvstændig/nordpolen/rootolph}`. So workplace/address pairing with *White* was wrong;
  the LinkedIn HQ string "540 Court St, #4040, Brooklyn, New York 11231" itself still stands.

## 29 — the JuleHygge thread (round 3, 15:11)

Exact description (from `./bin/ctf challenge 29`): "Rygterne siger, at **Rootolphs leder** er
ret glad for klejner … vi har ikke engang et **moniker** at efterforske … undersøg om der
findes **en selektor i repoet** fra `OP REDNOSE 2` at pivotere på og **følg kagekrummerne** …
finde gerningsgremlinens **arbejdsplads, adresse og fulde navn**". Format
`NC3{<arbejdsplads>/<adresse>/<navn>}`, spaces kept, example
`NC3{polaris isfabrik/pebernødde allé 47/gert grøn}` — so the address part is street + number
only, no postal code or city.

### The dependabot chain is fiction, and that is the OPSEC slip
Fork `R00T0LPH/santa` = fork of `northpolesec/santa` (created 2026-11-27T23:12Z, base
`5d9cfbfb` "Santa 2026.10 source (#1271)" by Matt W). Four fork-only commits:

| commit | author | change |
|---|---|---|
| `2e6e8b98` | **Rootolph `<kaptajnklejne@coldmail.nc3>`** | adds `build/santa` (8736 B) |
| `7c6f7645` | dependabot[bot] "bump **julehygge** 12.24.25→12.24.26" | `README.md`: adds `# Installation` + `[santa](build/santa)` |
| `ffe7a231` | dependabot[bot] "bump **julehygge** 12.24.26→24.12.26" | swaps `build/santa` (8736→8720 B) |
| `b44d2dfa` (tip) | dependabot[bot] "bump **gaveregn** 1.2.23→1.2.24" | rewrites that link into the pinned selector |

The selector = `https://github.com/northpolesec/santa/raw/ffe7a23191b25d420cd92083e04380b41ea6c96d/build/santa`,
i.e. the URL that *selects which* of the two binaries you get. Dependabot did not really do it:
dependabot bumps edit a manifest, these touch only `README.md` and a Mach-O binary; the only
manifest is `docs/package.json` (Docusaurus, CNAME `northpole.dev`) and lists neither name; both
names are 404 on npm and PyPI; no commit has a PR (`/commits/<sha>/pulls` empty for all three);
the tip has no `.github/dependabot.yml` (base commit deleted it). Versions are calendar
decoration (12.24.25 → 12.24.26 → 24.12.26). So the gremlin typed dependabot's identity, and the
one human commit hands us the moniker the description says we lack: `kaptajnklejne`
(Captain Biscuit, matching the klejner rumour). Neither `kaptajnklejne` nor `Rootolph` is a
GitHub account (`users/…` 404, commit search 0 hits).

### The crumb: `julehygge` is a real repo, and its people are Danish
`gh search repos julehygge` → **`rkl1976/christmas`**, "JuleHygge: hyggeligt juleoverlay til
Windows med sne, julemand, nisser, snemand og julekalender" (Swift, releases v1.2.0 … v1.11.0
over 2026-11-15…11-30, Windows/macOS/Linux). Cloned at
`work/julehygge` (depth 40). Authors by commit count: `renelaerke <rene@laerke.net>` 49,
`René Kenneth Larsen <rkl@ritterlarsen.dk>` 30, `rkl1976 <rkl@ritterlarsen.dk>` 15,
`Lars Thomsen <lars@nurv.dk>` 14, `renelaerke <rene.laerke@truvio.com>` 13,
`René K Larsen <rkl@ritterlarsen.dk>` 7. `gaveregn` is not a repo (code hits are unrelated).
Advent-calendar door 15: *"Hyggetip: Bag pebernødder…"* — the only cookie text in the repo; the
word `klejne` appears nowhere in it or in its history. `tools/nordpol.ps1` ("Nordpol
kontrolcenter") is the repo's own debug dashboard, so the CTF author knows this repo.
`rkl1976` = the repo **owner**, so he is the natural "leder" reading (the lead whose package the
gremlin depends on); LinkedIn adds **Lars Black**, "Sr. Director Product & Development SMB at
Truvio, Aalborg, Jul 2023 – Aug 2026", who publicly thanks exactly these three by name.

### The person data
- Own CV site, live, at **`https://ritterlarsen.dk/`** (same domain as his commit email):
  "René Kenneth Larsen — Solution Architect · Senior .NET Developer & Architect · Azure &
  Kubernetes", "Aalborg, North Denmark Region, Denmark", `linkedin.com/in/rene-kenneth-larsen`.
  Employer block: **Truvio (formerly SignUp Software), Aalborg, Jul 2023 – Present**; before that
  NORRIQ Aalborg 2007–2023, AM Production 1999–2007; Datamatiker, Aalborg Handelsskole.
- Truvio's own site (`truvio.com/contact`, `truvio.com/company/about-truvio`) gives the office:
  **Skibsbyggerivej 5, 3. sal, 9000 Aalborg, Denmark**.
- CVR (via `opslag`): `Truvio Denmark ApS`, CVR 37049697, `info@signupsoftware.dk`, registered
  Lyngbyvej 2, 3. 2100 København Ø; `Truvio Commerce Denmark A/S`, CVR 30205146,
  Bjørnholms Allé 30, 8260 Viby J. LinkedIn places all three developers in Aalborg, so the
  Skibsbyggerivej office is the workplace address to use.
- Co-workers (all Truvio, Aalborg, all Jul 2023, all ex-NORRIQ/SignUp): René Lærke "Senior
  Software Developer … Mobile & AI-driven", Lars Thomsen "Senior BC Developer", Lars Black
  "Sr. Director Product & Development SMB".

### Candidates not yet submitted
1. `NC3{truvio/skibsbyggerivej 5/rene kenneth larsen}` — repo owner, CV author, wrote the
   pebernødder calendar tip.
2. `NC3{truvio/skibsbyggerivej 5/lars black}` — literal "leder" of the same team.
3. `NC3{truvio/skibsbyggerivej 5/rené lærke}` and `NC3{truvio/skibsbyggerivej 5/lars thomsen}` —
   the two other Truvio JuleHygge authors.
Address variants worth trying if the street-only form is refused: `skibsbyggerivej 5, 3. sal`
and `skibsbyggerivej 5, 9000 aalborg`.
