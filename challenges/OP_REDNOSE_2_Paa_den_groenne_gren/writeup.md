# OP REDNOSE 2: På den grønne gren — writeup

| | |
| --- | --- |
| CTF | NC3CTF 2026 |
| CTFd id | 28 |
| Category | OP REDNOSE — OSINT (tag medium,osint) |
| Difficulty | medium |
| Points | 781 (dynamic) |
| Flag | `NC3{never_use_a_fork_for_risengrød}` |

## Story

A nisse downloaded well-known security software for her **Mac** from what looked like the
official repository and got infected: "Der er vist gremlins i mosen." The software is
[Santa](https://github.com/northpolesec/santa) by North Pole Security, and the payload is
the CTF's Gootloader analogue, **GranLoader**. Challenges 27, 28, 29 and 30 share one
instance (`./bin/ctf instance 28 create`).

## What to look at

The pinned README links a prebuilt Mac binary:

```
https://github.com/northpolesec/santa/raw/ffe7a23191b25d420cd92083e04380b41ea6c96d/build/santa
```

`work/santa` is 8720 bytes, Mach-O x86_64 PIE, sections `__text`, `__const`, `__cstring`,
`__glcfg`, `__LINKEDIT`, with symbols `_run_client`, `_process_jobs`, `_post_to_proxy`,
`_decrypt_config`, `_check_configuration`, `_CONFIG_BLOB`, `_BUILD_KEY`. It is **not**
upstream Santa (upstream is Objective-C++ built with Bazel); `northpolesec/santa` is an
independent org project (`fork: false`, homepage `https://northpole.dev`, 910 stars, created
2024-09-30).

Three CTF-authored commits carry the binary and none of them is reachable from a branch, tag
or pull request — they are dangling commits grafted in:

| sha | subject | author | `build/santa` blob |
| --- | --- | --- | --- |
| `2e6e8b98` | Add prebuilt binary | **Rootolph** `<kaptajnklejne@coldmail.nc3>`, 2026-11-28 00:15 +0100 | `3b3ffccd…` (8736 B) |
| `ffe7a231` | build(deps-dev): bump julehygge 12.24.26 → 24.12.26 | dependabot[bot], 01:02 | `ed061899…` (8720 B) |
| `b44d2df` | build(deps-dev): bump gaveregn 1.2.23 → 1.2.24 | dependabot[bot], 01:10 | `ed061899…`, only README line 23 changes |

All 33 branches, 25 tags and 1128 PR heads have no `build/` directory at all, and the 25
releases ship stock Santa in their `.dmg`/`.pkg`/`.tar.gz` assets (`santa-2026.10.pkg`
unpacks with `bsdtar -xf` to 41 files / 137 MB, no `GLCF` string anywhere). So `build/santa`
exists only because someone put it there — and that someone is the answer.

## The solve

The chain was pushed by the account that **forked** the repository. Sort the forks newest
first and read that profile's bio:

```sh
gh api repos/northpolesec/santa/forks?sort=newest | jq -r '.[0].full_name'   # R00T0LPH/santa
gh api users/R00T0LPH | jq -r '.bio'
```

`R00T0LPH` forked `northpolesec/santa` at `2026-11-27T23:12:02Z`, one repo, no followers, no
gists, `company: Selvstændig`, `location: Nordpolen`, account created 2025-11-20. Its bio is:

```
NC3{never_use_a_fork_for_risengrød}
```

The title "På den grønne gren" ("on the green branch") is the pointer: the fork is the branch
the payload came in on.

## What was ruled out

Ten submissions were tried against the config values before the fork was found — all
incorrect: `NC3{granlader_din_juleglede}`, `strikkenissen.gavepapir.nc3/juleproxy.php`,
`RR-SANTA-26`, `GL-PUB-6A90`, `RR-0426`, `2.6.1`, `strikkenissen.gavepapir.nc3`,
`northpolesec/santa`, `build/santa`, and `NC3{slaedens_rute_stod_i_konfigurationen}` (which
belongs to 30).

The gated licence page is a single page: `GET /julegavekort/` with `User-Agent` containing
`Polarulv/2412`, a `Referer` on the search host and no `julebesoeg` cookie returns 1257 bytes
with `licence=NC3{gonna_find_out_who's_naughty_or_nice}` (the flag for 27) and
`file=gavekort.exe`, identical for every browser/UA/referer combination tried. `/downloads/`
serves only `gavekort.exe` (132116 B, `application/x-msdos-program`). The config's C2 path
`/juleproxy.php` 404s on both hosts, and `*.gavepapir.nc3` does not resolve locally.

## Artifacts

- Notes: `challenges/OP_REDNOSE_2_Paa_den_groenne_gren/notes.md`
- Mac sample: `work/santa`; package: `work/pkg/`
- Config decoder for both platforms: `challenges/OP_REDNOSE_2_Paa_den_groenne_gren/solver/glcf/` → `bin/glcf`
- Gate prober: `bin/dlprobe2 -blog <blog> -search <search>`
- Ghidra RE service on `127.0.0.1:8899` for `_show_text` / `_process_jobs`

## Related

27 gets the gated licence page, 30 decrypts this binary's `__glcfg` config, and 29 pivots off
`Rootolph <kaptajnklejne@coldmail.nc3>`, the author of `Add prebuilt binary`.
