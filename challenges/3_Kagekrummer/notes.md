# 29 — OP REDNOSE 3: Kagekrummer

1000 pts, category OP REDNOSE, tags easy/osint, 0 solves at the time of writing.
No files, and no Flight Ops plan: `./bin/ctf instance 29` reports "has no Flight Ops plan",
so this is a pure OSINT challenge with nothing to start.

## What the challenge asks

The Danish text says the leader of Rootolph is fond of biscuits ("klejner"), we have no moniker
to investigate, and there is "en selektor i repoet fra `OP REDNOSE 2`" to pivot on, after which
we follow the cake crumbs ("kagekrummerne").

Answer format: `NC3{<arbejdsplads>/<adresse>/<navn>}`, spaces preserved. The official example is
`NC3{polaris isfabrik/pebernødde allé 47/gert grøn}`, so the address part is street plus number
only, without postal code or city.

## The chain that produces the answer

1. The `OP REDNOSE 2` repo is `northpolesec/santa`, forked as `R00T0LPH/santa`
   (created 2026-11-27T23:12Z, base `5d9cfbfb` "Santa 2026.10 source (#1271)" by Matt W).
   Local clone: `work/fork`.
2. The fork has four fork-only commits. Only one has a human author:

   | commit | author | change |
   |---|---|---|
   | `2e6e8b98` | **Rootolph `<kaptajnklejne@coldmail.nc3>`** | adds `build/santa` (8736 B) |
   | `7c6f7645` | dependabot[bot] "bump **julehygge** 12.24.25→12.24.26" | `README.md`: adds `# Installation` + `[santa](build/santa)` |
   | `ffe7a231` | dependabot[bot] "bump **julehygge** 12.24.26→24.12.26" | swaps `build/santa` (8736→8720 B) |
   | `b44d2dfa` (tip) | dependabot[bot] "bump **gaveregn** 1.2.23→1.2.24" | rewrites that link into the pinned selector |

3. The **selector** the description points at is the README line, which pins one binary:
   `https://github.com/northpolesec/santa/raw/ffe7a23191b25d420cd92083e04380b41ea6c96d/build/santa`.
   Dependabot did not really make these commits: dependabot bumps edit a manifest, and these touch
   only `README.md` and a Mach-O binary. The only manifest, `docs/package.json` (Docusaurus,
   CNAME `northpole.dev`), lists neither package name. Neither name exists on npm or PyPI. No
   commit has a pull request. The tip has no `.github/dependabot.yml`. The versions are calendar
   decoration: 12.24.25, 12.24.26, 24.12.26. So the gremlin typed dependabot's identity by hand,
   and the single human commit hands over the moniker the description says we lack:
   `kaptajnklejne`, Captain Biscuit, which matches the biscuit rumour.
4. Neither `kaptajnklejne` nor `Rootolph` is a GitHub account (`users/…` returns 404 and commit
   search returns no hits), so the pivot has to leave GitHub through the fake package name.
5. `gh search repos julehygge` returns **`rkl1976/christmas`**, "JuleHygge: hyggeligt juleoverlay
   til Windows med sne, julemand, nisser, snemand og julekalender" (Swift, releases v1.2.0 through
   v1.11.0 over 2026-11-15 to 2026-11-30). Local clone: `work/julehygge`. `gaveregn` is not a
   repo; its code hits are unrelated.
6. Authors of that repo by commit count: `renelaerke <rene@laerke.net>` 49,
   `René Kenneth Larsen <rkl@ritterlarsen.dk>` 30, `rkl1976 <rkl@ritterlarsen.dk>` 15,
   `Lars Thomsen <lars@nurv.dk>` 14, `renelaerke <rene.laerke@truvio.com>` 13,
   `René K Larsen <rkl@ritterlarsen.dk>` 7.
7. The crumb inside it: Advent-calendar door 15 says *"Hyggetip: Bag pebernødder…"*, the only
   cookie text in the repo. The word `klejne` appears nowhere in the repo or its history.
   `tools/nordpol.ps1` ("Nordpol kontrolcenter") is that repo's own debug dashboard, which shows
   the CTF author knows the repo.

## The people

`rkl1976` is the repo owner, so he is the natural reading of "leder". His CV site is live at
<https://ritterlarsen.dk/> on the same domain as his commit email: "René Kenneth Larsen —
Solution Architect · Senior .NET Developer & Architect · Azure & Kubernetes", "Aalborg, North
Denmark Region, Denmark", `linkedin.com/in/rene-kenneth-larsen`. Employer block: Truvio (formerly
SignUp Software), Aalborg, Jul 2023 to present; before that NORRIQ Aalborg 2007–2023 and AM
Production 1999–2007; Datamatiker at Aalborg Handelsskole.

Truvio's own site (`truvio.com/contact`, `truvio.com/company/about-truvio`) gives the office as
**Skibsbyggerivej 5, 3. sal, 9000 Aalborg, Denmark**.

CVR register (`opslag`): `Truvio Denmark ApS`, CVR 37049697, `info@signupsoftware.dk`, registered
at Lyngbyvej 2, 3., 2100 København Ø; and `Truvio Commerce Denmark A/S`, CVR 30205146, Bjørnholms
Allé 30, 8260 Viby J. LinkedIn places all three other developers in Aalborg, so Skibsbyggerivej is
the workplace address to use.

Co-workers, all Truvio, all Aalborg, all from Jul 2023, all ex-NORRIQ/SignUp: René Lærke "Senior
Software Developer … Mobile & AI-driven", Lars Thomsen "Senior BC Developer", and **Lars Black**
"Sr. Director Product & Development SMB", who publicly thanks these three by name.

## Two readings, and the choice that is still owed

The description says "Rootolphs leder", the leader above Rootolph. Two people satisfy that from
this evidence, and the flag differs only in the name segment:

| candidate | why | flag |
|---|---|---|
| René Kenneth Larsen | repo owner of the package the gremlin depends on, author of the CV site, wrote the pebernødder calendar tip | `NC3{truvio/skibsbyggerivej 5/rene kenneth larsen}` |
| Lars Black | literal job-title lead ("Sr. Director Product & Development SMB") of the same team | `NC3{truvio/skibsbyggerivej 5/lars black}` |

Two further Truvio JuleHygge authors are weaker but untested: René Lærke and Lars Thomsen, same
workplace and address segments.

Address variants worth trying if the street-only form is refused: `skibsbyggerivej 5, 3. sal` and
`skibsbyggerivej 5, 9000 aalborg`.

## Submissions so far

Two attempts used, both incorrect:

1. `NC3{north pole security/540 court st #4040/russell hancox}`
2. `NC3{selvstændig/nordpolen/rootolph}`

The first paired the North Pole Security workplace and its LinkedIn HQ string with the NPS CTO, so
the whole North Pole Security branch of the tree is ruled out, including the other two people above
or beside the Santa lead there (`pete markowsky`, `tom burgin`) and `matthew white`.

## Dead ends worth not repeating

- `build/santa` and its older twin decrypt to the identical config: same 208-byte GLCF blob, same
  RC4 key `68644c1d…30d0`, same eight fields (GranLoader, 2.6.1, GL-PUB-6A90, RR-0426, RR-SANTA-26,
  the public key `0a40b234…534a`, the C2 host, and the 30 flag). The 198-byte payload is fully
  consumed by those fields, so nothing is hidden there.
- The Mach-O carries no `N_SO`/`N_OSO`/`N_SOL` stabs, so there are no build-machine usernames.
  `LC_BUILD_VERSION` only says platform 1, minos 11.0, sdk 11.0, clang 14.0.6, which is Xcode 14.3
  with the macOS 11 SDK. There is no `LC_CODE_SIGNATURE` and no `__info_plist`, so the signature
  and plist hold no name either. Tools: `bin/glcf`, `bin/mosig`, `bin/mostab`.
- C2 hosts `strikkenissen.gavepapir.nc3`, `pebernoedder.gavepapir.nc3` and `gavepapir.nc3` do not
  resolve alone, but `<host>.challs.challenges-nc3ctf.dk` answers and returns the generic CTF front
  page "CTF challenge is loading" (7914 B). A nonsense host returns the same page, so the C2 is not
  a live service.
- `northpolesec/cla` has exactly one commit, "Initial commit" by Russell Hancox
  <russell@hancox.us>, and its `cla.ts` stores signatures in the private `cla-signatures` repo
  (API 404), keyed by public PR comment id. The older `CLAassistant` bot used by other org repos
  needs auth (401 for santa, polaris, rednose), so the signer list is not readable.
- `R00T0LPH` (id 245193301) has no name, company `Selvstændig`, location `Nordpolen`, one repo, no
  gists, no stars. Its avatar (`tmp/rootolph-avatar.png`, 460×460) is a custom "ROOTOLPH >_" brand
  logo; reverse-image search is still untried and a plain web search for the brand found nothing.

## Next step

Pick between the two candidates above and submit. `rene kenneth larsen` is the better-supported
reading because he owns the repo the selector names and authored the pebernødder crumb itself,
while `lars black` is the better reading of the word "leder" as a job title.
