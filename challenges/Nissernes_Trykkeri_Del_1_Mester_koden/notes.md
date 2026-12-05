# Nissernes Trykkeri Del 1: Mester-koden — notes

CTFd id 49, category Web, dynamic value ~984. Flag is the print shop's
mesterkode, stored in `indstillinger` (`trykkeriets_mesterkode`, seeded as
`__FLAG1__`), reachable "without access to anything" — i.e. as an anonymous
visitor.

## Instance

`./bin/ctf instance 49 create` →
`https://nissernes-trykkeri-1-mester-kode-226708d1b649d595-ctf.challs.challenges-nc3ctf.dk`
(1 h TTL; recreate when it expires). Apache 2.4.71, PHP 8.2.36.

## Live probes (2026-12-05)

- `GET /api/tryksager` works, same seed data as the handout (ids 1-4).
- Registered `lars/test1234` (id 2, role `laerling`) and logged in; token works.
- Seeded `rasmus` (trykmester): `rasmus`, `password`, `trykmester`, `jul` all
  `forkert_login`. Unknown password — do not guess-brute yet.
- `POST /api/brugere/opret-med-rolle` needs role trykmester; even via `/api/batch`
  the batch handler checks the role, so batch does not bypass auth.
- `POST /api/skabeloner` (PHP template write into `app/skabeloner/`) needs
  trykmester. Without it: `kraever_rolle_trykmester`.
- `GET /skabeloner/p1.php` → `ukendt_rute` (no template file exists yet; when
  one exists Apache serves it directly — that is the intended RCE sink).
- `.htaccess` in lib/ and routes/ denies direct hits; `config.php` executes
  silently (empty output, defines only).
- No `/api/indstillinger`, `/api/flag`, phpinfo, server-info routes (all 404).
  `server-status` gives 403 (Apache).
- tryksager ids 5-12: `ikke_fundet`; skabelon_forslag forhandsvis ids 1-12:
  `ikke_fundet` (the preview route exists and answers `ikke_fundet` on GET —
  consistent with the source).

## Source audit — the layer list (6-7 "lag af sikkerhed")

From reading the handout (`work/web_nissernes-trykkeri-del-1-mester-koden/`):

1. Front: static landing page, `script.js` only calls `/api/tryksager`.
2. Router `Rutetavlen`: method+path match; `{id}` params cast by schema.
3. Auth: `Bearer <64 hex>` session token, roles laerling/trykmester.
4. `/api/tryksager` list: raw SQL with `$type` quoted from `type` param —
   string-concatenated WHERE.
5. `TryksagRepository::opret/gem` build INSERT/UPSERT from array keys —
   **column names come from the field array** (injection surface if a route
   passes attacker-controlled keys).
6. `/api/skabeloner` upload: writes `indhold` verbatim to
   `app/skabeloner/<navn>.php`, served by Apache → PHP execution. Needs
   trykmester role (gate).
7. `Sagsbehandler` batch: merges query + path params per sub-request.

Flag lives in `indstillinger`, which **no route in the handout reads**. So the
chain must reach it without the seeded rasmus password:

## Open leads

- A: create a trykmester via a route the handout doesn't show (live-only
  route) — sweep found none yet.
- B: `opret-med-rolle` accepts arbitrary `rolle` string but validates against
  the two known roles; role check is `in_array` strict.
- C: The batch endpoint's per-sub-request role check uses `Auth::harRolle`, which
  honours `Auth::visSom()` — and `skabelon_forhandsvis` calls `visSom` with
  the forslag's ejer. If a skabelon_forslag row exists with ejer_id of a
  trykmester... but no forslag rows exist (5-12 empty).
- D: The flag may be readable via SQL once any injection works: the tryksager
  list `type` param is concatenated raw (quoted, so needs `'` breakout);
  `side_storrelse` is int-cast; `udelad_trykker` int_liste. Test `' UNION`
  on `type` via GET query string (POST merges body JSON — both routes
  reachable).
- E: rasmus password might be weakly guessable or in a hint. Check CTFd hints
  endpoint for id 49.

## Full source re-read (2026-12-05, second pass)

Trace of every path to the flag:

1. **No route reads `indstillinger`.** The flag leaves the database only via a
   query we control or an uploaded PHP template.
2. **The one RCE sink** is `skabelon_upload`: writes `indhold` verbatim to
   `app/skabeloner/<navn>.php`; `.htaccess` serves existing files directly, so
   Apache executes it. A template with `<?php ... ?>` is the shell.
3. **The gate is structural:** `Auth::harRolle()` reads only
   `$_SERVER['HTTP_AUTHORIZATION']`; batch sub-requests never set `$_SERVER`,
   so a sub-request can never carry its own token. Every placement tested
   (outer header, sub field, sub sti query, headers/meta objects) 403s.
4. **Rasmus is unreachable by design:** his hash is a fake bcrypt string
   (`$2y$10$usuusu...`), so `password_verify` can never succeed.
5. **No route inserts a `skabelon_forslag` row**, so the `Auth::visSom()`
   preview chain has nothing to preview.

**Conclusion:** with the handout exactly as written, no chain reaches the
flag. The live build must differ — confirmed differences: POST routes accept
query-string parameters, and batch sub-requests ignore the JSON body.

## Live/source differences confirmed

- POST routes accept query-string parameters (handout `index.php` merges only
  a JSON body).
- Batch sub-requests read params only from the `sti` query string, not the
  JSON body (a sub-request login with body params returns `forkert_login`).
- The `type` parameter on `/api/tryksager` is **not injectable** on the live
  build: sqlmap level 5 / risk 3, all techniques (BEUSTQ), 33 minutes, tested
  `type`, User-Agent, Referer, Host and the URI itself — all negative
  (`tmp/sqlmap49.log`). The handout's raw `WHERE type = $type` concatenation
  is evidently bound or quoted differently live.
- `side_storrelse=-1` gives `intern_fejl` (LIMIT -1 is a SQL error), so the
  LIMIT interpolation is live; but sqlmap found no injection there either.

## Next ideas (not yet tried)

- A live-only route that creates a trykmester or reads `indstillinger`.
- A way to make the gate read a token from params instead of `$_SERVER`.
- The challenge text says "without access to anything" — the anonymous path
  is intended; re-examine which anonymous input actually reaches SQL on the
  live build (sqlmap says none of the obvious ones).
## Third pass (2026-12-05, live instance re-probed)

Confirmed on the live build (instance recreated, Apache 2.4.71 / PHP 8.2.36):

- `GET /api/tryksager` works; seeded rows 1-4 only; ids 5-20 are `ikke_fundet`.
  No `skabelon_forslag` row exists, so `Auth::visSom()` never fires.
- Registered `lars2/test1234` (id 2, role `laerling`); token works.
- `rasmus` is unreachable: his bcrypt hash
  `$2y$10$usuusuusuusuusuusuusuOYnVJbQ1234567890abcdefghijklmno` is 60 chars
  (valid bcrypt) but the tail is synthetic (`1234567890abcdefghijklmno`), so no
  password verifies — checked with Python bcrypt over a wordlist, all false.
- `POST /api/brugere/opret-med-rolle` → `kraever_rolle_trykmester` (403), both
  directly and via `/api/batch` (the sub-request's `Auth::harRolle` reads the
  OUTER request's `$_SERVER`, which carries only the laerling token).
- `POST /api/skabeloner` (the RCE sink) → same 403, directly and via batch.
- No injection reaches the DB: `type` is `PDO->quote`d, `side_storrelse` is
  int-cast, `udelad_trykker` is `int_liste`. `LIMIT $sideStr` is the only raw
  interpolation and it is an int. sqlmap (level 5 / risk 3, all techniques)
  found nothing.
- Route sweep for an `indstillinger`/`flag`/`mesterkode` route: all 404.
  `/server-status` 403 (Apache). `config.php` executes empty; `lib/` and
  `routes/` are 403 via `.htaccess`, so the live source cannot be read.
- `skabelon_forhandsvis?forslag_id=1|2` → `ikke_fundet` (the rows are `trykjob`,
  not `skabelon_forslag`).

**Conclusion unchanged:** with the handout exactly as written, no chain reaches
the flag, and the live build shows no extra route or seed row that would open
one. The gate (`Auth::harRolle` reading only `$_SERVER['HTTP_AUTHORIZATION']`)
plus rasmus's fake hash block every path. The flag sits in `indstillinger`,
which no route reads.

This is the strongest statement yet: the intended chain must rely on something
the handout does not show — most likely a live-only route or a seed row that
the deployed build has but the handout's `schema.sql` does not. Both were
probed for and not found on this instance.
