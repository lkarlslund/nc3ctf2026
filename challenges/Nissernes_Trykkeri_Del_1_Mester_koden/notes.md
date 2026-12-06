# Nissernes Trykkeri Del 1: Mester-koden — notes

CTFd id 49, category Web, dynamic value ~984. Flag is the print shop's
mesterkode, stored in `indstillinger` (`trykkeriets_mesterkode`, seeded as
`__FLAG1__`), reachable "without access to anything" — i.e. as an anonymous
visitor.

## Call-flow map of the handout

The whole build is eight routes over nine functions plus three library classes.
This is the complete call graph; nothing else is registered or defined.

```mermaid
flowchart TD
    subgraph entry["index.php — front controller"]
        IX["parse method + path<br/>merge GET and the JSON body"]
        IX --> FIND["Rutetavlen::find metode + sti"]
        FIND -->|no match| U404["404 ukendt_rute"]
        FIND -->|match| KOER["Rutetavlen::koer"]
    end

    subgraph rutetavlen["Rutetavlen — lib"]
        KOER --> GATE1{"route needs a role?"}
        GATE1 -->|yes| KR["Auth::kraevRolle"]
        KR --> HR1["Auth::harRolle"]
        GATE1 -->|no| SAN
        HR1 -->|false| F403["403 kraever_rolle_X"]
        HR1 -->|true| SAN["Rutetavlen::saniter"]
        SAN --> NOTE["declared fields cast to int / int_liste<br/>UNDECLARED fields kept raw"]
    end

    subgraph handlers["route handlers"]
        SAN --> TL["tryksager_liste<br/>GET /api/tryksager"]
        SAN --> TE["tryksager_enkelt<br/>GET /api/tryksager/id"]
        SAN --> BO["bruger_opret<br/>POST /api/brugere"]
        SAN --> BL["bruger_login<br/>POST /api/brugere/login"]
        SAN --> BMR["bruger_opret_med_rolle<br/>POST /api/brugere/opret-med-rolle<br/>GATE trykmester"]
        SAN --> SU["skabelon_upload<br/>POST /api/skabeloner<br/>GATE trykmester — the RCE sink"]
        SAN --> SF["skabelon_forhandsvis<br/>GET /api/skabeloner/forhandsvis"]
        SAN --> BB["batch_behandl<br/>POST /api/batch"]
    end

    subgraph sagsbehandler["Sagsbehandler::behandl — batch"]
        BB --> P1["pass 1 fundneRuter<br/>appends for EVERY input"]
        P1 --> P2["pass 2 valideret<br/>uses continue on a bad sti<br/>so the indices SHIFT"]
        P2 --> P3["pass 3 loops fundneRuter by i<br/>pairs route[i] with valideret[i]<br/>THE DESYNC"]
        P3 --> GATE2{"Auth::harRolle<br/>on the route's own role"}
        GATE2 -->|false| F403B["403"]
        GATE2 -->|true| HAND["handler with the params at valideret[i]"]
    end

    subgraph repo["TryksagRepository — lib"]
        TL --> CFH["cacheForhaand<br/>caches list rows by id"]
        TE --> HENT["hent<br/>array_key_exists means cache hit<br/>caches NULL misses too"]
        HENT --> OMM["opdaterMaterialeMaal<br/>only when materiale_url is set"]
        OMM --> GEM["gem<br/>UPSERT with columns = array_keys<br/>caches the CALLER's array"]
        OPR["opret<br/>DEAD CODE — no caller"]
    end

    subgraph auth["Auth — lib"]
        HR1 --> NUB["nuvaerendeBruger"]
        HR2["Auth::harRolle"] --> NUB
        NUB --> VIS{"static visesSom<br/>already set?"}
        VIS -->|yes| RETVIS["return it — overrides the header"]
        VIS -->|no| HDR["read the Bearer header from SERVER<br/>64 hex token"]
        HDR --> JOIN["SELECT id, navn, rolle<br/>FROM sessioner JOIN brugere"]
        SF --> VS["Auth::visSom with the ejer<br/>THE ONLY CALLER"]
        VS -.->|sets the static for<br/>the rest of the request| VIS
    end

    subgraph db["Database — lib"]
        JOIN --> Q["query on a raw SQL string"]
        HENT --> Q
        GEM --> Q
        CFH -.-> Q
    end

    style P2 fill:#5c1a1a,stroke:#f0a0a0,color:#fdf6e3
    style P3 fill:#5c1a1a,stroke:#f0a0a0,color:#fdf6e3
    style GEM fill:#4a3a10,stroke:#e8c060,color:#fdf6e3
    style HENT fill:#4a3a10,stroke:#e8c060,color:#fdf6e3
    style CFH fill:#4a3a10,stroke:#e8c060,color:#fdf6e3
    style OPR fill:#2a2a2a,stroke:#888,color:#ccc
    style SU fill:#123c2a,stroke:#6fdc9a,color:#fdf6e3
    style VS fill:#12304a,stroke:#6fb4dc,color:#fdf6e3
```

Red = the two index/cache bugs. Amber = the cache faults. Green = the RCE sink.
Blue = the only `visSom` caller. Grey = dead code.

### Function notes

| function | file | what it does | the catch |
| --- | --- | --- | --- |
| `Rutetavlen::find` | lib/Rutetavlen.php | matches metode + path, `{id}` → `[^/]+` | a word like `/api/tryksager/gem` matches `{id}` and int-casts to 0 |
| `Rutetavlen::saniter` | lib/Rutetavlen.php | casts declared `int`/`int_liste`; **keeps undeclared fields raw** | no handler reads an undeclared field |
| `Rutetavlen::koer` | lib/Rutetavlen.php | gates, sanitises, dispatches | the gate reads only `$_SERVER` |
| `Sagsbehandler::behandl` | lib/Sagsbehandler.php | three-pass batch | **pass 2 `continue`s, so params shift** |
| `Auth::nuvaerendeBruger` | lib/Auth.php | static first, else the Bearer header | batch sub-requests share the outer `$_SERVER` |
| `Auth::visSom` | lib/Auth.php | sets the static override | **one caller**, behind a guard |
| `Auth::harRolle` / `kraevRolle` | lib/Auth.php | role check / 403 | no parameter path in |
| `TryksagRepository::hent` | lib/TryksagRepository.php | cached single lookup | **caches NULL misses as hits** |
| `TryksagRepository::cacheForhaand` | lib/TryksagRepository.php | caches list rows by id | serves them to **any** id, filter ignored |
| `TryksagRepository::gem` | lib/TryksagRepository.php | UPSERT from `array_keys` | caches the **caller's** array; one caller |
| `TryksagRepository::opret` | lib/TryksagRepository.php | plain INSERT from `array_keys` | **dead code — no caller** |
| `Database::hentAlle/hentEn` | lib/Database.php | raw `query()`, emulated prepares | multi-statements off, so no stacked queries |
| `tryksager_liste` | routes/tryksager_routes.php | list with `type`, `udelad_trykker`, `side_storrelse` | all three escaped or int-cast |
| `tryksager_enkelt` | routes/tryksager_routes.php | single row; triggers the materiale update | the only path into `gem` |
| `opdaterMaterialeMaal` | routes/tryksager_routes.php | sets `bredde`/`hoejde` = 100 | only adds existing columns |
| `bruger_opret` | routes/bruger_routes.php | self-register | **hardcodes `'laerling'`** |
| `bruger_opret_med_rolle` | routes/bruger_routes.php | the only way to write `trykmester` | **gated behind `trykmester`** |
| `bruger_login` | routes/bruger_routes.php | `password_verify`, inserts a session | rasmus's hash is typed, not computed |
| `skabelon_upload` | routes/skabelon_routes.php | writes `indhold` verbatim to `skabeloner/<navn>.php` | **the RCE sink**, gated `trykmester` |
| `skabelon_forhandsvis` | routes/skabelon_routes.php | previews a forslag, calls `visSom` | needs a `skabelon_forslag`/`publiceret` row |
| `batch_behandl` | routes/batch_routes.php | delegates to `Sagsbehandler` | — |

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

## Fourth pass — the three abuses asked about (2026-12-06)

Fresh instance. Tested each candidate abuse directly.

### 1. Creating users (`bruger_opret`)

`POST /api/brugere` works for anyone: `{"navn":"abuser","adgangskode":"pw12345"}`
→ `{"status":"oprettet","id":2}`, and login returns a token with
`rolle: "laerling"`. The handler **hardcodes** `'laerling'` in the INSERT, so a
created user can never be a trykmester through this route.

Quoting is sound: registering with the password `p"ss'w0rd` (both quote
characters) succeeded and logged back in, because `$navn` is regex-stripped to
`[a-zA-Z0-9_]` and `$hash` is bcrypt output. No injection here.

### 2. `saniter` keeping undeclared fields

Confirmed the behaviour: `Rutetavlen::saniter` copies `$raa` into `$ud`, casts
only the declared fields (`int`, `int_liste`), and leaves everything else
**raw and uncast**. Passing `rolle` and `id` to `POST /api/brugere` did reach
the handler's `$params` — but **no handler reads an undeclared field**:

| handler | schema fields | fields the handler reads |
| --- | --- | --- |
| `bruger_opret` | navn, adgangskode | navn, adgangskode |
| `bruger_opret_med_rolle` | navn, adgangskode, rolle | navn, adgangskode, rolle |
| `bruger_login` | navn, adgangskode | navn, adgangskode |
| `skabelon_upload` | navn, indhold | navn, indhold |
| `skabelon_forhandsvis` | forslag_id | forslag_id |
| `tryksager_liste` | type, udelad_trykker, side_storrelse | all three |
| `tryksager_enkelt` | id | id |
| `batch_behandl` | forespoergsler | forespoergsler |

So the pass-through is a real feature that **nothing uses**. It is a loaded
gun with no trigger pulled.

The `int_liste` cast also kills the one string path: `tryksager_liste` has an
`else { $liste = (string)$udelad; }` branch that would interpolate raw, but
`saniter`'s `int_liste` branch always `array_map('intval', …)`, so `$liste` is
always integers. Verified live: a UNION smuggled through `udelad_trykker`
returned the ordinary 4 rows, no extra row.

### 3. `Auth::visSom`

This is the strongest lead and it is **structurally real**: `$visesSom` is a
static that `nuvaerendeBruger()` returns *first*, so once anything calls
`visSom($bruger)`, every later `harRolle()` in that request sees that user's
role. In a batch, the static persists across sub-requests, so a batch could be
`[forhandsvis, opret-med-rolle]` or `[forhandsvis, skabeloner]`.

The only caller is `skabelon_forhandsvis`, and it fires only when the row is
`type='skabelon_forslag'` **and** `status='publiceret'`. Live DB check:

- `?type=skabelon_forslag` → `[]`
- `?type=publiceret` → `[]`
- every other type tried (`materiale-cache`, `forsag`, `sag`, `arkiv`) → `[]`
- `trykjob` → the 4 seeded rows
- ids 5-20 → `ikke_fundet`

And no route can create the row: `TryksagRepository::opret` has no caller, and
`gem` is only reached from `opdaterMaterialeMaal` via `tryksager_enkelt`, which
writes back the *same* row's columns. `POST /api/tryksager` is `ukendt_rute`.

`gem` does run — fetching row 2 (which has a `materiale_url`) set
`bredde`/`hoejde` to 100, confirmed on the next read. But it UPSERTs fixed
columns, so it cannot introduce a `skabelon_forslag` row.

### Verdict

All three abuses are real features of the code and none is reachable:

- user creation is locked to `laerling`;
- the undeclared-field pass-through is read by nobody;
- `visSom` needs a `skabelon_forslag`/`publiceret` row that no route creates
  and the seed does not contain.

So the gate stays closed unless the deployed build differs from `schema.sql`
in a way not visible through the API. `side_storrelse=-1` gives `intern_fejl`
(LIMIT -1), which only proves the LIMIT interpolation is live.

## Fifth pass — skabelon_forhandsvis on the CTFd instance (2026-12-06)

The earlier forhandsvis probes were on a since-recreated instance. Re-run on
the current CTFd-launched instance
(`nissernes-trykkeri-1-mester-kode-226708d1b649d595-ctf…`), which is live:

- `GET /api/skabeloner/forhandsvis?forslag_id=1..30` → `ikke_fundet` for every
  single id. No forslag row exists in the deployed database.
- Odd values too: `0`, `-1`, `999`, `abc`, empty, `1.5`, `"1 "`, `01` — all
  `ikke_fundet`. The `(int)` cast plus the type/status check rejects them all.
- Route sweep for a live-only route: `/api/tryksager/forslag`, `/gem`,
  `/opret` return 200 but that is only the `{id}` pattern matching the literal
  word and int-casting it to 0, then `ikke_fundet`. `POST /api/tryksager/5` is
  `ukendt_rute`. So the deployed build registers exactly the handout's routes.

A local PHP 8.2 + MySQL 8.4 stack was also stood up (`tmp/trykkeri49`,
docker-compose with the handout's `schema.sql` as the init script) to test the
code in isolation; it needed `a2enmod rewrite` because the handout's
`.htaccess` uses `RewriteEngine` and the php:8.2-apache image does not enable
mod_rewrite by default. That is a handout-environment detail, not a challenge
answer, and the CTFd instance remains the authority.

**Conclusion:** on the CTFd-launched instance the `visSom` path has no data to
fire on. The deployed database holds only the four `trykjob` rows, the single
`rasmus` trykmester with an unverifiable hash, and the `indstillinger` flag —
and no route reads the last one.

## Sixth pass — the Sagsbehandler::behandl index desync (2026-12-06)

Found it. `behandl` runs three passes over `$forespoergsler` and the second
one does not keep the indices aligned with the first:

```php
// Pass 1 -> $fundneRuter: appends for EVERY input (null when parseSti fails).
$fundneRuter[] = $parsed === null ? null : Rutetavlen::find(...);

// Pass 2 -> $valideret: uses `continue` when parseSti fails, so it appends
// NOTHING for that input.
if ($parsed === null) { continue; }
...
$valideret[] = ['params' => Rutetavlen::saniter(...)];

// Pass 3 -> $svar: indexes by the pass-1 position.
foreach ($fundneRuter as $i => $match) {
    $indgang = $valideret[$i] ?? null;
```

So `count($valideret) == n - (number of bad sti)`, while `count($fundneRuter) == n`.
Every bad `sti` shifts all later `$valideret` entries down by one, and pass 3
pairs route *i* with params from input *i + (bad stis before i)*.

### Confirmed live on the CTFd instance

| batch | result |
| --- | --- |
| `[bad, /api/tryksager]` | `[404, 400]` — the good sub-request loses its params |
| `[/api/tryksager, bad]` | `[200 (4 rows), 404]` — correct, nothing before it is bad |
| `[bad, /api/tryksager/1, /api/tryksager/3]` | `[404, **200 id 3**, 400]` — the handler at index 1 ran with input 2's params |

The third row is the proof: `tryksager/{id}` at index 1 returned **id 3**, which
belongs to the sub-request at index 2. The route is right (it comes from
`$fundneRuter[$i]`), the params are wrong (they come from `$valideret[$i]`).

### What the desync does and does not buy

- **It does not bypass the role gate.** The gate reads
  `$match['rute']['kraever_rolle']` from `$fundneRuter[$i]`, so the route's own
  gate still applies to its own slot. A gated sub-request 403s regardless of
  the shift: `[bad, /api/skabeloner, /api/tryksager/1]` → `[404, 403, 400]`.
- **It does not fire `visSom` either.** `skabelon_forhandsvis` calls
  `Auth::visSom($indsender)` only after the row passes the
  `type='skabelon_forslag'`/`status='publiceret'` check, and with no such row
  every id returns `ikke_fundet` before reaching it. `[forhandsvis?forslag_id=1,
  opret-med-rolle]` → `[200 ikke_fundet, 403]`.
- **What it does buy is param substitution.** Any handler can be fed another
  sub-request's sanitised params. That is a real capability, but every handler
  in this build reads only its own declared fields, and the values that matter
  (`id`, `navn`, `indhold`, `rolle`, `type`) are all still attacker-chosen —
  so substitution changes *which* request supplies them, not *what* is possible.

### Verdict

The desync is a genuine logic error and the first concrete bug found in the
handout. It is not, on its own, the missing chain: it cannot reach the
trykmester gate nor fire `visSom`. It stays on the list as the mechanism to
re-test once a forslag row or a trykmester token exists.

## Seventh pass — the TryksagRepository cache (2026-12-06)

`TryksagRepository` has three cache faults, all in the same static array:

```php
private static array $cache = [];

public static function hent(int $id): ?array
{
    if (array_key_exists($id, self::$cache)) {   // (a) NULL is a valid cache hit
        return self::$cache[$id];
    }
    $row = Database::hentEn("SELECT * FROM tryksager WHERE id=" . $id);
    self::$cache[$id] = $row;                     // (a) caches the miss
    return $row;
}

public static function cacheForhaand(array $raekker): void
{
    foreach ($raekker as $r) {
        if (isset($r['id'])) {
            self::$cache[(int)$r['id']] = $r;     // (b) list rows poison the cache
        }
    }
}

public static function gem(array $felter): void
{
    ...
    self::$cache[$id] = $felter;                  // (c) caches the CALLER's array
}
```

### (a) A miss is cached as a hit

`array_key_exists` is true for a stored `null`, so a failed lookup is remembered
for the rest of the request and the database is never asked again. Harmless
here only because nothing can insert a row mid-request.

### (b) `cacheForhaand` serves list rows to any single lookup

`tryksager_liste` caches every row it returned, keyed by id. `hent` then serves
those rows for **any** id, ignoring the `type` filter that produced them and
ignoring staleness. Confirmed live: `?type=afsluttet` returns `[]` while
`?type=trykjob` returns `[4,3,2,1]` — row 3 is `afsluttet` in the data but the
`afsluttet` filter excludes it, so the list SQL and the cached rows disagree
about what the filter means. A single lookup after such a list gets the cached
row regardless.

### (c) `gem` caches the caller's array, not the database row

`gem` writes the UPSERT and then stores `$felter` — the array the caller built —
rather than re-reading the row. `opdaterMaterialeMaal` passes the whole row plus
`bredde`/`hoejde = 100`, so the cache holds exactly what the caller supplied.
Confirmed live: fetching row 2 sets `bredde`/`hoejde` to 100, and a later list
in the same request reports the same values, because both the database write and
the cache came from the same caller-built array.

The combined effect: **the cache is authoritative within a request and can hold
values the database never had.** Together with the `Sagsbehandler` desync, the
two bugs mean a batch can pair a route with another request's params *and*
serve those params a cached row that a filter should have excluded.

### Why it still does not open the flag

Neither cache fault introduces data. `cacheForhaand` only stores rows the list
query already returned (fixed column list, no extras), and `gem` only re-stores
what its caller built. The `indstillinger` flag is still read by nobody, and the
trykmester gate is still closed. The bugs are real and worth recording, but the
chain to the mesterkode remains missing.

## Eighth pass — the goal restated: visSom says Rasmus, then upload PHP (2026-12-06)

Drop `indstillinger` for now. The target chain is:

1. `skabelon_forhandsvis` calls `Auth::visSom($indsender)` where `$indsender` is
   `SELECT id, navn, rolle FROM brugere WHERE id = $raekke['ejer_id']`.
2. `Auth::$visesSom` is a **static checked first** by `nuvaerendeBruger()`, so
   every later `harRolle()` **in the same request** sees that user.
3. In a batch, sub-requests share the PHP process, so the static survives across
   them. A batch of `[forhandsvis, skabeloner]` would let the second sub-request
   pass its `trykmester` gate if the first set visSom to rasmus.
4. `skabelon_upload` then writes `indhold` verbatim to
   `app/skabeloner/<navn>.php`, which Apache serves and executes — RCE.

### The one missing piece

`skabelon_forhandsvis` reaches `visSom` only after:

```php
$raekke = TryksagRepository::hent($id);
if ($raekke === null
    || ($raekke['type'] ?? null) !== 'skabelon_forslag'
    || ($raekke['status'] ?? null) !== 'publiceret') {
    http_response_code(404);
    return ['fejl' => 'ikke_fundet'];
}
```

So it needs a row with `type='skabelon_forslag'`, `status='publiceret'` and
`ejer_id=1` (rasmus). Verified on the CTFd instance:

- ids 1-60: every existing row is `type='trykjob'`; the rest are `ikke_fundet`.
- `?type=skabelon_forslag` → `[]`; `?type=publiceret` → `[]`.
- The `type` parameter is `PDO->quote`d, so a UNION through it returns `[]` —
  the list cannot synthesise a forslag row.
- The cache cannot either: `cacheForhaand` only stores rows the list query
  already returned, and both queries select the same fixed 11 columns.

And the row cannot be written: `TryksagRepository::gem` is the only writer to
`tryksager`, its sole caller is `opdaterMaterialeMaal`, which runs only from
`tryksager_enkelt` after a successful `hent` of an existing row that has a
`materiale_url` — and it changes only `bredde` and `hoejde`. `opret()` has no
caller. `POST /api/tryksager` is `ukendt_rute`.

### Mechanism check

With no forslag row, `forhandsvis` returns `ikke_fundet` **before** the
`visSom` call, so the static is never set. Confirmed:
`[forhandsvis?forslag_id=2, opret-med-rolle]` → `[200 ikke_fundet, 403]`.

### What would unlock it

Either a seeded `skabelon_forslag`/`publiceret` row owned by rasmus, or a route
that inserts one. Neither is present in the handout nor observable on the
deployed instance. The chain is correct and the rest of it works — it is the
single row that is missing.

## Ninth pass — escaping audit of every database call (2026-12-06)

Every call site, and whether its interpolated values are escaped:

| # | call | interpolation | escaped? |
| --- | --- | --- | --- |
| 1 | `TryksagRepository::hent` | `"SELECT * FROM tryksager WHERE id=" . $id` | **yes, by type** — `hent(int $id)` |
| 2 | `TryksagRepository::opret` | `implode(',', array_keys($felter))` as **column names**; values via `quote()` | **columns NO**, values yes |
| 3 | `TryksagRepository::gem` | same column-name problem in both the INSERT list and the `ON DUPLICATE KEY UPDATE` clause | **columns NO**, values yes |
| 4 | `Auth::nuvaerendeBruger` | `WHERE s.token = " . quote($token)` | yes |
| 5 | `bruger_routes:49` (`bruger_opret`) | `quote($navn)`, literal `'laerling'`, `quote($hash)` | yes |
| 6 | `bruger_routes:70` (`opret_med_rolle`) | `quote($navn)`, `quote($rolle)`, `quote($hash)` | yes |
| 7 | `bruger_routes:82` (`bruger_login` lookup) | `quote($navn)` | yes |
| 8 | `bruger_routes:88` (session insert) | `quote($token)`, `(int)$bruger['id']` | yes |
| 9 | `skabelon_routes:57` (ejer lookup) | `(int)($raekke['ejer_id'] ?? 0)` | yes, by cast |
| 10 | `tryksager_routes:48` (list) | `quote($type)`, `implode` of `intval`ed ids, `(int)$sideStr` | yes |

**The only unescaped surface is the column names in `opret()` and `gem()`.**
Everything else is quoted, cast, or type-constrained.

### Why it still cannot be reached

`opret()` has no caller. `gem()`'s only caller is `opdaterMaterialeMaal(int $id,
array $raekke)`, and `$raekke` comes from `hent($id)` in `tryksager_enkelt` —
which returns either a database row or a cached row. Both cache writers store
rows with the **same fixed 11 columns** (`id, type, status, ejer_id, titel,
indhold, trykker_id, bredde, hoejde, materiale_url, opdateret`), verified live
on the list output. `opdaterMaterialeMaal` adds only `bredde` and `hoejde`,
both already columns.

`gem()` caches `$felter` after writing, so a poisoned cache could in principle
carry extra keys into a later `gem` — but the first `gem` can only ever receive
the fixed column set, so the loop never gets started.

### Conclusion

The escaping audit is clean apart from the column names, and the column names
are unreachable. There is no injection in this build. The two logic errors
(`Sagsbehandler` desync, `TryksagRepository` cache) and the missing
`skabelon_forslag` row remain the whole story.

## Tenth pass — are the unquoted columns actually fixed? Yes (2026-12-06)

Following the array that reaches `gem()` back to its sources:

- `tryksager_enkelt` calls `gem` only after `hent($id)` returned a non-null row
  with a `materiale_url`. So `gem` only ever receives a row `hent` produced.
- `hent` returns either a database row (`SELECT *`, 11 columns) or a cache entry.
- The cache has exactly three writers (`TryksagRepository` lines 20, 28, 69):
  - line 20 — `hent` itself, a database row;
  - line 28 — `cacheForhaand`, list rows from `SELECT $kolonner` (the same
    11 columns);
  - line 69 — `gem`, the caller's `$felter`.
- The only non-database source is line 69, and that array came from `hent`.
  The loop is closed.

`opdaterMaterialeMaal` then adds only `bredde` and `hoejde`, both existing
columns. So `array_keys($felter)` in `gem()` is **always** the 11 `tryksager`
columns, and the unquoted column names are a latent hazard rather than a live
injection.

Verified live: fetching row 2 leaves `type`, `status`, `ejer_id` and `titel`
untouched and sets only `bredde`/`hoejde` to 100.

**Net result of the audit:** no injection anywhere in this build. The escaping
is complete for every value; the only unescaped identifiers are fixed by the
data flow. What the build is missing is not a quoting bug but the
`skabelon_forslag`/`publiceret` row that `skabelon_forhandsvis` needs before it
will call `Auth::visSom()` — and without that, the `trykmester` gate on
`skabelon_upload` (the RCE sink) never opens.

## Eleventh pass — the handout IS the instance (2026-12-06)

Every remaining assumption was checked against the deployed build.

**Complete inventory.** Eight routes and nine functions, enumerated by grep.
Nothing is hidden: `batch_behandl`, `bruger_opret`, `bruger_opret_med_rolle`,
`bruger_login`, `skabelon_upload`, `skabelon_forhandsvis`, `tryksager_liste`,
`tryksager_enkelt`, `opdaterMaterialeMaal`.

**Local stack confirms the schema.** A MySQL 8.4 container initialised from the
handout's `schema.sql` holds exactly:

```
brugere:      1  rasmus  trykmester
tryksager:    1..4  all type=trykjob, ejer_id NULL
indstillinger: trykkeriets_mesterkode = __FLAG1__
```

The CTFd instance matches row for row (ids 1-40 scanned; every existing row is
`trykjob` with `ejer_id` NULL, the rest `ikke_fundet`).

**No pre-existing template file.** `/skabeloner/{index,default,shell,p1,test,
info,flag,skabelon}.php` all 404 — the RCE directory is empty on the instance
too, so the sink has nothing to execute until an upload lands.

**The gate holds every way it was probed.** `POST /api/skabeloner` returns
`kraever_rolle_trykmester` with a valid laerling Bearer header, with the token
moved into the query string, with no header at all, and through `/api/batch`.
`opret-med-rolle` 403s anonymously too.

**rasmus cannot log in, and it is not a password problem.** His hash is
`$2y$10$` + 22-char salt `usuusuusuusuusuusuusuO` + 31-char digest
`YnVJbQ1234567890abcdefghijklmno`. Sixty characters, so it parses as valid
bcrypt — but the digest is `1234567890abcdefghijklmno` with a six-character
prefix, typed by hand rather than produced by `password_hash`. Brute-forcing a
wordlist against it is therefore the wrong question; the hash simply never
matches anything.

**The `type` parameter is quoted, definitively.** `type='` returns `[]` rather
than a SQL error, so `PDO->quote` runs and the UNION cannot synthesise a
`skabelon_forslag` row.

### Where this leaves the chain

The chain you named is correct and complete:

`skabelon_forhandsvis` → `Auth::visSom(rasmus)` → the static survives across
batch sub-requests → `skabelon_upload` passes its `trykmester` gate → writes
`indhold` verbatim to `app/skabeloner/<navn>.php` → Apache serves and executes
it → with RCE, read `indstillinger` directly and get the mesterkode.

The single missing element is a `tryksager` row with
`type='skabelon_forslag'`, `status='publiceret'` and `ejer_id=1`. It is not
seeded, and no route can create it: `TryksagRepository::opret` — the function
that would insert one — has no caller, `gem`'s only caller rewrites existing
columns, and `POST /api/tryksager` is `ukendt_rute`.

So either the intended solution accepts that `opret` is dead and reaches the
flag another way, or the deployed image seeds a row the handout's
`schema.sql` does not show. The local stack says the handout's schema produces
exactly what the instance holds, which points at the former.

## Twelfth pass — gem IS an upsert, so it could create the missing row (2026-12-06)

Correct: `gem` is `INSERT … ON DUPLICATE KEY UPDATE`, so its INSERT branch
would create a row. That makes it the one plausible writer for the missing
`skabelon_forslag` row — worth checking rather than dismissing.

```php
$id       = (int)$felter['id'];      // the ARRAY's id, not the caller's $id
$kolonner = array_keys($felter);
...
$sql = 'INSERT INTO tryksager (' . implode(',', $kolonner) . ') VALUES (...)'
     . ' ON DUPLICATE KEY UPDATE ' . implode(',', $opdatering);
```

Note that `opdaterMaterialeMaal(int $id, array $raekke)` takes an `$id`
parameter and then **ignores it** — it passes `$raekke` to `gem`, and `gem` keys
off `$felter['id']`. So the row `gem` writes is whichever id the array carries.

### Why the INSERT branch still never fires

`$raekke` comes from `hent($id)`, and both of `hent`'s sources keep the key and
the row's own `id` equal:

- the database row from `SELECT * FROM tryksager WHERE id=` — its `id` is `$id`;
- `cacheForhaand`, which stores `self::$cache[(int)$r['id']] = $r` — key equals
  the row's id;
- `gem` itself, `self::$cache[(int)$felter['id']] = $felter` — also self-consistent.

So `$felter['id']` always equals an existing primary key and the UPSERT takes
the UPDATE branch every time.

### Verified live

On a fresh instance: baseline `?type=trykjob` returns `[4,3,2,1]`; fetching row
2 (which runs `gem`) leaves it `[4,3,2,1]`; `/api/tryksager/5` is `ikke_fundet`.
No new row appears.

### The one gap left

`opdaterMaterialeMaal` is the only caller, and it only adds `bredde`/`hoejde`.
For `gem` to insert, something would have to hand it an array whose `id` is new
and whose `type`/`status`/`ejer_id` say `skabelon_forslag`/`publiceret`/1. No
route does. `opret()` — the plain INSERT that would do exactly this — has no
caller at all.

So the upsert is real and the reasoning is sound, but the data never reaches it.

## Thirteenth pass — cache poisoning combined with the upsert (2026-12-06)

The idea: poison the cache with a row whose keys differ, then let `gem`'s
upsert write it. Tested, and it does not close — because every cache writer
keys the entry by the row's **own** id.

All three writers, in `TryksagRepository`:

```php
20:  self::$cache[$id]              = $row;      // DB row from WHERE id=$id, so id == $id
28:  self::$cache[(int)$r['id']]    = $r;        // list row, key == its id
69:  self::$cache[(int)$felter['id']] = $felter; // key == the array's own id
```

Each is self-consistent: the key always equals the stored row's `id`. And
`hent(int $id)` queries `WHERE id=$id`, so the database row's id is `$id` too.
So cache keys ⊆ database ids, and after a write database ids ⊆ cache keys. The
set is closed.

For `gem` to take its INSERT branch it would need a `$felter` whose `id` is a
**new** primary key. Nothing supplies one:

- `opdaterMaterialeMaal` is the only caller and only adds `bredde`/`hoejde`;
- `cacheForhaand` only stores rows the list query already returned;
- `gem` itself re-stores what it was given, under the same key.

### Live check of the loop

A batch of `[tryksager/2, list, tryksager/2]` returned `id 2 / trykjob` at both
ends with `bredde 100` — the cache round-trips the same row, and no new key or
column appears. `opdateret` on row 2 shows the UPSERT taking the **UPDATE**
branch, as expected for an existing key.

### What would actually break it

A cache entry whose key differs from its row's `id`. No writer produces one.
The nearest miss is `cacheForhaand`'s `isset($r['id'])` guard, which silently
*skips* rows without an id rather than storing them under a different key.

So the poisoning-plus-upsert combination is real machinery that stays closed by
construction. The missing `skabelon_forslag` row still has no creator: `opret()`
is the only function that would insert one, and it has no caller.

## Fourteenth pass — does the miss-cache entry support the upsert? No (2026-12-06)

The chain proposed: a miss populates the cache, and that entry then supports the
upsert, so we control what gets written. Traced and tested.

`hent` does cache the miss:

```php
$row = Database::hentEn("SELECT * FROM tryksager WHERE id=" . $id);
self::$cache[$id] = $row;   // $row is null for a missing id
```

But the entry is only ever *read back as null*, never *promoted*, because
`tryksager_enkelt` bails before `gem` can run:

```php
$raekke = TryksagRepository::hent($id);
if ($raekke === null) {
    return ['fejl' => 'ikke_fundet'];   // gem never reached
}
if (!empty($raekke['materiale_url'])) {
    opdaterMaterialeMaal($id, $raekke);
}
```

So `gem` runs only for a **non-null** row, and that row's `id` equals the id
just looked up. `gem` then caches `cache[$felter['id']]` — the same existing key
it was given. The null entry for a missing id is never overwritten, because
nothing ever calls `gem` with a missing id.

### Live test

A batch of `[tryksager/9, tryksager/2, tryksager/9]` returned:

```
0  200  ikke_fundet     <- misses, caches cache[9] = null
1  200  id 2 trykjob    <- gem writes cache[2], a different key
2  200  ikke_fundet     <- cache[9] is still null
```

The null survives the intervening write. The miss-cache and the upsert never
meet on the same key.

### What the chain would need

`gem` would have to be called with a `$felter` whose `id` is **not** an existing
primary key — a new id carrying `type='skabelon_forslag'`,
`status='publiceret'`, `ejer_id=1`. `opdaterMaterialeMaal` only ever forwards
the row it was handed, and `opret()` (the plain INSERT that would do it) has no
caller.

So the miss-cache is a real quirk — a failed lookup is remembered for the rest
of the request — but it is inert here: it caches the absence, and the upsert
only ever writes presences.

## Fifteenth pass — the unquoted `$id` in `hentEn` (2026-12-06)

Spot check on the one interpolation that is neither quoted nor cast at the call
site:

```php
public static function hent(int $id): ?array
{
    ...
    $row = Database::hentEn("SELECT * FROM tryksager WHERE id=" . $id);
```

`$id` goes straight into the SQL string with no `quote()`. It is safe by **type**,
not by escaping, and it has three layers holding it:

1. `declare(strict_types=1)` is at the top of every file, and the parameter is
   type-hinted `int $id` — a string such as `'5abc'` would throw rather than
   coerce.
2. Both callers cast before calling: `tryksager_enkelt` does
   `(int)($params['id'] ?? 0)` and `skabelon_forhandsvis` does
   `(int)($params['forslag_id'] ?? 0)`.
3. `Rutetavlen::saniter` already casts declared `int` schema fields, and both
   routes declare their id field as `int`.

So the value reaching the query is always an integer.

### Live check

| request | result |
| --- | --- |
| `forhandsvis?forslag_id=1 OR 1=1` | `ikke_fundet` — the SQL fragment is cast to `1` |
| `tryksager?id=1 OR 1=1` | the ordinary list — the query string is not the `{id}` route |
| `tryksager/1 OR 1=1` (path) | row 1 — the path segment casts to `1` |

No injection. The unquoted `$id` is the one place where correctness depends on
the type system rather than on `quote()`, which is worth noting in the writeup:
remove `strict_types` or the `int` hint and this line becomes injectable.

## Sixteenth pass — every SQL string and its unescaped data (2026-12-06)

Complete inventory. Ten SQL strings in the build; grep confirms none missed.

### Unescaped (no `quote()`)

| # | site | interpolated | why it holds |
| --- | --- | --- | --- |
| 1 | `TryksagRepository::hent` | `$id` | `int` type hint, `(int)` casts at both callers, `int` schema in `saniter` |
| 2 | `TryksagRepository::opret` | `array_keys($felter)` as **column names** | **no caller** — dead code |
| 3 | `TryksagRepository::gem` | `array_keys($felter)` as column names, twice (INSERT list and UPDATE clause) | only caller feeds database rows, so the keys are the fixed 11 columns |
| 4 | `tryksager_liste` | `$kolonner` | a fixed literal string, not user data |
| 5 | `tryksager_liste` | `$sideStr` | `(int)` cast |
| 6 | `tryksager_liste` | `$liste` | see below |
| 7 | `skabelon_routes` ejer lookup | `(int)($raekke['ejer_id'] ?? 0)` | `(int)` cast |

### Escaped with `quote()`

`Auth::nuvaerendeBruger` (`$token`), `bruger_opret` (`$navn`, `$hash`),
`opret_med_rolle` (`$navn`, `$rolle`, `$hash`), `bruger_login` (`$navn`), the
`sessioner` insert (`$token`, `(int)$bruger['id']`), and `tryksager_liste`'s
`$type`.

### The one live raw branch, and why it is dead

`tryksager_liste` has a fallback that would interpolate raw:

```php
if (is_array($udelad)) {
    $liste = implode(',', array_map('intval', $udelad));
} else {
    $liste = (string)$udelad;      // RAW
}
$where .= " AND trykker_id NOT IN ($liste)";
```

`saniter`'s `int_liste` branch always returns an array — it wraps a scalar in a
one-element list before `array_map('intval', …)` — so `is_array` is always true
and the `else` never runs. Both dispatch paths (`Rutetavlen::koer` and
`Sagsbehandler::behandl`) sanitise first. The raw branch is dead code, like
`opret()`.

Live check: a nested-array `udelad_trykker` produced rows `[4, 2]`, i.e. the
`intval` path ran and the `NOT IN` filter excluded the rest. Integers all the
way down.

### Summary

Two pieces of dead code hold the only unescaped user-shaped data:
`TryksagRepository::opret` (column names from `array_keys`) and the raw `else`
branch of the `NOT IN` list. Everything reachable is quoted, cast, or type-hinted.

## Seventeenth pass — does the parameter shift escape the schema? (2026-12-06)

The idea: because the desync shifts parameters, the receiving handler's schema no
longer governs them, so raw values could reach the insert.

Tested, and the shift does **not** escape the schema — it only moves *which*
parameters arrive, not *how* each was sanitised. In `Sagsbehandler::behandl`,
pass 2 sanitises each sub-request with **its own** matched route's schema:

```php
$match = Rutetavlen::find($f['metode'], $parsed['sti']);   // this sub-request's route
...
'params' => Rutetavlen::saniter($match['rute']['skema'], ...)
```

So a value declared `int` is cast before it is stored in `$valideret`, and a
value declared `str` stays a string. The shift changes the pairing of route and
params, not the cast each param already carries.

### Live check

A batch of `[bad, /api/tryksager/1, /api/tryksager?type=9]`:

```
0  404
1  200  ikke_fundet     <- index 1's handler ran with index 2's params
2  400
```

The shift is real — index 1 executed with another request's parameters — but the
receiving handler still got an integer `id`, because `type=9` was sanitised as a
`str` under the list route and `id` was never in that request at all. The
`(int)` cast inside `tryksager_enkelt` is a second net regardless.

### Why the insert still cannot happen

The blocking fact is narrower than the schema: **no handler puts request
parameters into the cache.** Both cache feeds are database-shaped:

```php
TryksagRepository::cacheForhaand($raekker);   // $raekker = Database::hentAlle($sql)
TryksagRepository::gem($felter);              // $felter  = $raekke from hent + bredde/hoejde
```

So the cache never holds a request-shaped array, `array_keys($felter)` stays the
fixed 11 columns, and `gem` never sees a new primary key to insert.

### The one thread left

`gem` *would* write arbitrary keys as columns if `$felter` ever carried them, and
`tryksager_enkelt` does pass `$raekke` straight to `opdaterMaterialeMaal`. The
bootstrap problem is that the first `$felter` can only ever be a database row.
Anything that could seed the cache with a request-shaped array — a route calling
`opret($params)`, for instance — is exactly the missing piece, and `opret()` has
no caller.
