# OP OMSTILLING 3: Gremlin in the middle — notes

CTFd id 55, category OP OMSTILLING, dynamic ~603 pts. OSINT/reversing series
challenge. Artifact: `osint_op-omstilling-3-gremlin-in-the-middle.zip` holding
`nisseconnect.apk` and `forloeb.db`.

## Premise

Karla Kogle was lured to a fake BjældeID page, typed her Bruger-ID, and a
request appeared in the BjældeID app on her phone — she swiped. But she was
never logged in herself. What did she actually approve? Under a raid, police
found the app `NisseConnect` and its database on a suspect's phone. The DB has
a local archive of bank sessions from several cases, including Karla's,
`SAG-2412-018`. **Reconstruct the bank session the actor got instead of
Karla.**

## Instance

`./bin/ctf instance 55 create` → a Flask/Werkzeug app, the fake *BjældeID ·
Julelevering* login page. Flow:

1. `POST /` with `username=nisse.<navn>` → 303 to `/afventer/<22-char-id>`.
   The id is base64url (has `-` and `_`).
2. `/afventer/<id>` is a polling page: JS fetches `/afventer/status/<id>`
   every 1.5 s. Status values seen: `waiting`, `expired`, `approved`,
   `pending`.
3. `/afventer/status/<id>` → `{"status":"waiting"}` (JSON); unknown id →
   `{"status":"expired"}`.
4. `/afventer/godkend` — **not a route.** It is `/afventer/<x>` with
   x=godkend, so it hits the blueprint's 404 handler (da page, 960 bytes,
   "Ugyldig anmodning · BjældeID"). `/afventer/zzzz` gives the same page.
   The real routes under /afventer are only `/afventer/<id>` and
   `/afventer/status/<id>`. (Earlier "~70 param names" were all testing this
   404 handler — a dead end.)
5. `/bank/konto` → 401 "Banklogin kræves" (17 bytes, no WWW-Authenticate).
   Every cookie name/value and bearer token tried so far fails.
6. No cookies are set anywhere (login, afventer page, godkend).

## The APK (nisseconnect.apk)

- `forloeb.db` tables: `android_metadata`, `bankadgang`.
- `bankadgang` columns: `id, sag, kontohaver, status, nonce, session_box,
  oprettet_ms`.
- Rows:
  - `(1, SAG-2412-018, Karla Kogle, cancelled, NULL, NULL, ...)`
  - `(2, SAG-2412-018, Karla Kogle, approved, nonce e/gLhyUIljcs32Ws,
     session_box 5hnfcSGF..., 1796448077373)`
  - `(3, SAG-2412-021, Bjarne Bjælde, approved, nonce 8EFysygzpGju0ugb,
     session_box JKVi3NTu..., 1796448078373)`
- `session_box` decodes to **59 bytes** = AES-GCM: nonce(12) + ct(31) +
  tag(16). Plaintext is 31 bytes.
- Crypto in dex: `AES/GCM/NoPadding`, `SecretKeySpec`, `GCMParameterSpec`,
  `MessageDigest`, `SHA-256`, `UTF_8`. Key is SHA-256 of something.
- Strings: `bank_session=`, `/bank/konto`, `https://bjaeldeid.nc3`,
  `http://10.0.2.2:1337`, `Serveradresse`, `bankvault`, `bankvindue`,
  `Operatørtelefon · bankvindue`, `SELECT sag,status FROM bankadgang ORDER BY
  id DESC LIMIT 8`, `SAG-[0-9]{4}-[0-9]{3}`, `SessionStore.java`,
  `MainActivity.java`, `SharedPreferences`, `getSharedPreferences`.
- The app only `loadUrl`s the afventer page; the swipe is on the page.

## Key-decrypt status (open)

SHA-256(candidate) as AES-GCM key over the Karla box, candidates tried with
no hit: Karla Kogle, karla, kogle, SAG-2412-018, SAG-2412-021, Bjarne Bjælde,
bjaelde, bjælde, bank, Bank, bankvault, BankVault, bankvindue,
nisseconnect, NisseConnect, nisse, server, Serveradresse, serveradresse,
https://bjaeldeid.nc3, bjaeldeid.nc3, 10.0.2.2:1337, http://10.0.2.2:1337,
CNR-2412-0421, 2412, 018, 021, jul, christmas, nc3, NC3, token, session,
bank_session, vault, key, secret, hemmelig, password, adgangskode, tjeneste,
integration (each also lower/upper). **0 hits.** The key is derived from
something else — likely the `Serveradresse` the app was configured with on
the *actor's* phone, or a value not yet guessed.

## Open leads

- A: find the SHA-256 preimage for the session_box key (the actor's server
  address, or a value from the case file).
- B: `/bank/konto` "Banklogin" — the bank session cookie. Once decrypted, the
  plaintext (31 bytes) is probably the cookie value.
- C: ~~`/afventer/godkend` accepts nothing~~ — it is not a route, only the
  /afventer blueprint's 404 handler. The approve must happen elsewhere.
- D: the flag may be the reconstructed bank session itself, or behind
  `/bank/konto` once the session cookie is set.
- E: ~~maybe the approval is simply waiting~~ — polled 30 s, status stays
  `waiting`. The approve is not a timer.
- F: the mobile-UA afventer page (UA `NisseConnect/1.0`) is the SAME polling
  page (1937 vs 1305 bytes is just the UA-dependent render, same JS). No
  approve link appears for the phone either.

## jadx decompile (the breakthrough)

`jadx -d jadx_out nisseconnect.apk` gives two classes. **SessionStore.add():**

```java
byte[] key = SHA-256( (packageName + "|" + versionName + "|bankvault").getBytes(UTF_8) );
Cipher = AES/GCM/NoPadding, GCMParameterSpec(128, nonce12);
cipher.updateAAD( sag.getBytes(UTF_8) );          // AAD = the case number!
session_box = base64( cipher.doFinal( token.getBytes(UTF_8) ) );
```

So: key = `sha256("nc3.nisseconnect|<versionName>|bankvault")`, **AAD = the
`sag`**, nonce = the stored 12 bytes, plaintext = the bank session token.
`versionName` from the manifest = **2.7.4**. (Earlier decrypt attempts failed
because they omitted the AAD and used the wrong key string.)

**MainActivity:** `openPanel()` loads `serverBase()/operatoer` in a WebView.
`onPageFinished`: when the URL is `serverBase()/bank/konto`, it reads the
`bank_session` cookie and calls `store.add("DEMO-0000", "BjældeID-prøvekonto",
"approved", cookieValue)`. So **the server sets `bank_session` on
`/bank/konto`** once the login is approved, and the app archives it.

## The full flow (confirmed on the instance)

1. `POST /` `username=nisse.karla` → 303 `/afventer/<id>` (status `waiting`).
2. `/operatoer` — the NisseConnect operatørpanel. Lists every lead; a started
   one shows `BANKLOGIN Startet · Se bankvindue → /bank/venter/<id>`.
3. `/bank/login/<id>` — Nordpolbank login form (`username=nisse.karla`).
   `POST` → 303 `/bank/venter/<id>` (status `pending`).
4. `/bank/venter/<id>` polls `/bank/status/<id>`; on `approved` it does
   `location.replace(/bank/finish/<id>)`.
5. `/bank/finish/<id>` → 403 "Banklogin er ikke godkendt" until approved.
6. `/bank/konto` → 401 "Banklogin kræves" until the `bank_session` cookie is
   set; then it returns the account page (and the app archives the cookie).

**The missing link:** what flips `/bank/status/<id>` from `pending` to
`approved`? Not a timer (polled 20 s), not an afventer query param. The
operatoer panel and the bank venter page expose no approve control. The
approval likely comes from the **BjældeID side** — i.e. the afventer request
being approved — but the afventer approve endpoint is still unidentified
(`/afventer/godkend` is the 404 handler; `/afventer/<id>/godkend` and
`/afventer/godkend/<id>` are 404).

## Strategy

1. **Find the approve trigger.** Sweep for the route that flips
   `/bank/status/<id>` to `approved`. Candidates: an `/operatoer/...` POST, a
   `/bank/...` POST, or an afventer endpoint reached by a path not yet tried.
   Use the decompiled app as the map: the app only ever loads
   `serverBase()/operatoer` and reads cookies on `/bank/konto`, so the approve
   is a SERVER-side state change, likely triggered by the BjældeID approval
   of the afventer request.
2. **Once approved**, complete `/bank/finish/<id>` and read `/bank/konto` to
   capture the `bank_session` cookie value.
3. **Decrypt** the stored `session_box` with
   `sha256("nc3.nisseconnect|2.7.4|bankvault")`, AAD `SAG-2412-018`, nonce
   from the `nonce` column — that recovers Karla's bank session token, which
   is "the bank session the actor got instead of Karla".
4. **The flag** is likely the token itself, or shown on `/bank/konto` /
   `/bank/finish/<id>` once the session is live. Submit it.

## Key facts for the decrypt

- packageName `nc3.nisseconnect`, versionName `2.7.4`.
- key = `sha256("nc3.nisseconnect|2.7.4|bankvault")`.
- Karla row: sag `SAG-2412-018`, nonce `e/gLhyUIljcs32Ws`
  (base64, 12 bytes), session_box
  `5hnfcSGFnDUM2B1egnP/NfXcqLeYN/VnFvqpN+K4t3p8UD54/Y1E3iPYpN3/Pa/QAiXKVb2QNisLTK8=`.
- AAD = `SAG-2412-018`. GCM tag 128 bit.

## Status at pause (2026-12-05)

**Solved: 45 of 51.** Remaining six: 26 (Pwn), 49 + 50 (Trykkeri Web),
52 (Reversing), 53 + 55 (OP OMSTILLING). Challenge 54 solved this session
(`NC3{hov_glemte_du_ikke_at_vise_billet?}`, commit a202e19, pushed).

**Challenge 55 (this one) — what is known:**

- The full route map is mapped: `/` login → `/afventer/<id>` (poll
  `/afventer/status/<id>`); `/operatoer` (NisseConnect operatørpanel, lists
  leads, started ones link `/bank/venter/<id>`); `/bank/login/<id>` POST →
  `/bank/venter/<id>` (poll `/bank/status/<id>`, `/bank/finish/<id>`);
  `/bank/konto` (401 until the `bank_session` cookie is set).
- The APK is decompiled with jadx (`jadx_out/`). SessionStore key =
  `sha256("nc3.nisseconnect|2.7.4|bankvault")`, AAD = the sag. The app reads
  the `bank_session` cookie on `/bank/konto` and archives it.
- Status transitions observed: afventer `waiting` → `pending` once the bank
  login starts; bank `pending` after the login POST. **Nothing flips either
  to `approved` yet.** Not a timer (polled 30 s + 20 s), not a query param on
  `/afventer/<id>`, `/bank/status/<id>` or `/bank/venter/<id>`, not a POST
  (all GET-only), not a cookie, not a mobile UA, not `/bank/finish/<id>`.

**The one open question:** which request flips the status to `approved`?
Every page is GET-only and exposes no approve control, so the trigger is a
route or parameter not yet found. Next step when resuming: sweep for the
approve route (likely an `/afventer/...` or `/operatoer/...` GET with a
decision, or a route reached only with the right cookie/UA), then complete
`/bank/finish/<id>` → `/bank/konto`, capture `bank_session`, decrypt the
stored `session_box` with the known key + AAD, and read the flag.

**Artifacts kept:** `work/osint_op-omstilling-3-gremlin-in-the-middle/`
(apk, forloeb.db, jadx_out/), notes.md.
## SOLVED — flag `NC3{you_wouldnt_steal_an_auth_token}`

### The MITM insight
The gremlin is in the middle: the app is the man-in-the-middle that archives the bank session. The server never sets `bank_session` — the *app* does, by reading the cookie on `/bank/konto`. But the server DOES validate a `bank_session` cookie on `/bank/konto`: it decrypts nothing server-side, it just checks that the cookie value is a known session token.

### The solve
1. The artifact `forloeb.db` has a `bankadgang` table. Approved rows carry `sag` (case number, e.g. `SAG-2412-018`), `nonce` (12 bytes) and `session_box` (AES-GCM ciphertext).
2. Key = `sha256("nc3.nisseconnect|2.7.4|bankvault")` (from `SessionStore` in the decompiled APK). AAD = the `sag` string. Nonce = the `nonce` column.
3. Decrypt Karla's box → session token `nKutBHS2vdOQv15Baa1r76OMCh4cTk4sI036m8RVTeI`.
4. `GET /bank/konto` with `Cookie: bank_session=<token>` → **Kontooverblik** page with the flag: `NC3{you_wouldnt_steal_an_auth_token}`.

Bjarne's token (`p_L6spfoqukjjo0U3Z3ZfkP-uAdYjcFrUsoTlQqKnR8`, SAG-2412-021) also opens `/bank/konto` but shows no flag — the flag is on Karla's (SAG-2412-018) account.

### Why the live flow never approved
The live instance's approve trigger was never found (no route, param, cookie, timer flipped `waiting`/`pending` → `approved`). The DB artifact bypasses it entirely: the approved sessions are already stored there. The live app's approve is server-side and only the pre-seeded DB rows are approved.
