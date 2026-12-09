# OP OMSTILLING 3: Gremlin in the middle — writeup

| | |
| --- | --- |
| CTF | NC3CTF 2026 |
| CTFd id | 55 |
| Category | OP OMSTILLING / OSINT + reversing (tag medium,mobile) |
| Points | 984 (dynamic at solve) |
| Flag | `NC3{you_wouldnt_steal_an_auth_token}` |

## Premise

Karla Kogle was lured to a fake BjældeID page, typed her Bruger-ID, and a
request appeared in the BjældeID app on her phone — she swiped. But she was
never logged in herself. What did she actually approve? Under a raid, police
found the app `NisseConnect` and its database on a suspect's phone. The DB has
a local archive of bank sessions from several cases, including Karla's,
`SAG-2412-018`. **Reconstruct the bank session the actor got instead of
Karla.**

The title gives the trick away: the *app* is the gremlin in the middle. It is
the man-in-the-middle between the server and Karla, and it archives the bank
session token.

## Artifacts

`osint_op-omstilling-3-gremlin-in-the-middle.zip` holds:

- `nisseconnect.apk` — the NisseConnect app (decompiled with jadx).
- `forloeb.db` — the app's SQLite database on the suspect's phone.

## The database

`forloeb.db` has a `bankadgang` table:

| id | sag | kontohaver | status | nonce | session_box |
| --- | --- | --- | --- | --- | --- |
| 1 | SAG-2412-018 | Karla Kogle | cancelled | NULL | NULL |
| 2 | SAG-2412-018 | Karla Kogle | approved | `e/gLhyUIljcs32Ws` | `5hnfcSGF…` |
| 3 | SAG-2412-021 | Bjarne Bjælde | approved | `8EFysygzpGju0ugb` | `JKVi3NTu…` |

The approved rows carry a `nonce` (12 bytes, base64) and a `session_box`
(AES-GCM ciphertext, base64). The `cancelled` row is Karla's original request —
the one she never completed.

## The APK (jadx decompile)

Two classes matter. **`SessionStore.add()`** shows the crypto:

```java
byte[] key = SHA-256( (packageName + "|" + versionName + "|bankvault").getBytes(UTF_8) );
Cipher = AES/GCM/NoPadding, GCMParameterSpec(128, nonce12);
cipher.updateAAD( sag.getBytes(UTF_8) );          // AAD = the case number!
session_box = base64( cipher.doFinal( token.getBytes(UTF_8) ) );
```

So:

- **Key** = `sha256("nc3.nisseconnect|2.7.4|bankvault")` (packageName
  `nc3.nisseconnect`, versionName `2.7.4` from the manifest).
- **AAD** = the `sag` string (e.g. `SAG-2412-018`).
- **Nonce** = the stored 12 bytes.
- **Plaintext** = the bank session token.

**`MainActivity`** confirms the MITM: `openPanel()` loads
`serverBase()/operatoer` in a WebView, and `onPageFinished` for
`serverBase()/bank/konto` reads the `bank_session` cookie and archives it via
`store.add(...)`. The app is the middleman that captures the session.

## The solve

1. Decrypt Karla's `session_box` with the key above, AAD `SAG-2412-018`, nonce
   `e/gLhyUIljcs32Ws`:

   ```sh
   python3 - <<'PY'
   import base64, hashlib
   from cryptography.hazmat.primitives.ciphers.aead import AESGCM
   key = hashlib.sha256(b"nc3.nisseconnect|2.7.4|bankvault").digest()
   nonce = base64.b64decode("e/gLhyUIljcs32Ws")
   box = base64.b64decode("5hnfcSGFnDUM2B1egnP/NfXcqLeYN/VnFvqpN+K4t3p8UD54/Y1E3iPYpN3/Pa/QAiXKVb2QNisLTK8=")
   print(AESGCM(key).decrypt(nonce, box, b"SAG-2412-018").decode())
   PY
   # -> nKutBHS2vdOQv15Baa1r76OMCh4cTk4sI036m8RVTeI
   ```

2. Send that token as the `bank_session` cookie to the instance's `/bank/konto`:

   ```sh
   curl -s -b "bank_session=nKutBHS2vdOQv15Baa1r76OMCh4cTk4sI036m8RVTeI" \
     https://op-omstilling-3-…/bank/konto
   ```

   The page is **Kontooverblik · Nordpolbank** for Karla Kogle, sag
   `SAG-2412-018`, and carries the flag:

   ```
   Overførselsreference NC3{you_wouldnt_steal_an_auth_token}
   ```

Bjarne's token (`p_L6spfoqukjjo0U3Z3ZfkP-uAdYjcFrUsoTlQqKnR8`, `SAG-2412-021`)
also opens `/bank/konto` but shows no flag — the flag sits on Karla's account.

## Why the live flow never approved

The live instance maps the whole BjældeID flow (`POST /` → `/afventer/<id>` →
`/operatoer` → `/bank/login/<id>` → `/bank/venter/<id>` → `/bank/finish/<id>` →
`/bank/konto`), but nothing flips a request's status from `waiting`/`pending` to
`approved`: no route, query param, cookie, POST or timer did it. The approved
sessions are already stored in the DB artifact, so the solve bypasses the live
approve entirely. That is the MITM: the app archives the session the server
would otherwise set.

## Artifacts

- `work/osint_op-omstilling-3-gremlin-in-the-middle/` — `nisseconnect.apk`,
  `forloeb.db`, `apk/` (unzipped), `jadx_out/` (decompiled Java).
- `notes.md` — the full working record, including the route map and the
  dead-end approve hunt.