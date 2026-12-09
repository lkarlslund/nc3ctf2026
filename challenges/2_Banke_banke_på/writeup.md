# OP OMSTILLING 2: Banke banke på — writeup

| | |
| --- | --- |
| CTF | NC3CTF 2026 |
| CTFd id | 54 |
| Category | OP OMSTILLING / OSINT (tag easy,web) |
| Points | 542 (dynamic at solve) |
| Flag | `NC3{hov_glemte_du_ikke_at_vise_billet?}` |

## Premise

Karla Kogle typed her real phone number (`+45 00 00 04 21`) into a smishing site,
then fake CNR- and Nissekort numbers when it turned suspicious. The next day "the
bank" called and knew her real CNR and full secret address — so the scammers had
reached a register that holds her true data. Later, Det Centrale Nisseregister
filed a complaint about unauthorised access to their systems.

## The instance

`./bin/ctf instance 54 create` → a Flask/Werkzeug app, *Det Centrale Nisseregister*.
The landing page is static; the login panel is disabled ("Interaktivt medarbejderlogin
åbner via forvaltningens netværk"). Every path 404s except:

- `/` — the landing page
- `/static/npr.css`
- **`/docs`** — an API-dokumentation page (found by sweeping, not linked from `/`)
- **`/api/openapi.json`** — the OpenAPI 3.0.4 contract, CNR API v1.6.2

## The API

All endpoints need `Authorization: Bearer <token>`; missing/invalid gives
`401 AUTH_REQUIRED`. Resources:

- `GET /api/v1/personer` — search + pagination
- `GET /api/v1/personer/{cnr}` — person card
- `GET /api/v1/adresser/{cnr}` — registered address
- `POST /api/v1/kontaktkontrol/opslag` — match on name, phone or CNR (AND)

The token is not on the landing page and not in the docs. It is the series' own
brand: **`bjælde`** (the BjældeID from OP OMSTILLING 1/3). Note the app 500s on
the raw `æ` in some endpoints — an encoding artefact — but `POST
/api/v1/kontaktkontrol/opslag` with the header works.

## The query

```sh
curl -s -X POST -H "Authorization: Bearer bjælde" -H 'Content-Type: application/json' \
  -d '{"navn":"Karla Kogle"}' \
  https://op-omstilling-2-.../api/v1/kontaktkontrol/opslag
```

One match, and the flag is the `kontrolreference` field:

```json
{
  "antal": 1,
  "data": [{
    "cnr": "CNR-2412-0421",
    "navn": "Karla Kogle",
    "folkeregisteradresse": "Kanelstien 24, 2100 Nordpolen",
    "telefon": "+4500000421",
    "kontrolreference": "NC3{hov_glemte_du_ikke_at_vise_billet?}"
  }]
}
```

The phone lookup (`{"telefon":"+45 00 00 04 21"}`) returns the same card, which
confirms the chain: the scammers' "bank" call knew her real CNR because the
register held it — the same register the complaint was about.

## Artifacts

- `work/docs.html` — the `/docs` page
- `work/openapi.json` — the API contract
