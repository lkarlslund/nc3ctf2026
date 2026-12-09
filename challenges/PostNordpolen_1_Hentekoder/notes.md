
## Fourth pass — the instance route, and why the sweep stalled (2026-12-09)

Fresh instance `postnordpolen-hentekoder-2b3ce4b4dd5fd58d-ctf.challs.challenges-nc3ctf.dk`,
started from the CTFd modal after the API session expired and `bin/ctf instance 17 create`
began returning the login page.

### The route map

| Route | What it is |
| --- | --- |
| `/` | the tracking form; one field, `pakkenummer`, placeholder `PNP-123456789012` |
| `/pakke/<number>` | the tracking page: timeline, pickup shop, and the code button |
| `/pakke/<number>/hentekode` | POST `navn`, `adresse`, `cnr` → the afhentningsbevis |

Everything else 404s, including `/api`, `/docs`, `/openapi.json` and `/flag.txt`. The example
package on the landing page is `/pakke/PNP-555680957055`.

### Package states

Of the first 60 tracking numbers in the leaked `pakker.ibd`, 11 offer a code
(`Få din hentekode`); the rest are `Pakken er afhentet` ("already collected, no new code can
be issued") or still in transit. The rare prefixes are a decoy: `APNP`, `MPNP`, `QPNP`,
`CPNP`, `OPNP` and `SPNP` occur once each and all 404 on the instance, so only the thirteen
`?PNP` families with 150 to 192 members each are real.

### The code form is rate-limited, and that is what stalled the sweep

POST returns the bevis on a match and `Vi kunne ikke bekræfte modtageroplysningerne` on a
miss. After roughly five misses it answers `Der har været for mange mislykkede forsøg. Prøv
igen om 21 sekunder.` — a 400 with no bevis. A 20-name by 40-address sweep therefore spends
most of its requests inside the throttle, not testing anything. The sweep needs the throttle
counted, not brute-forced through.

### What the leaked tables actually contain

- `nisser.ibd`: 21,027 name+CNR pairs over 704 distinct names, 32 first names and 22
  surnames. Nine surnames are thematic (`Bjælde`, `Gran`, `Grøn`, `Kanel`, `Klit`,
  `Pebernød`, `Risengryn`, `Sne`, `Sølv`). **`Gorm` and `Grumkær` are absent**, so the
  Kagekrummer gremlin is not a row in this table.
- `adresser.ibd`: 7,733 rows over 19 streets and 9 cities. The street set is
  Bjældestien, Fletværket, Gavebåndet, Gløggstrædet, Grankrogen, Julehjertet, Juletræsvej,
  Kanelbakken, Klokkebakken, Mandelstien, Nissevænget, Pakkestien, Pebernøddevej,
  Rensdyrvænget, Risengrødsvej, Slædevej, Stjernevej, Æbleskivevej, Ønskestien.
  **`Pebernøddetorvet` is not among them** — the pickup shop's address is not a resident
  address, which is consistent with the form's own help text ("Det er ikke pakkeshoppens
  adresse").
- `bopaele.ibd`: no readable name or address at all. Only 277 tokens, and they are the
  floor suffixes (`st.th.`, `tv.`, `mf.`, `1. th.`) plus index noise. The nisse-to-address
  link is integer-keyed, so it needs a page parser or a running `mysqld` to read.

That last point is the real blocker: the join that identifies *which* nisse owns a package
lives in `bopaele`, and its columns are dictionary-coded integers. Without it, the form is a
blind 704 by 7,600 search behind a five-miss throttle.
