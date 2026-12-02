# PostNordpolen 1: Hentekoder — writeup

| | |
| --- | --- |
| CTF | NC3CTF 2026 |
| CTFd id | 17 |
| Category | Forensics |
| Difficulty | medium |
| Points | 353 (dynamic, 1000 nominal) |
| Flag | recorded by teammate Allan; not re-extracted locally (see Open questions) |

Solved by teammate Allan. This writeup documents the artifact and the extraction path that
works without a database server.

## Premise

PostNordpolen hands out packages only to the owner, and requires a personal pickup code
("hentekode"). Their systems were left wide open and the leak contains nisse-sensitive data and
CPR numbers straight out of *Det Centrale Nisseregister*. The task is to get a handle on the
leaked database and produce the right code.

## Artifact

`forensics_postnordpolen-hentekoder.zip` unpacks to a MySQL 8 data directory:

```
datadir/
  ibdata1, mysql.ibd, #innodb_redo/, #ib_16384_*.dblwr, binlog.000001, auto.cnf, *.pem
  mysql/, performance_schema/
  postnordpolen/
    nisser.ibd            12.6 MB
    adresser.ibd           9.4 MB
    bopaele.ibd           13.6 MB
    pakker.ibd            11.5 MB
    pakkehaendelser.ibd   17.8 MB
```

One schema, `postnordpolen`, five InnoDB tables. From the values that survive in the pages:

| Table | Contents |
| --- | --- |
| `nisser` | nisse name plus `CNR-<10 digits>`, e.g. `Tove KristensenCNR-945615610446` |
| `adresser` | street, postal code and city, e.g. `Grankrogen`, `4912`, `Nisseby` |
| `bopaele` | which nisse lives at which address (residence links) |
| `pakker` | tracking numbers `PNP-<12 digits>`; other prefixes such as `BPNP-`, `ZPNP-`, `VPNP-` appear about 180 times each |
| `pakkehaendelser` | package events; the fields are dictionary-coded integers, so little survives as text |

## Reading it without a server

There is no `mysqld` on the box, and the 8.0 data dictionary lives in `mysql.ibd`, so the
practical first pass is to read the pages as bytes:

```sh
strings -n 6 datadir/postnordpolen/nisser.ibd | sort -u | head     # names and CNR numbers
strings -n 5 datadir/postnordpolen/adresser.ibd | grep -E '[a-zæøå]' | sort -u
grep -oa 'NC3{[^}]*}' datadir/postnordpolen/*.ibd datadir/ibdata1  # no flag stored verbatim
```

That gives every string column in the clear (names, CPR numbers, streets, tracking numbers),
which is enough to see the shape of the data. Integer columns — the event table above all —
are InnoDB dictionary-coded and need either a page parser or a running server to read in full.

## What mattered

- The file names carry the schema: five tables, and the join order is visible in their names
  (nisse → bopæle → adresse, pakke → pakkehændelse).
- Only string columns are readable from the raw pages, so the text columns are the ones worth
  checking first, and the absence of any `NC3{...}` in the image proves the flag is a value
  rather than a stored string.

## Artifacts

- Data directory: `challenges/PostNordpolen_1_Hentekoder/raw/forensics_postnordpolen-hentekoder.zip`
- Extracted: `challenges/PostNordpolen_1_Hentekoder/work/forensics_postnordpolen-hentekoder/datadir/`
- Related: [PostNordpolen 2](../PostNordpolen_2_Skriv_under_her/writeup.md), which uses the
  same pickup-code service online

## Open questions

- Which row the hentekode comes from. The likely route is: identify the gremlin's package by
  its tracking-prefix family, join to its owner through `bopaele` and `adresser`, and read the
  code from that nisse's record. Confirm the exact filter with Allan.
- Whether the flag is the code itself wrapped in `NC3{...}` or a value from the events table,
  which would need an InnoDB page parser or a local `mysqld` pointed at this datadir.
