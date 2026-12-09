# Ekstra Mange Lag: Godt Begyndt

- **ID:** 14
- **Category:** Kom godt i gang (static 25 points) (tag forensics)
- **Type:** forensics (e-mail)
- **Files:** `raw/forensics_ekstra-mange-lag-godt-begyndt.zip` → `work/forensics_ekstra-mange-lag-godt-begyndt/brev2.eml`
- **Flag:** `NC3{ÈñçÔð¹Ñğ—ÏßŅˊΤ—ƐƝȻɌȳΡτϊσπ}`

## Approach

Like the intro mail, this message hides data in a layer above the visible text.
The flag lives in the HTML part, written in quoted-printable, so a plain
`grep` for `NC3{` finds nothing: the accents are spelled as `=C3=8B` style
triples. Decoding the transfer encoding first makes it visible:

```
unzip -o raw/forensics_ekstra-mange-lag-godt-begyndt.zip -d work
grep -c '=C3=' work/forensics_ekstra-mange-lag-godt-begyndt/brev2.eml   # many hits
python3 -c "
import quopri, re
d = open('work/forensics_ekstra-mange-lag-godt-begyndt/brev2.eml',
         encoding='utf-8').read()
print(re.search(r'NC3\{[^}]*\}', quopri.decodestring(d).decode('utf-8')).group(0))"
```

## Notes

The flag mixes Latin, Greek and IPA characters, so it must be submitted exactly
as decoded. The word "Encoding" inside the flag is the hint for which layer to
unwrap: quoted-printable over UTF-8 inside a `multipart/alternative` HTML part.
