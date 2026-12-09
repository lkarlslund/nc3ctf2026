# Forsvundet julehilsen

- **ID:** 46
- **Category:** Kom godt i gang (static 30 points) (tag forensics)
- **Type:** forensics (packet capture)
- **Files:** `raw/forensics_forsvundet-julehilsen.zip` → `work/forensics_forsvundet-julehilsen/julepost.pcap`
- **Flag:** `NC3{stadig_bedre_end_IPoAC}`

## Approach

The capture is one short HTTP session that downloads three objects; the greeting
card arrives as a ZIP response, and the flag is in an HTML file inside that ZIP.
Reconstruct the transfers instead of reading payloads by hand:

```
unzip -o raw/forensics_forsvundet-julehilsen.zip -d work
cd work/forensics_forsvundet-julehilsen
tshark -r julepost.pcap -q -z io,phs          # http -> data-text-lines, zipfile
tshark -r julepost.pcap -Y http.request -T fields -e http.request.uri
# /   /vagtplan.txt   /julekort.zip
tshark -r julepost.pcap --export-objects http,out
unzip -o out/julekort.zip -d out/julekort
grep -o 'NC3{[^}]*}' out/julekort/julekort.html
```

`out/` then holds the three objects: `vagtplan.txt`, the duty roster (a decoy),
`julekort.zip`, and after unpacking `julekort/julekort.html` with the flag.

## Notes

`--export-objects http` reassembles chunked or split bodies correctly, which is
why it beats copying bytes out of a Follow TCP Stream view: the ZIP response is
split across segments. `io,phs` is the quick way to see that a `zipfile` object
exists before reading any payload.
