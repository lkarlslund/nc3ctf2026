# Julekanin

- **ID:** 12
- **Category:** Kom godt i gang (static 20 points) (tag forensics)
- **Type:** forensics
- **Files:** `raw/forensics_julekanin.zip` → `work/forensics_julekanin/julekanin.png`
- **Flag:** `NC3{easy-peasy}`

## Approach

The PNG carries the flag in a metadata chunk rather than in its pixels. Reading
the chunk list shows a `tEXt` chunk with keyword `Comment` and a base64 value:

```
unzip -o raw/forensics_julekanin.zip -d work
tEXt Chunk (Comment) contents: TkMze2Vhc3ktcGVhc3k9
echo TkMze2Vhc3ktcGVhc3k9 | base64 -d   # NC3{easy-peasy}
```

## Notes

Steganography by LSB is the obvious guess and is a dead end here; check the
ancillary chunks first (`tEXt`, `zTXt`, `iTXt`). `tshark`-style chunk dumps or
`exiftool` both surface it immediately.
