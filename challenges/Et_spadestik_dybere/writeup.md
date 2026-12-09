# Et spadestik dybere

- **ID:** 38
- **Category:** Kom godt i gang (static 35 points) (tag forensics)
- **Type:** forensics (disk image)
- **Files:** `raw/forensics_et-spadestik-dybere.zip` → `work/forensics_et-spadestik-dybere/julestik.img`
- **Flag:** `NC3{du_er_ikke_helt_tabt_bag_en_sneplov}`

## Approach

The image is a small FAT filesystem. The visible directory only holds one
meeting note, so the deleted files must be carved from the unallocated clusters.
The title ("a shovel deeper") says exactly that: dig below the file table.

```
unzip -o raw/forensics_et-spadestik-dybere.zip -d work
python3 - <<'EOF'
data = open('work/forensics_et-spadestik-dybere/julestik.img','rb').read()
for off, b in enumerate(data):
    if data[off:off+4] == b'PK\x03\x04':
        print(hex(off), off)
EOF
# offsets 149504, 150528, 151040 (the first is the live ZIP)
```

Each offset is the start of a whole ZIP: slice to the end-of-central-directory
signature, write it out, and unzip. The carving is in
`work/forensics_et-spadestik-dybere/carved/`:

```
149504_referat.txt
150528_referat.txt
151040_referat.txt
151040_julehilsen.txt   # the flag is in this one
```

## Notes

`fls`/`istat` on a FAT image of this size is slower than just scanning for the
local-file header, and the clusters are contiguous, so the naive scan works. If
a carved ZIP is truncated, `unzip -o` still recovers the stored members. Only
the last archive holds the `julehilsen.txt` member, so carve all three rather
than guessing which one matters.
