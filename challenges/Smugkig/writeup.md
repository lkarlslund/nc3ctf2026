# Smugkig — writeup

| | |
| --- | --- |
| CTF | NC3CTF 2026 |
| CTFd id | 15 |
| Category | Forensics (tag easy) |
| Difficulty | easy |
| Points | 100 (nominal), 966 dynamic at solve time |
| Flag | `NC3{lige_hvad_jeg_ønskede_mig}` — read off the top face 2026-12-09 |

Solved by teammate Allan (CTFd account **Aurora**). This writeup documents the artifact format, the
viewer built for it, and the label read off the box.

## Premise

"Mor har allerede lagt gaverne under juletræet, men der er sååå længe til jul... et lille
smugkig kan vel ikke skade?" One file in the zip: `smugkig`, 2,996,084 bytes, no extension and
no recognized magic. It is a 3D model, so the "peek" is looking at the present from the right
side.

## Container format (established from the bytes)

| Region | Content |
| --- | --- |
| `0x00..0x4f` | padding: the ASCII marker `MESH-` repeated 16 times, terminated by `\n` at offset 79 |
| `0x50..0x53` | little-endian `uint32` element count, `59920` |
| `0x54..` | 29,960 fixed-size records of 25 little-endian `float32` values (100 bytes each) |

Record layout, verified on the first records:

- floats 0..2: a **unit normal** — `(0,-1,0)`, `(-1,0,0)`, `(1,0,0)` on the box faces, and
  tilted pairs such as `(-0.9,0,-0.4)` on the ribbon
- floats 3..24: the record's own float block, read as up to seven `xyz` vertices; values that
  are not coordinates appear as large junk floats, so triples outside the box are dropped

29,960 × 100 = 2,996,000 bytes, which together with the 80-byte header and the 4-byte count
accounts for the file exactly. The whole model sits in a box of about 120 × 50 × 30 units, and
the normal histogram (`(0,±1,0)` at ~3,250 records each, then tilted `xz` normals) says: a
gift box with a bow on top.

## Viewer

`bin/smugkig` (source `challenges/Smugkig/solver/smugkig/main.go`, stdlib only) parses the
records and projects them orthographically, either to ASCII or to a PNG.

```sh
GOPROXY=off go build -o bin/smugkig ./tmp/smugkig
./bin/smugkig -view xy -w 150 -h 40 challenges/Smugkig/work/forensics_smugkig/smugkig
./bin/smugkig -view xy -w 1400 -h 360 -png tmp/smugkig-xy.png <mesh>
```

Views are `xy`, `xz` and `yz`; `-shade density` colours cells by point density and
`-shade depth` by the dropped coordinate. Scaling uses the 2nd and 98th percentiles, because
each record carries a few junk coordinates that would otherwise collapse the picture.

The front view shows the box seen from the lid, with a band of small repeated glyphs running
across the upper part of the face — a label strip, which is where the flag is drawn.

## What mattered

- Recognizing the format at all: the `MESH-` padding is a decoy, the count and the 100-byte
  records are the file. The record size is provable from the file length, and the record
  alignment is provable by testing which stride makes floats 0..2 a unit vector — that test
  returns stride 25 at offset 1 with 100% of records valid, and nothing else comes close.
- Reading the model needs a real projection: an ASCII plot at terminal width loses the label,
  and the PNG needs percentile scaling to keep the proportions.

## Artifacts

- Model: `challenges/Smugkig/raw/forensics_smugkig.zip` → `smugkig`
- Extracted: `challenges/Smugkig/work/forensics_smugkig/smugkig`
- Viewer: `challenges/Smugkig/solver/smugkig/main.go` → `bin/smugkig`
- Renders: `tmp/smugkig-xy.png`, `tmp/smugkig-xz.png`, `tmp/smugkig-yz.png`

## The label, read off the top face (2026-12-09)

The flag is on the box, not in the file's strings. Two label planes carry it:

| Plane | Normal | y | Points |
| --- | --- | --- | --- |
| Top face | `(0, 1, 0)` | `22.5` | 9,747 |
| Bottom face | `(0, -1, 0)` | `27.5` | 9,705 |

Both span `x = 7.0..109.7` and `z = 10.7..16.4`, and the two agree everywhere except two worn
glyphs. The label is **outlined**, not filled: the records are triangle outlines, so a raw point
plot shows only the contours and reads as scribbles. Filling each triangle by scanline is what
makes the text legible.

Reading it at 14 to 30 pixels per model unit gives:

```
NC3{lige_hvad_jeg_ønskede_mig}
```

The two worn spots are the first word after the brace (`lige`, whose `l` and `i` merge into one
blob at low resolution) and the tail of `ønskede`, where the final `e` wears into a `c`-shape.
`ønske` alone is in the Danish hunspell dictionary; `ønskedc` is not, which is the clue that the
last glyph is a worn `e` rather than a real `c`.

Reproduce the fill with the inline rasteriser described below, or render the whole model with:

```sh
bin/smugkig -view xy -w 200 -h 60 challenges/Smugkig/work/forensics_smugkig/smugkig
```

## Open questions

- Whether the 16 `MESH-` markers carry meaning or are pure alignment padding. They are identical
  bytes repeated sixteen times and terminate at offset 79, so padding is the likely answer, but
  nothing in the file proves it.
- The bottom-face label is a near-duplicate of the top one. Whether that is deliberate (a second
  copy for a box viewed upside down) or an artefact of the generator is not established.
