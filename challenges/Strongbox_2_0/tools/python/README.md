# Strongbox 2.0 analysis scripts

Run them from this folder. They read their data from `../../human/files` with relative paths,
and several import the shared decoder with `exec(open('qdec2.py')...)`, so the folder must be
the working directory. Anything a script renders lands in this folder and is not committed.

`qdec2.py` is the baseline JPEG decoder the others build on. It exposes `hbuild(buf, i)` to
read a DHT into a code table, `hsym(table, state)` for one symbol, `sbits(state, n)` for n
extra bits, `destuff(buf, a, end)` for byte-stuffing removal, and `ZIG` for the zigzag order.
The scripts import everything above its `P=load(` line, so keep that line where it is. Run it
bare and it decodes `PROGRESS.JPG` with the chroma tables from `strongbox_2.0.jpg`.

One script per question:

| Script | Question |
|---|---|
| `qdec2.py` | decode a scan with the paired tables and standard quantisers |
| `tailcarve.py` | where the scan really ends, so the tail bytes separate from the frame |
| `tailtest.py` | are the tails more scan data, a copy from elsewhere in the volume, or payload |
| `tailblocks.py` | how many MCUs each tail holds, which frame it continues, which row width fits |
| `assemble.py` | do the three runs join into one 4800-MCU frame, and what does the join measure |
| `asm2.py` | render the assembled DC planes at both candidate row widths |
| `dqtcmp.py` | are the two 138-byte fields the missing DQT pair |
| `patchdqt.py` | write a chosen quantiser table into a carved file and let libjpeg judge it |
| `jseg.py` | compose a libjpeg-valid file from the pieces the two JPEGs split |
| `xmpb64.py` | the nested base64 inside the XMP packet |
| `vcread.py` | read files out of the VeraCrypt volume without root, given one passphrase |

Each script measures one property and prints it. Nothing here searches for a passphrase or
sweeps a table space: `vcread.py` takes a passphrase as an argument and tests it once, and
`patchdqt.py` writes one table you name. Keep it that way.
