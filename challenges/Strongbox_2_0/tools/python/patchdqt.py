"""Patch the 138-byte field into a proper two-segment DQT and let libjpeg judge.

The field is exactly 2 x 69 bytes, the size of two 8-bit DQT segments. Writing
FF DB 00 43 00 at field offset 0 and FF DB 00 43 01 at field offset 69 turns it
into a real DQT pair whose 64-value tables sit at field[5:69] and field[74:138].

Run from challenges/Strongbox_2_0/work/strongbox:
    python3 patchdqt.py
"""
import os
import subprocess
import tempfile

import numpy as np
from PIL import Image

PROG = '../../human/files/PROGRESS.JPG'
SB2 = '../../human/files/strongbox_2.0.jpg'

# Measured offsets in the tableless carves.
PROG_XMP_END = 2976
PROG_FIELD = (2976, 3114)
PROG_SOF = (3114, 3114 + 19)          # FFC0, len 17
PROG_DH = (3133, 3166)                # Tq 0x00 (len 31), Tq 0x10 (len 181)
PROG_SCAN = 3349

SB2_XMP_END = 3350
SB2_FIELD = (3566, 3704)
SB2_DH = (3723, 3756)                 # Tq 0x01 (len 31), Tq 0x11 (len 181)
SB2_SCAN = 3939

SOS = bytes.fromhex('ffda000c03010002110311003f00')


def seg(buf, off):
    ln = buf[off + 2] << 8 | buf[off + 3]
    return buf[off:off + 2 + ln]


def dqt(tq, values):
    return bytes([0xFF, 0xDB, 0x00, 0x43, tq]) + bytes(values)


def assemble(field, ytab, ctab, scan_buf, scan_off):
    """SOI + APP0 + APP1 + patched DQT pair + SOF0 + 4 DHT + SOS + scan."""
    out = bytearray([0xFF, 0xD8])
    pr = open(PROG, 'rb').read()
    sb = open(SB2, 'rb').read()
    out += pr[2:PROG_XMP_END]                      # APP0 JFIF + APP1 XMP
    out += dqt(0x00, ytab)
    out += dqt(0x01, ctab)
    out += seg(pr, PROG_SOF[0])                    # SOF0 from PROGRESS
    for off in PROG_DH:
        out += seg(pr, off)                        # luma DC + AC
    for off in SB2_DH:
        out += seg(sb, off)                        # chroma DC + AC
    out += SOS
    out += scan_buf[scan_off:]
    return bytes(out)


def render(jpeg_bytes, name):
    with tempfile.TemporaryDirectory() as td:
        j = os.path.join(td, 'a.jpg')
        p = os.path.join(td, 'a.ppm')
        open(j, 'wb').write(jpeg_bytes)
        r = subprocess.run(['djpeg', '-ppm', '-outfile', p, j],
                           capture_output=True, text=True)
        if not os.path.exists(p):
            print('%-26s djpeg failed: %s' % (name, r.stderr.strip()[:100]))
            return None
        raw = open(p, 'rb').read()
    parts = raw.split(b'\n', 3)
    w, h = (int(x) for x in parts[1].split())
    a = np.frombuffer(parts[3], dtype=np.uint8).reshape(h, w, 3)
    g = a[:, :, 0].astype(float) * .299 + a[:, :, 1] * .587 + a[:, :, 2] * .114
    sm = float(np.abs(np.diff(g, axis=0)).mean() + np.abs(np.diff(g, axis=1)).mean())
    Image.fromarray(np.clip(g + 128, 0, 255).astype(np.uint8), 'L').save(name + '.png')
    print('%-26s %dx%d smooth=%8.3f mean=%7.1f std=%7.1f warn=%s' %
          (name, w, h, sm, g.mean(), g.std(), (r.stderr.strip()[:40] or '-')))
    return sm


def main():
    pr = open(PROG, 'rb').read()
    sb = open(SB2, 'rb').read()
    f1 = pr[PROG_FIELD[0]:PROG_FIELD[1]]
    f2 = sb[SB2_FIELD[0]:SB2_FIELD[1]]
    pairs = {
        'F1.5/74': (f1[5:69], f1[74:138]),
        'F1.0/69': (f1[0:64], f1[69:133]),
        'F1.swap': (f1[74:138], f1[5:69]),
        'F2.5/74': (f2[5:69], f2[74:138]),
        'F2.0/69': (f2[0:64], f2[69:133]),
        'F2.swap': (f2[74:138], f2[5:69]),
        'X.F1Y/F2C': (f1[5:69], f2[74:138]),
        'X.F2Y/F1C': (f2[5:69], f1[74:138]),
    }
    for tag, (yt, ct) in pairs.items():
        assemble(None, yt, ct, pr, PROG_SCAN)
        render(assemble(None, yt, ct, pr, PROG_SCAN), 'pd_prog_' + tag.replace('.', '_').replace('/', '-'))
    for tag, (yt, ct) in pairs.items():
        render(assemble(None, yt, ct, sb, SB2_SCAN), 'pd_sb2_' + tag.replace('.', '_').replace('/', '-'))


if __name__ == '__main__':
    main()
