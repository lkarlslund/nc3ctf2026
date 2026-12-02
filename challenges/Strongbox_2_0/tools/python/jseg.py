#!/usr/bin/env python3
"""Compose a valid JPEG from complementary pieces of the Strongbox pieces.

The three files split the four Huffman tables and the codestream between them,
so a single baseline scan can be rebuilt by taking the frame header and luma
tables from one file, the chroma tables from another, and the entropy from a
third. libjpeg then decodes it with its default quantisation tables.

Usage:
  python3 jseg.py list FILE
  python3 jseg.py build OUT.jpg H1[,H2,...] ENTROPYFILE [ENTROPYSTART]
"""
import sys, os

MARK = {0xc0: 'SOF0', 0xc2: 'SOF2', 0xc4: 'DHT', 0xdb: 'DQT',
        0xda: 'SOS', 0xdd: 'DRI', 0xfe: 'COM'}


def segments(b):
    """Yield (marker, start, end) for each segment, entropy last."""
    i = 2
    out = []
    while i + 1 < len(b):
        if b[i] != 0xFF:
            break
        m = b[i + 1]
        if m == 0xDA:
            ln = int.from_bytes(b[i + 2:i + 4], 'big')
            out.append((m, i, i + 2 + ln))
            out.append(('E', i + 2 + ln, len(b)))
            return out
        if m in (0xD8, 0xD9) or 0xD0 <= m <= 0xD7:
            out.append((m, i, i + 2))
            i += 2
            continue
        ln = int.from_bytes(b[i + 2:i + 4], 'big')
        out.append((m, i, i + 2 + ln))
        i += 2 + ln
    return out


def kind(b, s):
    """Which table a DHT segment holds: (class, id) from its data field."""
    ti = b[s + 4]
    return (ti >> 4, ti & 15)


def main():
    if len(sys.argv) < 2:
        print(__doc__.strip())
        return
    mode = sys.argv[1]
    if mode == 'list':
        b = open(sys.argv[2], 'rb').read()
        for m, s, e in segments(b):
            if m == 'E':
                print('%8d..%-8d entropy %d' % (s, e, e - s))
            elif m in (0xc4,):
                print('%8d..%-8d DHT     %s len %d' % (s, e, kind(b, s), e - s))
            else:
                print('%8d..%-8d %-7s len %d' % (s, e, MARK.get(m, hex(m)), e - s))
        return
    out, heads, ent = sys.argv[2], sys.argv[3].split(','), sys.argv[4]
    start = int(sys.argv[5]) if len(sys.argv) > 5 else None
    blob = b'\xff\xd8'
    for h in heads:
        b = open(h, 'rb').read()
        for m, s, e in segments(b):
            if m in ('E', 0xD8) or m in (0xe0, 0xe1) or m == 0xa1:
                continue
            blob += b[s:e]
    eb = open(ent, 'rb').read()
    segs = segments(eb)
    st = start if start is not None else (
        segs[-1][1] if segs and segs[-1][0] == 'E' else segs[-1][2])
    blob += eb[st:]
    if not blob.endswith(b'\xff\xd9'):
        blob += b'\xff\xd9'
    open(out, 'wb').write(blob)
    print('wrote %s %d bytes (entropy from %s@%d)' % (out, len(blob), ent, st))


if __name__ == '__main__':
    main()
