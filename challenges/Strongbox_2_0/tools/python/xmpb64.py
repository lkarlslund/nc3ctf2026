#!/usr/bin/env python3
"""Peel nested base64 out of the recovered JPEGs.

The sibling file strongbox_2.0.jpg carries a base64 block inside its XMP
packet, and the block decodes to more base64.  Find every maximal base64 run
and unwrap it layer by layer.
"""
import base64
import re
import sys

B64 = set(b'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=\n')
FILES = ('../../human/files/strongbox_2.0.jpg', '../../human/files/PROGRESS.JPG', '../../human/files/PROGRESS.JPG')


def is_b64(o):
    return len(o) > 8 and all(c in B64 for c in o)


def peel(data, tag, depth=0, seen=None):
    seen = seen or []
    if depth > 8 or data in seen:
        return
    seen.append(data)
    try:
        out = base64.b64decode(data + b'=' * (-len(data) % 4), validate=False)
    except Exception:
        return
    if not out:
        return
    pr = sum(1 for c in out if 32 <= c < 127) / len(out)
    print('%s%s level %d -> %d bytes, printable %.2f' % ('  ' * depth, tag, depth, len(out), pr))
    if pr > 0.9:
        txt = out.decode('latin1')
        print('%s  text: %s' % ('  ' * depth, txt[:220].replace('\n', ' | ')))
    if is_b64(out):
        peel(out.strip(), tag, depth + 1, seen)


def main():
    for name in sys.argv[1:] or FILES:
        d = open(name, 'rb').read()
        runs = sorted(re.findall(rb'[A-Za-z0-9+/=\n]{40,}', d), key=len, reverse=True)
        print('== %s: %d base64 runs, longest %d' % (name, len(runs), len(runs[0]) if runs else 0))
        for i, r in enumerate(runs[:4]):
            peel(r.strip(), 'run%d(%d)' % (i, len(r)))


if __name__ == '__main__':
    main()
