#!/usr/bin/env python3
"""Tail / embedded-JPEG analysis for a table-less carrier.

1. Walk the marker chain by length fields AND by raw scan, so phantom markers
   inside entropy data are separated from real segments.
2. Decode the entropy-coded segment with a byte-stuffing aware bit reader to
   find the TRUE end of the scan (an EOI found by searching bytes can be a
   stuffed 0xFF 0x00 pair read as FF 00, or a marker inside the scan).
3. Carve everything after the real scan end, plus every raw SOI candidate, and
   report each carve's own marker chain and entropy.
"""
import sys, os, collections

STD_LUMA_DC = [0,1,5,1,1,1,1,1,1,0,0,0,0,0,0,0]+list(range(16))
STD_LUMA_AC = ([0,2,1,3,3,2,4,3,5,5,4,4,0,0,1,0x7d]+
               list(range(1,29))+[0x2b,0x2a,0x29,0x2c,0x28,0x27,0x26,0x25,0x24,0x23,0x22,0x21,0x20,
                                  0x35,0x34,0x33,0x32,0x31,0x30,0x1f,0x1e,0x1d,0x1c,0x1b,0x1a,0x19,
                                  0x18,0x17,0x16,0x15,0x14,0x13,0x12,0x11,0x10,0x0f,0x0e,0x0d,0x0c,
                                  0x0b,0x0a,0x09,0x08,0x07,0x06,0x05,0x04,0x03,0x02,0x01,0x00])

def hdict(lens, vals):
    d, code = {}, 0
    for l in range(1, 17):
        for _ in range(lens[l-1]):
            d[(l, code)] = vals[sum(lens[:l]) - lens[l-1] + 0]  # unused
            code += 1
    d, code, idx = {}, 0, 0
    for l in range(1, 17):
        for _ in range(lens[l-1]):
            d[(l, code)] = vals[idx]; idx += 1; code += 1
    return d

class BR:
    """Bit reader over entropy bytes with 0xFF00 un-stuffing."""
    def __init__(self, buf, pos):
        self.b = buf; self.p = pos; self.c = 0; self.n = 0; self.consumed = pos
    def bits(self, k):
        v = 0
        for _ in range(k):
            if self.n == 0:
                byte = self.b[self.p]; self.p += 1
                if byte == 0xFF:
                    nxt = self.b[self.p]
                    if nxt != 0x00:      # real marker inside scan: stop
                        self.marker_at = self.p - 1
                        raise IndexError
                    self.p += 1
                self.c = byte; self.n = 8
                self.consumed = self.p
            v = (v << 1) | ((self.c >> (self.n - 1)) & 1); self.n -= 1
        return v

def dqt_default():
    return [16,11,10,16,24,40,51,61, 12,12,14,19,26,58,60,55,
            14,13,16,24,40,57,69,56, 14,17,22,29,51,87,80,62,
            18,22,37,56,68,109,103,77, 24,35,55,64,81,104,113,92,
            49,64,78,87,103,121,120,101, 72,92,95,98,112,100,103,99]

def chain(buf, label):
    print('== %s  len=%d' % (label, len(buf)))
    p = 0
    if buf[0:2] != b'\xff\xd8':
        print('  no SOI at 0'); return p
    p = 2
    while p < len(buf) - 1:
        if buf[p] != 0xFF:
            print('  gap: no marker at %d (byte %02x)' % (p, buf[p])); break
        m = buf[p+1]
        if m == 0xD9:
            print('  EOI @%d' % p); p += 2; break
        if m in (0xD8, 0x01) or 0xD0 <= m <= 0xD7:
            p += 2; continue
        if m == 0x00:
            p += 2; continue
        if p + 3 >= len(buf):
            print('  trunc @%d marker %02x' % (p, m)); break
        ln = (buf[p+2] << 8) | buf[p+3]
        print('  %s len %d @%d' % ('FF%02X' % m, ln, p))
        p += 2 + ln
    return p

def scan_sois(buf):
    out, i = [], 0
    while True:
        i = buf.find(b'\xff\xd8', i)
        if i < 0: break
        out.append(i); i += 2
    return out

def main(path):
    buf = open(path, 'rb').read()
    chain(buf, os.path.basename(path))
    print('  raw SOI offsets:', scan_sois(buf)[:40])
    # locate SOS
    p = buf.find(b'\xff\xda')
    if p < 0:
        print('no SOS'); return
    ln = (buf[p+2] << 8) | buf[p+3]
    sos = buf[p+4:p+2+ln]
    ns = sos[0]
    print('  SOS ns=%d spec %s' % (ns, sos[1+2*ns:].hex()))
    start = p + 2 + ln
    br = BR(buf, start)
    dc = hdict(STD_LUMA_DC[:16], STD_LUMA_DC[16:])
    ac = hdict(STD_LUMA_AC[:16], STD_LUMA_AC[16:])
    def recv(rr):
        c = 0; l = 0
        while True:
            c = (c << 1) | rr.bits(1); l += 1
            if (l, c) in dc: return dc[(l, c)]
            if l > 16: raise IndexError
    def reac(rr):
        c = 0; l = 0
        while True:
            c = (c << 1) | rr.bits(1); l += 1
            if (l, c) in ac: return ac[(l, c)]
            if l > 16: raise IndexError
    nz = 0; mcus = 0
    try:
        while br.p < len(buf):
            for _ in range(64):          # one luma block, enough to track position
                s = recv(br)
                if s: br.bits(s)
                k = 1
                while k < 64:
                    rs = reac(br)
                    if rs == 0:
                        if (rs & 15) == 0 and rs >> 4 == 0: break
                    rr = rs & 15; ss = rs >> 4
                    if rr == 0: k += 16; continue
                    if ss == 0: break
                    br.bits(rr); nz += 1; k += rr
            mcus += 1
    except IndexError:
        pass
    print('  true scan end (after un-stuffing): %d   mcus=%d nz=%d' % (br.consumed, mcus, nz))
    if hasattr(br, 'marker_at'):
        print('  marker seen in scan at %d = FF %02x' % (br.marker_at, buf[br.marker_at+1]))
    tail = buf[br.consumed:]
    open('tail_scan.bin', 'wb').write(tail)
    print('  tail after scan: %d bytes -> tail_scan.bin' % len(tail))
    for off in scan_sois(buf)[1:6]:
        sub = buf[off:]
        name = 'soi_%d.bin' % off
        open(name, 'wb').write(sub)
        print('  carve %s (%d bytes)' % (name, len(sub)))
        chain(sub, name)

for a in sys.argv[1:]:
    main(a)
