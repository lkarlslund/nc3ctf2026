"""Decisive structural test for the two post-scan tails.

Question: are the bytes after the final MCU (a) more scan data (a taller
frame), (b) a copy of bytes from elsewhere in the volume, or (c) independent
high-entropy payload?  No candidate search is involved: each test measures one
property and reports it.
"""
import numpy as np
exec(open('qdec2.py').read().split("P=load(")[0])

P = open('../../human/files/PROGRESS.JPG', 'rb').read()
S = open('../../human/files/strongbox_2.0.jpg', 'rb').read()
VOL = open('../../human/files/volume.img', 'rb').read()
dY = hbuild(P, 3133); aY = hbuild(P, 3166)
dC = hbuild(S, 3723); aC = hbuild(S, 3756)


def walk(buf, start, end, nmax):
    """Decode MCUs from buf[start:end].  Returns (mcus, pos, dc_list, reason)."""
    st = [start, 0, buf]
    n = 0
    dcs = []
    reason = 'nmax'

    def inb():
        return st[0] < end

    def block(tab, actab, first):
        nonlocal reason
        if not inb():
            reason = 'end'
            return False
        s = hsym(st, tab)
        if s is None:
            reason = 'bad-dc-symbol'
            return False
        if s:
            if not inb():
                reason = 'end'
                return False
            v = sbits(st, s)
            if first:
                dcs.append(v)
        k = 1
        while k < 64:
            if not inb():
                reason = 'end'
                return False
            a = hsym(st, actab)
            if a is None:
                reason = 'bad-ac-symbol'
                return False
            rs, rl = a >> 4, a & 15
            if rs == 0 and rl == 0:
                return True
            k += rs
            if k >= 64:
                return True
            if rl:
                if not inb():
                    reason = 'end'
                    return False
                sbits(st, rl)
            k += 1
        return True

    for _ in range(nmax):
        ok = True
        for j in range(4):
            if not block(dY, aY, j == 0):
                ok = False
                break
        if ok:
            for _ in range(2):
                if not block(dC, aC, False):
                    ok = False
                    break
        if not ok:
            break
        n += 1
    return n, st[0], dcs, reason


def ioc(b):
    b = np.frombuffer(b, dtype=np.uint8) if not isinstance(b, np.ndarray) else b
    f = np.bincount(b, minlength=256)
    m = len(b)
    return float((f * (f - 1)).sum() / (m * (m - 1)))


SCAN = {'PROGRESS': 3349, 'SB2': 3939}
TAIL = {'PROGRESS': 213365, 'SB2': 213797}
for tag, F in (('PROGRESS', P), ('SB2', S)):
    sc, tl = SCAN[tag], TAIL[tag]
    print('=== %s file=%d scan@%d tail@%d tail=%d' % (tag, len(F), sc, tl, len(F) - tl))
    n1, p1, dc1, r1 = walk(F, sc, tl, 5000)
    print('  in-frame  : %d MCUs, stopped at %d, reason=%s (want 4096 / %d / end)' % (n1, p1, r1, tl))
    n2, p2, dc2, r2 = walk(F, sc, len(F), 9000)
    print('  past frame: %d MCUs (%d beyond 4096), stopped at %d, reason=%s' % (n2, n2 - 4096, p2, r2))
    n3, p3, dc3, r3 = walk(F, tl, len(F), 4000)
    print('  tail fresh: %d MCUs, consumed %d of %d bytes, reason=%s' % (n3, p3 - tl, len(F) - tl, r3))
    if n2 > 4096 and len(dc2) > 4 * 4096:
        extra = np.array(dc2[4 * 4096:], float)
        base = np.abs(np.diff(np.array(dc1, float)))
        print('            extra DC deltas mean |d|=%.1f vs in-frame %.1f' % (np.abs(extra).mean(), base.mean()))

T1, T2 = P[TAIL['PROGRESS']:], S[TAIL['SB2']:]
print('=== duplication')
for nm, T, F, sc, tl in (('tail-prog', T1, P, SCAN['PROGRESS'], TAIL['PROGRESS']),
                         ('tail-sb2 ', T2, S, SCAN['SB2'], TAIL['SB2'])):
    own = F[sc:tl]
    idx = list(range(0, len(T) - 32, 997))
    hits_self = sum(1 for i in idx if own.find(T[i:i + 32]) >= 0)
    hits_vol = sum(1 for i in idx if VOL.find(T[i:i + 32]) >= 0)
    print('  %s: %d samples, %d found in own scan, %d found anywhere in volume'
          % (nm, len(idx), hits_self, hits_vol))
    print('           FF D8 count=%d  FF D9 count=%d  IoC=%.5f'
          % (T.count(b'\xff\xd8'), T.count(b'\xff\xd9'), ioc(T)))
g = lambda b, k=16: {b[i:i + k] for i in range(0, min(len(b), 40000) - k, 1)}
print('  tail-vs-tail 16-gram overlap: %d' % len(g(T1) & g(T2)))
print('  IoC(tail_prog XOR head of tail_sb2) = %.5f'
      % ioc(bytes(x ^ y for x, y in zip(T1[:6069], T2[:6069]))))
