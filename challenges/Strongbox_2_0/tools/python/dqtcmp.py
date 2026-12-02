"""Decide whether the two 138-byte marker-less fields are the missing DQT pair.

Baseline layout used here: luma Huffman tables from PROGRESS.JPG (DHT at 3133
and 3166), chroma tables from strongbox_2.0.jpg (3723 and 3756), 4:2:0 MCU
order Y Y Y Y Cb Cr. The quantiser is the only piece still missing, so the same
decoded coefficients are rendered under each candidate table and scored.

Run from challenges/Strongbox_2_0/work/strongbox:
    python3 dqtcmp.py
"""
import math
import sys

import numpy as np
from PIL import Image

ZIG = np.array([0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5, 12, 19,
                26, 33, 40, 48, 41, 34, 27, 20, 13, 6, 7, 14, 21, 28, 35, 42,
                49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51, 58, 59,
                52, 45, 38, 31, 39, 46, 53, 60, 61, 54, 47, 55, 62, 63])

STDY = np.array([16, 11, 10, 16, 24, 40, 51, 61, 12, 12, 14, 19, 26, 58, 60, 55,
                 14, 13, 16, 24, 40, 57, 69, 56, 14, 17, 22, 29, 51, 87, 80, 62,
                 18, 22, 37, 56, 68, 109, 103, 77, 24, 35, 55, 64, 81, 104, 113,
                 92, 49, 64, 78, 87, 103, 121, 120, 101, 72, 92, 95, 98, 112,
                 100, 103, 99], dtype=float)


def hbuild(b, i):
    """Huffman dict from the DHT at b[i]; keys are (code, length)."""
    ln = b[i + 2] << 8 | b[i + 3]
    cnt = b[i + 5:i + 21]
    syms = b[i + 21:i + 2 + ln]
    t = {}
    code = 0
    k = 0
    for L in range(1, 17):
        for _ in range(cnt[L - 1]):
            t[(code, L)] = syms[k]
            k += 1
            code += 1
        code <<= 1
    return t


def hsym(st, t):
    b = st[2]
    code = 0
    for L in range(1, 17):
        if st[0] >= len(b):
            return None
        code = (code << 1) | (b[st[0]] >> st[1] & 1)
        st[1] += 1
        if st[1] == 8:
            st[1] = 0
            st[0] += 1
            if st[0] and b[st[0] - 1] == 0xFF:
                st[0] += 1
        v = t.get((code, L))
        if v is not None:
            return v
    return None


def sbits(st, n):
    b = st[2]
    v = 0
    for _ in range(n):
        if st[0] >= len(b):
            return v
        v = (v << 1) | (b[st[0]] >> st[1] & 1)
        st[1] += 1
        if st[1] == 8:
            st[1] = 0
            st[0] += 1
            if st[0] and b[st[0] - 1] == 0xFF:
                st[0] += 1
    if n and v < 1 << (n - 1):
        v -= (1 << n) - 1
    return v


def one_block(st, dct, act):
    s = hsym(st, dct)
    if s is None:
        return None
    F = np.zeros(64)
    if s:
        F[0] = sbits(st, s)
    k = 1
    while k < 64:
        a = hsym(st, act)
        if a is None:
            return F
        rs, rl = a >> 4, a & 15
        if rs == 0 and rl == 0:
            break
        k += rs
        if k >= 64:
            break
        if rl:
            F[ZIG[k]] = sbits(st, rl)
        k += 1
    return F


def decode_mcu420(scan, dY, aY, dC, aC, want):
    """Decode MCU order Y*4 Cb Cr; keep whichever planes `want` names."""
    st = [0, 0, bytes(scan)]
    pred = 0
    QY = np.zeros((4096 * 4, 64))
    QCb = np.zeros((4096, 64))
    QCr = np.zeros((4096, 64))
    mcus = 4096
    for m in range(4096):
        for j in range(4):
            F = one_block(st, dY, aY)
            if F is None:
                mcus = m
                break
            if F[0]:
                F[0] = pred + F[0]
                pred = F[0]
            QY[m * 4 + j] = F
        else:
            for arr in (QCb, QCr):
                F = one_block(st, dC, aC)
                if F is None:
                    mcus = m
                    break
                arr[m] = F
            continue
        break
    out = {}
    if 'Y' in want:
        out['Y'] = QY[:mcus * 4]
    if 'C' in want:
        out['Cb'] = QCb[:mcus]
        out['Cr'] = QCr[:mcus]
    out['mcus'] = mcus
    out['used'] = st[0]
    return out


def idct(B):
    i = np.arange(8)
    u = np.arange(8)
    M = np.cos((2 * i[:, None] + 1) * u[None, :] * np.pi / 16)
    M[:, 0] /= math.sqrt(2)
    return (M @ B.reshape(-1, 8, 8) @ M.T).reshape(-1, 64)


def render(q, table, side):
    B = np.zeros_like(q)
    B[:, ZIG] = q * np.asarray(table, dtype=float)
    px = idct(B)
    return px.reshape(side, side, 8, 8).transpose(0, 2, 1, 3).reshape(side * 8, side * 8)


def score(img):
    return float(np.abs(np.diff(img, axis=0)).mean() + np.abs(np.diff(img, axis=1)).mean())


def main():
    pr = open('../../human/files/PROGRESS.JPG', 'rb').read()
    sb = open('../../human/files/strongbox_2.0.jpg', 'rb').read()
    dY = hbuild(pr, 3133)
    aY = hbuild(pr, 3166)
    dC = hbuild(sb, 3723)
    aC = hbuild(sb, 3756)
    F1 = pr[2976:3114]
    F2 = sb[3566:3704]
    cands = {
        'F1@0': list(F1[0:64]),
        'F1@5': list(F1[5:69]),
        'F1@69': list(F1[69:133]),
        'F1@74': list(F1[74:138]),
        'F2@0': list(F2[0:64]),
        'F2@5': list(F2[5:69]),
        'F2@69': list(F2[69:133]),
        'F2@74': list(F2[74:138]),
        'STD': list(STDY),
    }
    jobs = [('prog', pr, 3349), ('sb2', sb, 3939)]
    for name, buf, off in jobs:
        res = decode_mcu420(buf[off:], dY, aY, dC, aC, 'YC')
        q = res['Y']
        n = q.shape[0]
        side = int(round(math.sqrt(n / 4))) * 2
        print('%s mcus=%d lumablocks=%d square=%s used=%d of %d' %
              (name, res['mcus'], n, side * side == n, res['used'], len(buf) - off),
              flush=True)
        if side * side != n:
            continue
        np.save('cmp_%s_Y.npy' % name, q)
        np.save('cmp_%s_Cb.npy' % name, res['Cb'])
        np.save('cmp_%s_Cr.npy' % name, res['Cr'])
        rows = []
        for cn, table in cands.items():
            img = render(q, table, side)
            rows.append((score(img), cn, img))
        rows.sort(key=lambda r: r[0])
        for s_, cn, img in rows:
            Image.fromarray(np.clip(img + 128, 0, 255).astype(np.uint8), 'L').save(
                'qcmp_%s_%s.png' % (name, cn.replace('@', '')))
            print('   %-6s smooth=%9.3f mean=%9.1f std=%8.1f' %
                  (cn, s_, img.mean(), img.std()), flush=True)


if __name__ == '__main__':
    main()
