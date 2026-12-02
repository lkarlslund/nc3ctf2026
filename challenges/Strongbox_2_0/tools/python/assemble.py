"""Assemble the real picture.

Evidence from tailblocks.py: the MCU stream is split across the two files -
PROGRESS frame (4096 MCUs) -> SB2 tail (587) -> PROGRESS tail (117) = 4800
MCUs = 64 x 75 MCU grid = 1024 x 1200 px.  Luma Huffman tables live in
PROGRESS, chroma tables in SB2, and the DQT slot of both files holds a
138-byte payload instead of tables.  So the tables are estimated from the
coefficients themselves (GCD method), not guessed.
"""
import numpy as np
from PIL import Image
exec(open('qdec2.py').read().split("P=load(")[0])

P = open('../../human/files/PROGRESS.JPG', 'rb').read()
S = open('../../human/files/strongbox_2.0.jpg', 'rb').read()
dY = hbuild(P, 3133); aY = hbuild(P, 3166)
dC = hbuild(S, 3723); aC = hbuild(S, 3756)


def decode(buf, start, nmax):
    st = [start, 0, buf]
    Y, Cb, Cr = [], [], []
    for _ in range(nmax):
        try:
            blk = []
            for j in range(4):
                s = hsym(st, dY)
                if s is None:
                    raise StopIteration
                c = np.zeros(64, np.int32)
                if s:
                    c[0] = sbits(st, s)
                k = 1
                while k < 64:
                    a = hsym(st, aY)
                    if a is None:
                        raise StopIteration
                    rs, rl = a >> 4, a & 15
                    if rs == 0 and rl == 0:
                        break
                    k += rs
                    if k >= 64:
                        break
                    if rl:
                        c[ZIG[k]] = sbits(st, rl)
                    k += 1
                blk.append(c)
            ch = []
            for _ in range(2):
                s = hsym(st, dC)
                if s is None:
                    raise StopIteration
                c = np.zeros(64, np.int32)
                if s:
                    c[0] = sbits(st, s)
                k = 1
                while k < 64:
                    a = hsym(st, aC)
                    if a is None:
                        raise StopIteration
                    rs, rl = a >> 4, a & 15
                    if rs == 0 and rl == 0:
                        break
                    k += rs
                    if k >= 64:
                        break
                    if rl:
                        c[ZIG[k]] = sbits(st, rl)
                    k += 1
                ch.append(c)
        except (StopIteration, IndexError):
            break
        Y += blk
        Cb.append(ch[0]); Cr.append(ch[1])
    return np.array(Y), np.array(Cb), np.array(Cr)


Y1, C1, R1 = decode(P, 3349, 4096)
Y2, C2, R2 = decode(S, 213797, 600)
Y3, C3, R3 = decode(P, 213365, 200)
print('chunks: %d + %d + %d = %d luma blocks (1024x1200 needs %d)'
      % (len(Y1), len(Y2), len(Y3), len(Y1) + len(Y2) + len(Y3), 128 * 150))


def joins(*parts):
    out = []
    for a, b in zip(parts, parts[1:]):
        out.append(float(np.abs(b[:64, 0].astype(float) - a[-64:, 0].astype(float)).mean()))
    return out


print('join |d| prog-frame|sb2-tail = %.1f ; sb2-tail|prog-tail = %.1f'
      % tuple(joins(Y1, Y2, Y3)))
for nm, a in (('within prog frame', Y1), ('within sb2 tail', Y2), ('within prog tail', Y3)):
    print('   baseline %s: %.1f' % (nm, float(np.abs(np.diff(a[:, 0].astype(float))).mean())))

Y = np.concatenate([Y1, Y2, Y3])
W, H = 128, len(Y) // 128
print('assembled %d blocks -> %d x %d blocks' % (len(Y), W, H))


def render(Q, path, label):
    i = np.arange(8); u = np.arange(8)
    T = np.cos((2 * i[:, None] + 1) * u[None, :] * np.pi / 16); T[:, 0] /= np.sqrt(2)
    B = (Y[:W * H] * np.asarray(Q, np.float64)).reshape(H, W, 8, 8)
    px = (T @ B @ T.T).reshape(H * 8, W * 8)
    lo, hi = np.percentile(px, [0.5, 99.5])
    im = np.clip((px - lo) / max(hi - lo, 1) * 255, 0, 255).astype(np.uint8)
    Image.fromarray(im, 'L').save(path)
    sm = float(np.abs(np.diff(px, axis=0)).mean() + np.abs(np.diff(px, axis=1)).mean())
    print('   %-28s %s smoothness %.0f' % (label, path, sm))
    return px


STD = np.array([16, 11, 10, 16, 24, 40, 51, 61, 12, 12, 14, 19, 26, 58, 60, 55,
                14, 13, 16, 24, 40, 57, 69, 56, 14, 15, 16, 27, 51, 80, 75, 66,
                12, 26, 58, 60, 55, 43, 70, 78, 60, 55, 55, 55, 70, 78, 78, 78,
                70, 70, 70, 70, 80, 80, 80, 80, 80, 80, 80, 80, 80, 80, 80, 80], float)

# DQT estimation, GCD method: for each zigzag position the quantisation step is
# the largest q (<=255) for which the non-zero coefficients are almost all
# multiples of q.
def estimate():
    Q = np.ones(64, int)
    for k in range(1, 64):
        v = np.abs(Y[:, k])
        v = v[v > 0]
        if len(v) < 20:
            Q[k] = 1
            continue
        hi = int(min(v.max(), 255))
        best, bq = 0.0, 1
        for q in range(1, hi + 1):
            frac = float((v % q == 0).mean())
            score = frac - 1.0 / q          # prefer large q, penalise trivial
            if frac >= 0.90 and score > best:
                best, bq = score, q
        Q[k] = bq
    return Q

Qe = estimate()
print('estimated luma table (zigzag order):')
print(Qe.reshape(8, 8).tolist())
render(STD, 'asm_STD.png', 'Annex K luma table')
render(Qe, 'asm_est.png', 'estimated table')
np.save('asm_Y.npy', Y)
