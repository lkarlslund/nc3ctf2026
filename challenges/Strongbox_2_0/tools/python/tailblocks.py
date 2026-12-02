"""The post-scan tails decode as genuine Huffman block data (zero invalid
symbols to EOF).  This turns those blocks into pixels.

Two measurements, no candidate guessing:
  1. row width: for the luma-block DC stream, the true MCU row length w
     minimises mean |DC[i] - DC[i-w]| (the block directly above).
  2. junction: whether a tail continues its own frame or the other file's,
     measured the same way at the join.
"""
import numpy as np
from PIL import Image
exec(open('qdec2.py').read().split("P=load(")[0])

P = open('../../human/files/PROGRESS.JPG', 'rb').read()
S = open('../../human/files/strongbox_2.0.jpg', 'rb').read()
dY = hbuild(P, 3133); aY = hbuild(P, 3166)
dC = hbuild(S, 3723); aC = hbuild(S, 3756)
ZIGz = np.array([0] + list(ZIG[1:]))

# Annex K luminance table (best smoothness of everything tried so far)
STD = np.array([16, 11, 10, 16, 24, 40, 51, 61, 12, 12, 14, 19, 26, 58, 60, 55,
                14, 13, 16, 24, 40, 57, 69, 56, 14, 15, 16, 27, 51, 80, 75, 66,
                12, 26, 58, 60, 55, 43, 70, 78, 60, 55, 55, 55, 70, 78, 78, 78,
                70, 70, 70, 70, 80, 80, 80, 80, 80, 80, 80, 80, 80, 80, 80, 80], np.float64)


def decode(buf, start, nmax):
    """Return (Y[n,64], Cb[n,64], Cr[n,64]) for n MCUs, plus stop info."""
    st = [start, 0, buf]
    n = 0
    Y, Cb, Cr = [], [], []
    while n < nmax:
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
            chrom = []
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
                chrom.append(c)
        except StopIteration:
            break
        except IndexError:
            break
        Y.append(blk[0]); Y.append(blk[1]); Y.append(blk[2]); Y.append(blk[3])
        Cb.append(chrom[0]); Cr.append(chrom[1])
        n += 1
    return (np.array(Y), np.array(Cb), np.array(Cr), n, st[0])


def widthscore(dc):
    """mean |dc[i]-dc[i-w]| for each candidate row width w (blocks)."""
    out = {}
    d = dc.astype(np.float64)
    for w in range(1, 129):
        if len(d) <= w + 8:
            break
        out[w] = float(np.abs(d[w:] - d[:-w]).mean())
    return out


def render(Y, w, path, qtab=STD):
    h = len(Y) // w
    if h == 0:
        return None
    px = np.zeros((h * 8, w * 8), np.float64)
    deq = Y[:h * w] * qtab
    i = np.arange(8); u = np.arange(8)
    T = np.cos((2 * i[:, None] + 1) * u[None, :] * np.pi / 16); T[:, 0] /= np.sqrt(2)
    B = deq.reshape(-1, 8, 8)
    pix = (T @ B @ T.T).reshape(h, w, 8, 8)
    for r in range(h):
        for c in range(w):
            px[r * 8:r * 8 + 8, c * 8:c * 8 + 8] = pix[r, c]
    lo, hi = np.percentile(px, [0.5, 99.5])
    im = np.clip((px - lo) / max(hi - lo, 1) * 255, 0, 255).astype(np.uint8)
    Image.fromarray(im, 'L').save(path)
    return im.shape


SCAN = {'PROGRESS': 3349, 'SB2': 3939}
TAIL = {'PROGRESS': 213365, 'SB2': 213797}
res = {}
for tag, F in (('PROGRESS', P), ('SB2', S)):
    Yf, Cbf, Crf, nf, pf = decode(F, SCAN[tag], 4096)
    Yt, Cbt, Crt, nt, pt = decode(F, TAIL[tag], 4000)
    print('=== %s frame=%d MCUs (%d bytes)  tail=%d MCUs (%d bytes)'
          % (tag, nf, pf - SCAN[tag], nt, pt - TAIL[tag]))
    for nm, Y in (('frame', Yf), ('tail', Yt)):
        if len(Y) == 0:
            continue
        sc = widthscore(Y[:, 0])
        best = sorted(sc.items(), key=lambda kv: kv[1])[:5]
        print('   %-5s DC-blocks=%d  best widths %s' % (nm, len(Y),
              ', '.join('%d:%.2f' % (w, v) for w, v in best)))
    res[tag] = (Yf, Yt)
    if len(Yt):
        for w in sorted({w for w, _ in sorted(sc.items(), key=lambda kv: kv[1])[:3]} | {64}):
            sh = render(Yt, w, 'tail_%s_w%d.png' % (tag.lower(), w))
            print('   rendered tail_%s_w%d.png %s' % (tag.lower(), w, sh))

print('=== junction: does a tail continue its own frame or the other file?')
for ttag in ('PROGRESS', 'SB2'):
    dt = res[ttag][1][:, 0]
    if not len(dt):
        continue
    for ftag in ('PROGRESS', 'SB2'):
        df = res[ftag][0][:, 0]
        if not len(df):
            continue
        join = float(np.abs(dt[:64].astype(float) - df[-64:].astype(float)).mean())
        basef = float(np.abs(np.diff(df[-64:].astype(float))).mean())
        baset = float(np.abs(np.diff(dt[:64].astype(float))).mean())
        print('   %s tail after %s frame: |d|=%.1f   (within-frame %.1f, within-tail %.1f)'
              % (ttag, ftag, join, basef, baset))
