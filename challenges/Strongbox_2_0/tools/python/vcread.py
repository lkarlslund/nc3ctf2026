#!/usr/bin/env python3
"""Read files out of a VeraCrypt container without root: derive keys with
PBKDF2-HMAC-SHA512, XTS-decrypt the master keydata and the volume sectors,
then parse the FAT inside the volume."""
import sys, hashlib
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

if len(sys.argv) < 3:
    print(__doc__.strip() +
          "\n\nusage: python3 vcread.py VOLUME PASSPHRASE\n"
          "One passphrase, tried once. The script holds no candidate list and must not grow one.")
    raise SystemExit(2)
PW = sys.argv[2].encode()
raw = open(sys.argv[1], "rb").read()

hdr_key = hashlib.pbkdf2_hmac("sha512", PW, raw[0:64], 500000, 64)
xts = Cipher(algorithms.AES(hdr_key), modes.XTS(b"\x00" * 16)).decryptor()
hdr = raw[0:64] + xts.update(raw[64:512]) + xts.finalize()
assert hdr[64:68] == b"VERA", hdr[64:68]
print("magic VERA, version", int.from_bytes(hdr[68:70], "little"),
      ", hidden volume size", int.from_bytes(hdr[92:100], "little"),
      ", volume size", int.from_bytes(hdr[100:108], "little"))

mk = hdr[256:320]
vol_off = 2 * 65536
data = raw[vol_off:vol_off + 2 * 1024 * 1024]
# AES-XTS data: each 512-byte sector is its own data unit, numbered from 0 at
# the start of the master-key scope. Decrypt per sector with an incrementing
# little-endian tweak (decryptor, not encryptor).
nsec = len(data) // 512
vol = bytearray()
for i in range(nsec):
    tweak = i.to_bytes(16, "little")
    dec = Cipher(algorithms.AES(mk), modes.XTS(tweak)).decryptor()
    vol += dec.update(data[i * 512:(i + 1) * 512]) + dec.finalize()
vol = bytes(vol)
print("boot sector bytes 0..16:", vol[:16].hex(), "| OEM/OEM name:", vol[3:11])
print("offset 82:", vol[82:90])
print("offset 1024:", vol[1024:1040].hex())


def fat(vol):
    bps = int.from_bytes(vol[11:13], "little")
    spc = vol[13]
    resv = int.from_bytes(vol[14:16], "little")
    nfats = vol[16]
    ent = int.from_bytes(vol[17:19], "little")
    root_sectors = ((ent * 32 + bps - 1) // bps) if ent else 0
    fat_size = int.from_bytes(vol[22:26], "little") or int.from_bytes(vol[16:18], "little")
    print(f"FAT: bytes/sec {bps} sec/clu {spc} reserved {resv} fats {nfats} entries {ent}")
    fat_off = resv * bps
    root_off = fat_off + nfats * fat_size * bps
    print("fat_off", fat_off, "root_off", root_off, "cluster0 at", root_off + root_sectors * bps)

    def fatent(n):
        o = fat_off + (n * 3) // 2
        v = int.from_bytes(vol[o:o + 2], "little")
        return v >> 4 if (n & 1) else v & 0xFFF

    def cluster_chain(c):
        out = bytearray()
        while c < 0xFF8:
            o = root_off + root_sectors * bps + (c - 2) * spc * bps
            out += vol[o:o + spc * bps]
            c = fatent(c)
        return bytes(out)

    root = vol[root_off:root_off + ent * 32] if ent else cluster_chain(2)
    for i in range(0, len(root), 32):
        e = root[i:i + 32]
        if e[0] == 0:
            break
        if e[0] in (0x0F, 0x05):
            continue
        name = e[0:11].decode("cp437", "replace")
        attr = e[11]
        if attr & 0x10:
            print("DIR ", name)
            continue
        clus = int.from_bytes(e[26:28], "little") | int.from_bytes(e[20:22], "little") << 16
        size = int.from_bytes(e[28:32], "little")
        print("FILE", name, "size", size, "cluster", clus)
        globals().setdefault("files", {})[name] = cluster_chain(clus)[:size]
    return files if "files" in globals() else {}


files = fat(vol)
import os
outdir = os.path.join(os.path.dirname(sys.argv[1]), "extracted")
os.makedirs(outdir, exist_ok=True)
for name, blob in files.items():
    p = os.path.join(outdir, name.strip().replace(" ", "_"))
    open(p, "wb").write(blob)
    print("wrote", p, len(blob))
