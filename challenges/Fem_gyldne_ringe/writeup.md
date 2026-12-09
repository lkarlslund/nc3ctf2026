# Fem gyldne ringe

- **ID:** 37
- **Category:** Kom godt i gang (static 40 points) (tag crypto)
- **Type:** crypto (affine cipher)
- **Files:** `raw/crypto_fem-gyldne-ringe.zip` → `work/crypto_fem-gyldne-ringe/flag.txt`, `krypteret.txt`, `encrypt.py`
- **Flag:** `NC3{kanelduftende_kongruenser}`

## Approach

`encrypt.py` gives the affine map directly, and the title ("five golden rings")
is the hint for `a = 5`:

```python
def encrypt(letter):
    value = ord(letter) - ord("a")
    return chr(ord("a") + (5 * value + 8) % 26)
```

Decryption needs the modular inverse of 5 mod 26, which is 21:

```
v = 21 * (c - 8) mod 26
./bin/affine work/crypto_fem-gyldne-ringe/krypteret.txt   # kanelduftende_kongruenser
```

`krypteret.txt` in the zip already contains the wrapped sample
(`NC3{givclxehzcvxc_gavmpecvucp}`), which decodes to the same shape and confirms
the parameters before touching the real instance.

## Notes

An affine cipher only needs `a` coprime with 26. The five rings are the multiplier,
the eight maids are the shift, so `c = 5v + 8`. Check with the sample first: it
removes any doubt about which key the instance uses.
