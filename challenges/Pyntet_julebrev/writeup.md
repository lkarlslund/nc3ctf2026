# Pyntet julebrev

- **ID:** 36
- **Category:** Kom godt i gang (static 25 points) (tag crypto)
- **Type:** crypto
- **Files:** `raw/crypto_pyntet-julebrev.zip` → `work/crypto_pyntet-julebrev/besked.txt`, `symboltabel.txt`
- **Flag:** `NC3{risengrød_og_julealfabet}`

## Approach

"Pyntet" (decorated) is literal: the letters are replaced by pairs of Christmas
emoji. `symboltabel.txt` is a plain substitution key in `a = 🎄🎄` form, so the
cipher is a two-character codebook, not steganography in an image.

```
unzip -o raw/crypto_pyntet-julebrev.zip -d work
./bin/ornament work/crypto_pyntet-julebrev/besked.txt \
                     work/crypto_pyntet-julebrev/symboltabel.txt
# risengrød_og_julealfabet
```

The decoder reads `key = pair` lines into a map, then walks the ciphertext two
codepoints at a time, passing `_` through:

```go
// tools/go/ornament/main.go
for i := 0; i < len(body); {
    if body[i] == '_' { out = append(out, '_'); i++; continue }
    out = append(out, table[body[i:i+2]]); i += 2
}
```

## Notes

Splitting on codepoints matters: an emoji such as `⭐` is one rune but several
UTF-16 units, so slice by rune, not byte. Underscore is not encoded in the
table, so treat it as a literal separator.
