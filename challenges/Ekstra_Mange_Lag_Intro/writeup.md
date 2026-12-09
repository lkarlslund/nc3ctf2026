# Ekstra Mange Lag: Intro

- **ID:** 13
- **Category:** Kom godt i gang (static 20 points) (tag forensics)
- **Type:** forensics (email)
- **Files:** `raw/forensics_ekstra-mange-lag-intro.zip` → `work/forensics_ekstra-mange-lag-intro/brev1.eml`
- **Flag:** `NC3{g3M_1Kk3_h3mMe7i6hEd3R_1_Kl4r_7eks7}`

## Approach

The `.eml` has several layers (headers, plain-text part, HTML part). The flag
sits in the **Subject** header, not in the body, so the usual "dump the body"
approach misses it:

```
unzip -o raw/forensics_ekstra-mange-lag-intro.zip -d work
grep -a -m1 '^Subject' work/forensics_ekstra-mange-lag-intro/brev1.eml
```

## Notes

When an e-mail challenge is named after layers, look at each encoding layer
separately: headers, `multipart` boundaries, transfer encodings, then the
rendered text. This one is the first of a pair; the sibling challenge
"Godt Begyndt" (id 14) uses the HTML part instead.
