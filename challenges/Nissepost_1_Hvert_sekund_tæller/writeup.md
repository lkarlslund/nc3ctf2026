# Nissepost 1: Hvert sekund tæller (Reversing, 1000)

## Flag

`NC3{nissernes_noegler_spirer_i_sekunder}`

## Artifacts

`rev_nissepost-1-hvert-sekund-taeller.zip` holds `julepost.pcap` (64 packets, loopback,
two ports) and `nissepost`, a stripped PIE client using OpenSSL 3 and zlib.

## How the client works

`objdump` of `main` (the whole `.text` is under 700 lines, so no decompiler was needed):

- Usage is `nissepost HOST PORT JSON`, message at most 16000 bytes.
- It calls `time(0)` and fills 48 bytes with a plain xorshift32 PRNG, one byte per step:

  ```
  x ^= x << 13
  x ^= x >> 17
  x ^= x << 5
  out[i] = byte(x)
  ```

  The first 32 bytes are the AES-256-CBC key, the next 16 are the IV.
- The JSON goes through `compress2` at level 9, then `EVP_EncryptUpdate`/`Final` with
  `EVP_aes_256_cbc`, then `EVP_EncodeBlock` (base64) into the request body.
- The same 48 bytes are encrypted with `EVP_PKEY_encrypt` using RSA-OAEP, with both
  `EVP_PKEY_CTX_set_rsa_oaep_md` and `set_rsa_mgf1_md` set to SHA-256, and sent as the
  `X-Session-Key` header. The embedded 2048-bit public key is a `-----BEGIN PUBLIC KEY-----`
  blob in `.rodata`.
- The reply is checked for `HTTP/1.1 200 `, base64-decoded with `EVP_DecodeBlock`,
  AES-256-CBC decrypted with the **same** key and IV, then `uncompress`ed and printed.

So the RSA layer never has to be broken: the whole session depends on one `time(0)` value,
which the capture already records. "Hvert sekund tæller" is the hint.

## Solve

`challenges/Nissepost_1_Hvert_sekund_tæller/tools/go/nissepost` parses the pcap (Ethernet, IPv4, TCP), groups each connection by its
unordered port pair since both ends are loopback, splits request and response by the
`POST ` and `HTTP/` prefix, and for the capture second plus or minus a few seconds
regenerates the 48 PRNG bytes, decrypts and inflates both directions.

All four exchanges decode, and the third one is the emergency code:

```
request:  {"op": "read", "document": "juleaften/beredskab"}
response: {"document": "juleaften/beredskab",
           "emergency_code": "NC3{nissernes_noegler_spirer_i_sekunder}",
           "note": "Kun til overnissen. Maa ikke skrives paa gavepapiret!"}
```

The other exchanges carry `status`, `delivery` and `logout` operations.

## Notes

- Two bugs cost a first empty run: the Ethernet header is 14 bytes, so TCP offsets are
  `14 + IHL`, and ports and the ethertype are big-endian while the pcap record headers are
  little-endian.
- Reuse: `bin/nissepost -pcap <file>` also takes `-window` and an explicit `-seed`.
