# Et tungt ansvar

- **ID:** 44
- **Category:** Kom godt i gang (static 50 points) (tag pwn)
- **Type:** pwn (C, integer truncation)
- **Files:** `raw/pwn_et-tungt-ansvar.zip` → `work/pwn_et-tungt-ansvar/slaedevaegt.c`, `slaedevaegt`, `flag.txt` (local sample)
- **Instance:** Flight Ops, `GET /api/flight_ops/<template>` for challenge 44
- **Flag:** `NC3{rudolf_sparede_fagforeningen_væk}`

## Approach

Two checks must hold at once: the sled must look light (`weight > 1000` fails)
while the package count still reaches the delivery target of 10000. Each package
weighs 5 kg, so the count is far above the limit, unless the weight is computed
narrower than the input:

```c
uint16_t weight = (uint16_t)(boxes * PACKAGE_WEIGHT);
```

`boxes` is an `unsigned long` validated to `1..65535`, but the weight is
truncated to 16 bits. Pick a count whose product wraps past a multiple of 65536
and lands small. With `boxes = 13108`:

```
13108 * 5 = 65540  ->  65540 mod 65536 = 4 kg   (4 <= 1000, 13108 >= 10000)
```

```
./bin/ctf instance 44 create
./bin/talk <host> 1337 --ssl
> 13108
🟢 LAST GODKENDT - 13108 pakker
NC3{rudolf_sparede_fagforeningen_væk}
```

## Notes

Solve it as an arithmetic problem before touching the instance: find `b` with
`5b ≡ w (mod 65536)` and `w ≤ 1000`, `b ≥ 10000`. `13108 = 65536/5` rounded is
the smallest such count, and the sample binary confirms it locally. Any `b` of
the form `13108 + k*65536/gcd(5,65536)` within range works equally.
