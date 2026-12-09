# Start her

- **ID:** 9
- **Category:** Kom godt i gang (static 10 points) (tag intro)
- **Type:** intro
- **Flag:** `NC3{nu_d3t_jul_0g_træet_tænd3s_på_ny}`

## Approach

The challenge description contains the flag verbatim at the end of the welcome
text ("Her er dit første flag:"). No files, no instance.

```
./bin/ctf challenge 9
./bin/ctf submit 9 'NC3{nu_d3t_jul_0g_træet_tænd3s_på_ny}'
```

## Notes

`./bin/ctf challenge <id>` prints the description with HTML stripped, which is
the fastest way to read every task text. Submission goes to
`POST /api/v1/challenges/attempt` with the `CSRF-Token` header taken from the
inline `csrfNonce` on `/`.
