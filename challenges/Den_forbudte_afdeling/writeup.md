# Den forbudte afdeling

- **ID:** 42
- **Category:** Kom godt i gang (static 40 points) (tag web)
- **Type:** web (path traversal)
- **Instance:** Flight Ops, `GET /api/flight_ops/<template>` for challenge 42
- **Flag:** `NC3{endnu_en_nissehue_til_samlingen}`

## Approach

The only endpoint worth probing is a file downloader whose `fil` parameter is
passed straight into a path under a documents folder. Dot-dot segments escape
it, and the flag sits next to the served tree:

```
./bin/ctf instance 42 create
curl -sk 'https://<instance>/hent?fil=../flag.txt'
```

## Notes

The parameter accepts relative paths without normalising them, so one `../`
reaches the application root. Confirm the traversal works on a known file first
(a listed document), then walk up until `flag.txt` resolves. The answer is the
plain file body, no decoding step.
