# Receptionissen

- **ID:** 40
- **Category:** Kom godt i gang (static 30 points) (tag intro)
- **Type:** interactive service (phone menu)
- **Instance:** Flight Ops, `GET /api/flight_ops/<template>` for challenge 40
- **Flag:** `NC3{alle_opkald_bliver_optaget_til_intern_underholdning_vent_venligst}`

## Approach

The service is an IVR menu. Browse the branches by hand until one reveals extra
output; menu option 8, Databeskyttelsesafdelingen, prints the flag:

```
./bin/ctf instance 40 create          # fresh instance, they expire after ~1 h
./bin/talk <host> 1337 --ssl
> 8
🔐 Databeskyttelsesafdelingen ...
NC3{alle_opkald_bliver_optaget_til_intern_underholdning_vent_venligst}
```

## Notes

`bin/talk` (in `cmd/talk`) is the client worth using here: it sends one line at
a time and keeps draining the socket until the server goes quiet, and it strips
ANSI colour codes. Piping several lines into `ncat` loses the replies, because
`nc` closes stdin before the menu has finished answering.
