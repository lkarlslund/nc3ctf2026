# Digital Julepost

- **ID:** 41
- **Category:** Kom godt i gang (static 30 points) (tag web)
- **Type:** web (IDOR)
- **Instance:** Flight Ops, `GET /api/flight_ops/<template>` for challenge 41
- **Flag:** `NC3{den_der_læser_andres_ønsker_får_kun_bløde_pakker}`

## Approach

The site shows a wish list keyed by a numeric id and takes the logged-in user
from a cookie alone. Swapping in another user's cookie and enumerating the
`/onsker/<id>` endpoints is enough — no authenticated UI interaction is needed:

```
curl -sk --cookie 'session=eyJ1c2VyIjoiUGVsbGUifQ...' \
     https://<instance>/onsker/6
```

Id 6 is Liva's wish, and its text carries the flag.

## Notes

Two independent axes are worth probing separately: the cookie (who you are) and
the path id (whose wish). The server never checks that the two belong together,
which is the whole vulnerability. The cookie value is a base64 JSON blob
(`{"user":"Pelle"}`), so it can also be edited by hand instead of captured from
a login.
