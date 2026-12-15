# First bloods

Seventeen of the 51 challenges were taken before any other team. This document is the bragging
list, and `reports/` is the data behind it.

## How to get the numbers

One command, no jq and no shell loop:

```sh
go build -o bin/ctf ./cmd/ctf
./bin/ctf bloods
```

It prints the first bloods with the timestamp and how many teams eventually solved each, then
every other challenge we took with our place on it. It takes about eighteen seconds, because it
makes one API call per challenge and CTFd has no endpoint that aggregates the ordering.

## Where the data comes from

CTFd does not put a first blood on the challenge record. `/api/v1/challenges` carries `solves`
and `solved_by_me` and nothing about order. `/api/v1/solves` does not exist in the v1 tree, and
`/api/v1/awards` is `@admins_only`, which is why both fail for a normal session.

The order lives on **`/api/v1/challenges/<id>/solves`**. It returns every solve oldest first, with
the team name, the account id and a UTC timestamp. **The first entry is the first blood.** That
ordering is also what gives each team its place on the challenge, which is how the second and
third places below were found.

Upstream asks for this to be aggregated: [CTFd issue 2493](https://github.com/CTFd/CTFd/issues/2493)
wants first, second and third blood in the scoreboard's `solves_mapper`, which means the count
would come from one call rather than 51. Until then the loop is the only way.

## The seventeen

Twelve are from the Kom godt i gang category, and ten of those were taken between 09:02Z and
09:07Z — three to seven minutes after the open, on challenges as many as 205 teams eventually
solved. That is a race won by being first through the door, and the small decayed value those
earned is exactly because everybody got there.

The five outside it are the ones that say something. They were taken hours into the event, on
challenges only 28 to 75 teams finished.

| # | Challenge | Category | Teams that solved it | We solved it at |
| --- | --- | --- | --- | --- |
| 13 | Ekstra Mange Lag: Intro | Kom godt i gang | 205 | 01 Dec 09:03Z |
| 36 | Pyntet julebrev | Kom godt i gang | 185 | 01 Dec 09:02Z |
| 14 | Ekstra Mange Lag: Godt Begyndt | Kom godt i gang | 184 | 01 Dec 09:03Z |
| 46 | Forsvundet julehilsen | Kom godt i gang | 160 | 01 Dec 09:03Z |
| 40 | Receptionissen | Kom godt i gang | 156 | 01 Dec 09:05Z |
| 47 | Certificeret artig | Kom godt i gang | 143 | 01 Dec 09:03Z |
| 38 | Et spadestik dybere | Kom godt i gang | 140 | 01 Dec 09:04Z |
| 37 | Fem gyldne ringe | Kom godt i gang | 136 | 01 Dec 09:02Z |
| 43 | Julemarked | Kom godt i gang | 134 | 01 Dec 09:03Z |
| 48 | Nisser på flyttefod | Kom godt i gang | 133 | 01 Dec 09:07Z |
| 42 | Den forbudte afdeling | Kom godt i gang | 126 | 01 Dec 09:05Z |
| 44 | Et tungt ansvar | Kom godt i gang | 113 | 01 Dec 09:05Z |
| 4 | Santa Claude 1: System-prompten | Boot2root | 75 | 01 Dec 10:19Z |
| 24 | Ønskeliste | Pwn | 51 | 01 Dec 09:19Z |
| 2 | Offensiv julelogistik 1: Eksamen | Boot2root | 40 | 01 Dec 09:27Z |
| 22 | Nissepost 2: Den glemte opdateringsfunktion | Reversing | 37 | 01 Dec 11:00Z |
| 23 | Nissepost 3: CISO-nissens fix | Reversing | 28 | 01 Dec 11:04Z |

**Nissepost 3 is the rarest solve we got**, at 28 teams, and we were first on it.

## Also worth noting

The ordering data shows two more podium finishes that are not first bloods:

| # | Challenge | Our place |
| --- | --- | --- |
| 41 | Digital Julepost | 2nd of 166 |
| 33 | OP REDNOSE 5: Rensdyr i fåreklæder | 3rd of 57 |
| 34 | OP REDNOSE 6: Nisser uden grænser | 3rd of 55 |
| 35 | OP REDNOSE 7: Rootolphs sidste kanetur | 3rd of 52 |

Check any of them against the data:

```sh
jq -r '[.data[].account_id] | index(38) + 1' reports/solve-order/41.json   # 2
```

And `./bin/ctf bloods` prints the rest: we were 4th on Julekanin, out of 196 teams, and 12th on
Start her, out of 249.

## The source of truth in the repo

`reports/` holds the raw API responses the tables above are read from, so the claims do not
depend on a live session:

| File | What it is |
| --- | --- |
| `reports/challenges.json` | `/api/v1/challenges`: every challenge with `id`, `name`, `category`, `value`, `solves`, `solved_by_me`, `tags`, `type` |
| `reports/scoreboard.json` | `/api/v1/scoreboard`: all 254 teams with position, score, bracket and members |
| `reports/solve-order/<id>.json` | `/api/v1/challenges/<id>/solves`, one file per challenge, 51 of them. Oldest solve first, so the first row is the first blood |

They are the verbatim `data` array of each response, not a reformatting of it. Two of them are
worth reading with care:

- **`value` is a snapshot, not a final.** CTFd decays a dynamic challenge as more teams solve it,
  so a value read later is smaller. `reports/challenges.json` was captured while the event was
  still running.
- **The `solves` field and the solve-order lists can disagree by a solve or two**, because the
  challenge list is cached and the solve order is not. When they did, the solve-order list was
  the fresher of the two. That is why the field total is 4,549 and not the 4,547 an earlier read
  produced.

## The counts, and which of them move

| | Stable? |
| --- | --- |
| 17 first bloods | **Stable.** A first blood cannot be taken away |
| 2nd on Digital Julepost, 3rd on three OP REDNOSE | **Stable**, same reason |
| 48 of 51 solved | **Stable.** We did not un-solve anything |
| Our score | **Moves.** It is the sum of dynamic values, so it falls as other teams solve |
| Our position | **Moves**, and with it the gap to the teams above |

The score was 4,754 when first read and 4,740 on the capture behind `reports/`, a 14-point decay
across two challenges we had already solved. [result.md](result.md) explains why 48 was the
stopping point and carries the standings as a reading rather than a constant.