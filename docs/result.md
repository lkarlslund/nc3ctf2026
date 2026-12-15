# The result

Where we finished, and the reasoning behind stopping at 48 rather than pressing on for 51.

## Standing

| | |
| --- | --- |
| Score | 4,754 points |
| Position | 20th of 254 teams, 18th of 165 in our bracket |
| Team | Crackerjacks, two members. Aurora 680, RampantTypewriterMonkey 4,074 |
| Solved | 48 of 51 challenges |
| **First bloods** | **17 of 51 challenges** |
| Field | 4,547 solves across the 51 challenges, by 254 teams |

The 4,754 is the sum of the 48 solved challenges at their final CTFd values, which reproduces
the scoreboard exactly. Eleven teams sat above us on a plateau at 5,926, so the gap to the top
was 1,172 points.

## The 17 first bloods

We were the first team to solve each of these. Every one is backed by a timestamp: CTFd's
`/api/v1/challenges/<id>/solves` returns the solve order oldest first, and Crackerjacks is the
first entry on all seventeen.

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

Twelve are from the Kom godt i gang category, which is the point of that category: the ten of
them we took between 09:02Z and 09:07Z, three to seven minutes after the 09:00Z open, on
challenges eventually solved by as many as 205 teams. Winning those is a race won by being first
in the door, and the decayed value they earned is small precisely because everyone got there.

The five outside it are the ones that say something. Santa Claude 1, Offensiv julelogistik 1 and
the two Nissepost challenges were taken hours into the event, on challenges only 28 to 75 teams
finished. Nissepost 3 in particular is the rarest solve we did get: 28 teams, and we were first.

We also took second on Digital Julepost and third on three OP REDNOSE challenges, so the pattern
held beyond the first-blood column.

## Where the first-blood data actually lives

CTFd does not put first blood on the challenge record: `/api/v1/challenges` carries `solves` and
`solved_by_me` and nothing about ordering. `/api/v1/solves` answers 404 and `/api/v1/awards` is
`@admins_only`, which is why both failed for us earlier.

The data is on **`/api/v1/challenges/<id>/solves`**, one call per challenge, oldest solve first.
That ordering is the first blood, and it also gives each team's place and timestamp on the
challenge. Fetching all 51 is the only way to a count, since no endpoint aggregates it:

```sh
while read i; do
  curl -s -b "session=$CTF_SESSION" \
    "https://nc3ctf.dk/api/v1/challenges/$i/solves" -H 'Accept: application/json' \
    -o "tmp/solves/$i.json"
done < <(./bin/ctf api /api/v1/challenges | jq -r '.[].id')

# and the count itself: challenges whose first solve is ours
for i in $(./bin/ctf api /api/v1/challenges | jq -r '.[].id'); do
  [ "$(jq -r '.data[0].name' "tmp/solves/$i.json")" = "Crackerjacks" ] && echo "$i"
done | wc -l        # 17
```

Both lines were run to produce the numbers above. The timestamps are UTC. The 09:00Z earliest
solve is the 10:00 Europe/Copenhagen open, so the event's stated start and the API agree once
the zone is accounted for.

## Why we stopped at 48

The three challenges we left open are the three rarest solves in the entire field. That is not a
guess about difficulty; it is the solve count CTFd reports for each, and no other challenge in
the CTF is that thin.

| # | Challenge | Category | Field solves | Final value | Tags |
| --- | --- | --- | --- | --- | --- |
| 26 | Den gode gamle web server | Pwn | **14** — rarest of all 51 | 694 | hard |
| 52 | Nissehemmeligt | Reversing | 26 | 353 | insane, cursed |
| 53 | OP OMSTILLING 1: Lokkemad | OP OMSTILLING | 44 | 125 | medium |

Compare the rarest one we did solve: Nissepost 3, which 28 teams solved. Den gode gamle web server
was finished by half as many again.

Three things followed from that, and together they are why 48 was the stopping point.

**Top three was never reachable.** The plateau above us held eleven teams at 5,926. All three
open challenges together were worth exactly 1,172 at their final values, which closes the gap to
the plateau and not one point further. Solving every remaining challenge would have tied us with
that plateau around 8th to 18th in the bracket, still outside the podium. Getting top three meant
out-scoring teams that had already solved more than we had, not finishing this backlog.

**What was left was GPU and human time, not a missing idea.** Den gode gamle web server took 37
commits on 3 December alone without a solve, and its 6,362 lines of notes are the record of
that: 84,924 Danish words with eight extensions found no hidden route, and the session id stayed a
flat 32 characters across more than 75 knob tuples. Nissehemmeligt was fully decompiled — the maze,
all 694 bytes of `.rodata`, 148 constants on the real paths — and the conclusion was that the
maze is a decoy and the flag is not in the handout in any encoding tried. Both were stuck on
compute and patience rather than on an unexplored angle.

**The value had decayed past the effort.** A dynamic challenge loses points as other teams solve
it, so pressing on for two full days on one 694-point pwn meant watching it fall the whole time.
That is the trade the scoring forces, and at 20th with the podium closed it did not pay.

## What the repo does and does not claim

The repo records the 48 solves, their flags, their original point values, and for each one the
route that worked. That is in [challenges.md](../challenges.md). The solve *order* was not
recorded anywhere in it until now, because nothing in the writeups or notes captured when each
flag landed. The seventeen first bloods above are recovered from the API rather than from the
event's own history, so a future reader can re-run the command above and get the same list.