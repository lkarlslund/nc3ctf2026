# The result

Where we finished, and the reasoning behind stopping at 48 rather than pressing on for 51.

## Standing

| | |
| --- | --- |
| Score | 4,754 points |
| Position | 20th of 254 teams, 18th of 165 in our bracket |
| Team | Crackerjacks, two members. Aurora 680, RampantTypewriterMonkey 4,074 |
| Solved | 48 of 51 challenges |
| Field | 4,547 solves across the 51 challenges, by 254 teams |

The 4,754 is the sum of the 48 solved challenges at their final CTFd values, which reproduces
the scoreboard exactly. Eleven teams sat above us on a plateau at 5,926, so the gap to the top
was 1,172 points.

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

## What a first-blood count would need

CTFd's public API does not expose first blood: the challenge record carries `solves` and
`solved_by_me` and nothing about who was first, and `/api/v1/solves` answers 404 while
`/api/v1/awards` redirects to login for a non-admin session. The event's own description says
first bloods are visible on the Discord server, which is where they live. So the honest number
for first bloods is on that server rather than in this repo, and no count is claimed here.

What the repo does record is the 48 solves, their flags, their original point values, and for
each one the route that worked. That is in [challenges.md](../challenges.md).