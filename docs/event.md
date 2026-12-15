# The event and the platform

What NC3CTF 2026 was, who we played as, and what the platform turned out to be.

## Event

| Item | Value |
| --- | --- |
| Runs | 1 December 2026, 10:00 to 15 December 2026, 10:00 (Europe/Copenhagen) |
| Format | Team based, no team size limit |
| Flag format | `NC3{.*}`, for example `NC3{Dette_er_bare_et_eksempel_på_et_flag!}` |
| Scoring | Dynamic. A challenge drops in value as more teams solve it, and everyone who solved it keeps equal points for it. Beginner challenges have static points |
| Tie-break | Time |
| Support | Ticket in the 🎟️ opret-ticket channel on the CTF Discord, via `https://nc3ctf.dk/discordauth` while logged in |

Participation rules that affect how we play: no sharing flags or hints, one profile and one
team per player, do not ask for hints, no attacks on CTF infrastructure, no NSFW or offensive
content including avatars and nicknames. AI use is allowed, though the organizers say they
prefer lighter LLM use for the sake of fun, learning, and teamwork.

Because points decay per solve, the first hour matters: a challenge solved at 10:00 is worth
more than the same one solved on day 10. Grab the cheap wins first.

That decay is why the tracker's Pts column shows each challenge's *original* value rather than
its current one. CTFd would make the same row read differently every day. A dynamic challenge
is marked `1000 nominal`, which is its `initial` field.

## Our account

User 84, `RampantTypewriterMonkey`, on team 38 `Crackerjacks`, bracket 2. The captain is
user 69, `Aurora`, and the team has two members. `.env` holds the session cookie and
these ids; it is gitignored, so fill it in from `bin/ctf whoami` on a new machine.

## Platform fingerprint

CTFd in team mode with Scoreboard Brackets, so CTFd 3.7.0 or newer. Evidence is the
`window.CTFd` global, the `/api/v1/*` API, the `Powered by CTFd` footer, and the theme path
`/themes/xmas-ctf/`. The theme is bespoke, described in its own header as "Christmas
hacker-terminal effects for CTFd. No dependencies.", with theme settings for snow, lights,
rain, scanlines, tree, and countdown. Served behind Cloudflare.

The `T-minus ... to 24/12` text in the footer is the theme's Christmas countdown, not the
end of the event.

## Result

51 challenges, 48 solved, 3 left open: Den gode gamle web server (Pwn), Nissehemmeligt
(Reversing) and OP OMSTILLING 1: Lokkemad. [challenges.md](../challenges.md) is the live
tracker and carries each row's flag.