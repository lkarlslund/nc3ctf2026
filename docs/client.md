# The platform client

`bin/ctf` reads `.env` from the working directory, so run it from the repo root.
See [setup.md](setup.md) for getting the session cookie in place first.

| Command | Purpose |
| --- | --- |
| `bin/ctf whoami` | Confirm the session is still valid |
| `bin/ctf challenges` | Table of id, points, category, name, tags. `*` marks solved |
| `bin/ctf challenge <id>` | Full JSON: description, value, files, solves |
| `bin/ctf files [<id>]` | Download attachments to `challenges/<name>/raw/`. With no id, does every challenge |
| `bin/ctf hints <id>` | Hints for a challenge. No challenge in this CTF publishes any, and the endpoint answers 302 even with a valid session, so this row is aspirational |
| `bin/ctf instance <id> [create\|extend\|terminate]` | Flight-ops container. With no action it reports the current state and the assigned host and port. Instances expire, so `extend` before a long run |
| `bin/ctf submit <id> <flag>` | Post a flag |
| `bin/ctf scoreboard` | Current standings |
| `bin/ctf bloods` | Which challenges we took first, from the solve order of every challenge. Takes about 18 seconds, since it makes one call per challenge. See [bloods.md](bloods.md) |
| `bin/ctf api <path>` | Any other `/api/v1` GET |

## Things worth knowing

**Submissions need a CSRF token.** The `CSRF-Token` header is required and the token is not a
cookie here, so the client scrapes the `csrfNonce` value out of the home page HTML and sends it
on the POST.

**`bin/ctf files` with no id downloads everything.** That is what populated the 37 archives
under `challenges/*/raw/`, 30 of them in the repository's first commit. Bulk-fetching is
cheap, so a triage step before download is about deciding what to *work on*, not about saving
bandwidth.

**Instances expire about an hour after `create`.** Flight Ops allows six live ones, so a
seventh `create` answers `409 MaxChallengesError` until one is terminated. `extend` renews
before a long run, and challenges that share a deployment id are covered by one instance —
OP REDNOSE 2 shares its instance with 27, 29 and 30, so creating it covers all four.

**Submit only when asked.** A tool that recovers a flag should report it and leave the
submission to the user, rather than posting it on its own.

**The hints endpoint answers 302.** Even with a valid session, so `hints` returns nothing on
every challenge in this CTF. It is kept because another CTFd might publish hints.

**`bloods` is slow on purpose.** It walks all 51 challenges and fetches each one's solve order,
because CTFd has no endpoint that aggregates the ordering. Parallelising it would make it quick,
but 18 seconds is short enough that the serial version was left alone. The team id is resolved
once per run rather than per challenge; doing it inside the loop turned 18 seconds into 66.