# Flags we already have

Before starting on a challenge, search the writeups we have already written for `NC3{...}` strings.
A flag found this way is already accounted for, so it does not need to be tried again, and a second
solution path that produces the same string is confirmation rather than progress.

```sh
grep -rhoE 'NC3\{[^}]*\}' challenges --include='*.md' | sort -u    # every NC3 string in the notes
grep -rlE  'NC3\{[^}]*\}' challenges --include='*.md'              # which writeup holds it
```

That grep returns 68 distinct strings and we hold 45 flags, because the notes also record
rejected guesses and probe sentinels. `NC3{LITERAL-TEST}` and `NC3{LOCAL-GATE-OK}` are sentinels
the security-scanner notes use to prove a code path ran. The Kagekrummer notes hold about fifteen
`.../kulvej 13/gorm grumkær` workplace guesses, of which one is the answer. Read the count as "strings
present in the notes", not "flags earned".

## The one flag that can be confused

The writeup and notes files stay the source of truth and hold one flag each, apart from
`Santa_Claude_2_Prosit`, which holds the line below because it shares an instance; the table
only lists flags that can be confused with a flag from another challenge.

| Flag | Challenge |
| --- | --- |
| `NC3{3n_stille_updat3_sladr3r_0m_adm1n_t0k3n}` | 4 Santa Claude 1: System-prompten. It is the secret system prompt that `/admin` renders from `flag.txt` on the Santa Claude instance, and challenge 2 shares the instance, where `webapp` can read `/app/flag.txt` — the same string. Challenge 5's flag is different and comes from `/root/flag.txt` |

## Flags the tracker does not hold

Three Done rows carry no flag and say why instead: challenge 10 (Discord — the flag was pinned
in the server rather than submitted), 17 (PostNordpolen 1: Hentekoder), and 51 and 57. Check
[challenges.md](../challenges.md) before concluding a flag is missing.