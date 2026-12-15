# The loop

Two of the steps are cheap gates that stop expensive work: triage before download, and the
flag already-held check before either. Everything after the instance is a spiral, not a
straight line — one challenge absorbs many passes, and the working record grows *during* the
solve rather than after it.

```mermaid
flowchart TD
    GET["1. Get the challenge list<br/>bin/ctf challenges"]
    TRIAGE{"2. Triage<br/>category, value, what the artifact is"}
    FILES["3. Download artifacts<br/>bin/ctf files &lt;id&gt;"]
    KNOWN{"Flag already in our notes?"}
    INST["4. Start an instance, if the challenge has one<br/>bin/ctf instance &lt;id&gt; create"]
    PROBE["5. Probe a hypothesis on the instance"]
    NOTE[("notes.md: append the pass,<br/>what was ruled out and why")]
    STUCK{"Solved, or the surface is exhausted?"}
    HOLD["Park it in In progress<br/>with the current blocker stated"]
    FLAG["6. Submit<br/>bin/ctf submit &lt;id&gt; &lt;flag&gt;"]
    WU["7. Write it up<br/>writeup.md: flag, route, decoys"]
    TRACK["challenges.md: move the row to Done,<br/>record the flag and the route"]

    GET --> TRIAGE
    TRIAGE -->|"cheap and static: do it now"| FILES
    TRIAGE -->|"needs an instance, or expensive"| WAIT["queue it,<br/>come back when a slot frees"]
    FILES --> KNOWN
    KNOWN -->|"yes: confirm, then submit"| FLAG
    KNOWN -->|no| INST
    INST --> PROBE
    PROBE --> NOTE
    NOTE --> STUCK
    STUCK -->|"next hypothesis"| PROBE
    STUCK -->|"flag found"| FLAG
    STUCK -->|"stuck and out of ideas"| HOLD
    HOLD -->|"a slot frees, or a new idea"| PROBE
    FLAG --> WU
    WU --> TRACK
    TRACK -->|"next challenge"| TRIAGE
```

## Why the shape is a spiral

The pass loop is the part a pipeline diagram hides. Trykkeri Del 1 ran seventeen numbered passes
between 2 and 6 December before it solved; Den gode gamle web server took 37 commits on 3 December
alone without solving. Each pass ruled something out and recorded it, which is what the next pass
stood on. That is why "park it in In progress" is a first-class outcome rather than a failure:
three challenges sit there with the blocker stated.

`notes.md` is not a step, it is a lane. It starts at the first probe and every pass on the
challenge appends to it. Only `writeup.md` waits for the solve. That is why the three In
progress challenges have a notes file and no writeup: `Den_gode_gamle_web_server` (6,362 lines
of notes), `Nissehemmeligt` (397) and `1_Lokkemad` (275). The writeup is the finished account;
the notes are the working record, and they are the reason a later pass does not repeat a dead
end that was already closed.

The tracker row moves in the same commit that carries the writeup, both after the solve, not at
submit time.

## Three details that are easy to get wrong

- **Triage before download.** `bin/ctf challenges` prints the category, the value and the tags,
  and the tags say what the artifact is: `pcap`, `stego`, `reversing`, `malware`, `web`. A
  static-point "Kom godt i gang" challenge is usually minutes; a dynamic 1000-nominal one with a
  25 MB image is hours. Sorting by that first is the whole strategy, because points decay per
  solve.
- **Check the flags we hold before solving.** The grep in [flags.md](flags.md) finds 68 strings
  in the notes. A flag found there is already accounted for, so re-deriving it is confirmation
  rather than progress.
- **Instances expire about an hour after `create`.** See [client.md](client.md).

## The writeup

The writeup is the last step and the one that outlives the solve. It records the flag, the
premise, the artifact, the route that worked, the decoys, and what mattered. Where the answer is
a call chain rather than a single finding, the working record carries a mermaid map of it; see
`challenges/Nissernes_Trykkeri_Del_1_Mester_koden/notes.md` for the example.