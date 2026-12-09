# OP REDNOSE 3: Kagekrummer — writeup

| | |
| --- | --- |
| CTF | NC3CTF 2026 |
| CTFd id | 29 |
| Category | OP REDNOSE / OSINT (tag easy,osint) |
| Difficulty | easy |
| Points | 198 (dynamic) |
| Flag | `NC3{gremtek mørkeforsyning/kulvej 13/gorm grumkær}` |

## Story

Rootolph's leader has a weakness for klejner. We need his workplace, home address and full
name. The challenge gives us one place to start looking for his handle — the Santa fork
from [OP REDNOSE 2](../OP_REDNOSE_2_Paa_den_groenne_gren/writeup.md).

## The commit that gives away the handle

Read the author field of the commit that added the prebuilt binary. From a clone of
[R00T0LPH/santa](https://github.com/R00T0LPH/santa), run

```sh
git show -s --format='%an <%ae> %s' 2e6e8b98
# Rootolph <kaptajnklejne@coldmail.nc3> Add prebuilt binary
```

The part before the `@` gives us `kaptajnklejne`. That handle leads to a Linktree with one
link, which gives us his Reddit username, `KaptajnKlejne98`. [Linktree](https://linktr.ee/KaptajnKlejne) · [Reddit profile](https://www.reddit.com/user/KaptajnKlejne98/)

## Three Reddit posts, three breadcrumbs

- **Home address.** In *De er bindegale*, the homeowners' association on **Kulvej** is
  holding a Christmas lights competition. The captain announces that **number 13** will
  sit it out, even with a basket of klejner as the prize. That gives us **Kulvej 13**.
- **Full name.** In *Opdatering af personlig hjemmeside*, he forgets his homepage URL but
  remembers something about “nye byer” and “neo”, and says he added relevant tags. Search
  Neocities for the tag `klejner` to find `klejnekaptajnen`. In the 27 November diary entry
  he asks his mother to call him **Gorm**. On 18 November he complains that the nameplate
  fell off his mailbox and that people struggle to spell **Grumkær**. [Captain's diary](https://klejnekaptajnen.neocities.org/#dagbog)
- **Workplace.** In *December på Reddit er ikke til at holde ud*, he complains about
  Christmas posts and says they make him appreciate **Hacker News**. Look up
  `KaptajnKlejne` there, with that capitalization and without Reddit's `98` suffix.
  His bio opens with “Professionel lyseslukker hos GremTek Mørkeforsyning”. The job title
  matches his homepage, and the same bio mentions both klejner and Neocities.
  [Hacker News profile](https://news.ycombinator.com/user?id=KaptajnKlejne) · [Profile JSON](https://hacker-news.firebaseio.com/v0/user/KaptajnKlejne.json)

## Flag

Put the workplace, street address and name in that order, lowercase, preserving spaces and
Danish characters. CTFd accepted the result.

```text
NC3{gremtek mørkeforsyning/kulvej 13/gorm grumkær}
```
