# OP OMSTILLING 1: Lokkemad — notes

CTFd id 53, category OP OMSTILLING, dynamic ~633 pts. The first of the
BjældeID/smishing series. No files; a web instance.

## Premise

A contact-scam group has plagued Nordpolen for months. They lure victims to
their page with smishing, the victims type their details, then a scammer calls
as the victim's bank and uses the stolen details to sound credible. Finally the
victim is lured to a fake BjældeID page where the group steals the login token
and reaches the bank.

The task: "Min julepakke manglede åbenbart en lille restbetaling, før kanen
kunne køre videre, så jeg fulgte naturligvis linket og udfyldte mine
oplysninger." — a missing rest payment on a Christmas package; the narrator
followed the link and filled in their details. **Undersøg angrebskæden** —
investigate the attack chain and see whether there are relevant traces.

## Instance

`./bin/ctf instance 53 create` → Flask app, *Julelevering · restbeløb*.
The landing page is a payment form with seven fields, each with a placeholder
and an HTML pattern:

| field | placeholder | pattern |
| --- | --- | --- |
| reference | SAG-2412-018 | `SAG-2412-[0-9]{3}` |
| navn | Karla Kogle | — |
| telefon | +4500000421 | `\+450000[0-9]{4}` |
| cnr | CNR-2412-0421 | `CNR-[0-9]{4}-[0-9]{4}` |
| kortnummer | NISSE-2412-0042 | `NISSE-[0-9]{4}-[0-9]{4}` |
| udløb | 12/29 | `(0[1-9]|1[0-2])/[0-9]{2}` |
| kontrolcifre | 123 | `[0-9]{3}` |

POST to `/` returns 405 — the form is handled entirely client-side by
`levering.js`.

## The client-side chain (levering.js)

- `botToken = "9283249646:AAGpU_1g1XOUtTxBoMXfY9Vm7bkVZGdYJOc"`
- `sourceChatId = "-1005753301832"`
- On submit, it builds a lead string:
  `LEAD WEB | Sag: … | Navn: … | Telefon: … | CNR: … | Nissekort: … | Udløb: … | Kontrolcifre: … | Beløb: 12,24 kr.`
  and POSTs it to `https://api.telegram.org/bot<token>/sendMessage` with
  `chat_id=sourceChatId`.

So the "attack chain" is: smishing form → Telegram bot → a supergroup where
the scammers read the leads.

## The Telegram bot

`getMe` → bot **Nisserapser** (`@nisserapser_bot`), id 9283249646.
`getChat(-1005753301832)` → **403 Forbidden: bot is not a member of the
supergroup chat** — the bot cannot post to the target supergroup, but it CAN
read its own updates.

`getUpdates` shows only three updates:
- `LEAD WEB` (from user 8764617354, "j") — a lead message, but truncated to
  just the header, no fields.
- `Challenge broken??` (from Christian) — a complaint, not data.
- one empty update.

The lead messages in the update stream are truncated; the full lead text is
not visible through `getUpdates`. The bot is not a member of the supergroup,
so `getChat` on the target fails.

## Open leads

- A: the flag may be in the FULL lead text, which `getUpdates` truncates. Try
  `getUpdates` with a higher offset, or read the message via the supergroup
  once the bot is added.
- B: the placeholders give Karla Kogle's real data (SAG-2412-018, CNR-2412-0421,
  +4500000421, NISSE-2412-0042). These match challenge 54's CNR register card.
  The flag may be derivable from the same register.
- C: the "relevant traces" may be the stolen login token — the series' thread
  is that the group steals the BjældeID login token (challenge 55's bank
  session). Cross-reference with 54/55.
- D: maybe the flag is the bot's own response, or a message the scammers post
  in the supergroup that we can read via `getUpdates` if we scroll far enough.

## Status

Instance created 2026-12-05 18:29Z, 1 h TTL. Landing page and levering.js
captured. Telegram bot probed; the full lead text is the next thing to chase.

## Second pass — the Telegram chain, fully read (2026-12-06)

Fresh instance. Only two routes exist: `/` and `/levering.js`. Everything else
is 404, so the whole challenge is the form plus the bot.

### The bot now answers for the supergroup

`getChat(-1005753301832)` returns **200** this time (it 403'd on the earlier
instance):

```json
{"id": -1005753301832, "title": "NisseConnect Leads", "type": "supergroup",
 "has_visible_history": true, "join_to_send_messages": true, ...}
```

And `getMe` reports `"can_read_all_group_messages": true`, so the bot does read
the group. `sendMessage` to it fails with `not enough rights to send text
messages to the chat`, and `can_join_groups` is false — the bot can read but
never post.

### The full lead is now visible

`getUpdates` returns five updates, and one of them is the complete lead:

```
LEAD WEB | Sag: SAG-2412-018 | Navn: Karla Kogle | Telefon: +4500000421 |
CNR: CNR-2412-0421 | Nissekort: NISSE-2412-0042 | Udløb: 12/29 |
Kontrolcifre: 123 | Beløb: 12,24 kr.
```

The earlier instance showed only the `LEAD WEB` header. The values are Karla
Kogle's real data, and they match challenge 54's CNR register card exactly
(`CNR-2412-0421`, `+4500000421`).

### What is still missing

The scammers' own posts inside `NisseConnect Leads` never appear in the update
queue: Telegram only queues group messages when the bot is mentioned or replies,
and the bot cannot post. All five updates are private chats (`Test`, `/start`,
`Hey`, and the lead). There is no `getHistory` on the Bot API, so the group's
history is unreachable through this token.

So the flag is not in the group. The remaining candidates are the form itself
(its placeholders and patterns) and the lead's field values, which point at the
same register that challenge 54 used.

## Third pass — where the flag is not (2026-12-06)

### The register does not carry it

Challenge 54's instance is the Det Centrale Nisseregister. Querying it for the
lead's owner returns Karla's card, and the `kontrolreference` is challenge 54's
flag, not a new one:

```json
{"antal": 1, "data": [{
  "adresse_ajourfoert": "2026-11-18",
  "cnr": "CNR-2412-0421",
  "folkeregisteradresse": "Kanelstien 24, 2100 Nordpolen",
  "kontrolreference": "NC3{hov_glemte_du_ikke_at_vise_billet?}",
  "navn": "Karla Kogle",
  "status": "aktiv",
  "telefon": "+4500000421"}]}
```

The register has four endpoints (`/api/v1/personer`, `/api/v1/personer/{cnr}`,
`/api/v1/adresser/{cnr}`, `/api/v1/kontaktkontrol/opslag`), all person-keyed.
None accepts the lead's `NISSE-2412-0042` or `SAG-2412-018`, so neither of those
values reaches the register.

### The form is client-side only

`POST /` returns 405 — the form's `action="/"` is never used, because
`levering.js` calls `event.preventDefault()` and posts to Telegram instead. So
the server holds no lead data at all.

### The bot is a one-way pipe

- `getMyCommands` returns `[]` and `getChatMenuButton` is `{"type":"commands"}`.
- The bot can send to private chats (messages 867-873 went out) but replies to
  nothing: sending `/flag`, `/help`, `/lead`, `/leads`, `/sag`, `/nc3` produced
  no update, and the queue still holds exactly the same five updates.
- `getUpdates` never surfaces the supergroup's own messages, because Telegram
  queues group messages only on a mention or a reply, and `can_join_groups` is
  false.

So the chain's last hop — what the scammers say in `NisseConnect Leads` — is
unreachable with this token.

### Conclusion so far

The flag is not in the register, not in the form's server side, and not in the
group's history. What remains is the lead itself and the possibility that the
flag is meant to be read off the chain's *inputs*: the seven form fields, whose
placeholders and patterns are the only server-rendered content.

## Fourth pass — the bot side is fully closed (2026-12-07)

Fresh instance `op-omstilling-1-lokkemad-98594bb83a9cfae8-ctf`, up at 09:57Z.
The point of this pass was to stop guessing about the Telegram side and
measure every method that could reach the group.

### The server has exactly two routes

`/` (1,677 bytes) and `/levering.js` (1,426 bytes). Everything else 404s.
`OPTIONS /` says `allow: OPTIONS, GET, HEAD`, so `POST`, `PUT`, `DELETE`,
`PATCH` and `TRACE` all return 405 on `/`. Twenty-four query strings
(`flag=1`, `debug=1`, `sag=…`, `cnr=…`, `json=1`, …) all return the same
1,677 bytes. The only headers are `server`, `date`, `content-type`,
`content-length` and the three flight-ops ones (`x-deployment-id`,
`x-team-id`, `x-terminal-id`). The server holds no data and renders no flag.

### The bot is a member with no write rights

`getChatMember(chat=-1005753301832, user=9283249646)` returns
`"status": "member"` — the bot **is** in `NisseConnect Leads`, which corrects
the earlier note that read `getChat`'s 403 as "not a member". `getChat`
succeeds and reports `has_visible_history: true`, 3 members, and every
permission false: `can_send_messages`, `can_send_media_messages`,
`can_send_polls`, `can_pin_messages`, `can_invite_users`, all of them.

Every write method is refused, and each with its own message:

| call | result |
| --- | --- |
| `sendMessage` | `not enough rights to send text messages to the chat` |
| `sendPoll` | `not enough rights to send polls to the chat` |
| `sendDice` | `not enough rights to send dice to the chat` |
| `sendChatAction` | `CHAT_WRITE_FORBIDDEN` |
| `pinChatMessage` | `not enough rights to manage pinned messages` |
| `deleteMessage` | `message can't be deleted` |
| `forwardMessage` | `the message can't be forwarded` |

So the group's history is not merely unmentioned — the bot cannot write a
single byte into it, and no Bot API method reads a supergroup's past
messages. `getUpdates` with `offset=0` returns zero updates, so nothing old
is retained either.

### The update queue only ever holds my own probes

Six updates were pending at the start, all from user 1071733721 ("Lucas"):
`/help`, `/nc3`, `/sag`, `/leads`, `/lead`, `/nc3` — the probes an earlier
pass sent. Acknowledging them with `offset=460493686` empties the queue, and
`getWebhookInfo` confirms `url: ""` with `pending_update_count: 0`. Sending a
lead to the private chat succeeds (message 1055) but produces no update, so
the bot does not even echo its own sends. `getMyCommands` is `[]`,
`getMyDescription` and `getMyShortDescription` are both empty strings.

The full lead the second pass saw therefore came from a lead a human posted
into the group, not from anything the bot can retrieve on demand.

### The register's flag is not this challenge's

Submitting challenge 54's `NC3{hov_glemte_du_ikke_at_vise_billet?}` to 53
returns `incorrect`. The CNR register belongs to 54 alone.

### What is left

The handout is a form, a script and a bot token. The server renders nothing
but the form, the bot can read the group but never write to it, and no Bot
API method returns a supergroup's history. Four teams have solved it with no
hints published, so the flag must be derivable from the seven field values
and the `12,24 kr.` rest payment — none of which hashes to anything yet
tested. The next angle is the field patterns themselves as the payload: the
placeholders are Karla's real data, and `0421` appears as both the CNR tail
and the phone tail while the Nissekort tail is `0042`.

## Fifth pass — the CTFd session and the live values (2026-12-09)

Two things changed since the fourth pass.

**The CTFd API session expired, and `.env` was refreshed the same day.** The
1 December `CTF_SESSION` had gone stale: `/api/v1/challenges` and the
submissions and hints endpoints returned a 302 to `/login`, while
`/api/v1/users/84` and `/api/v1/scoreboard` still answered. A fresh session
value was written into `.env` on 2026-12-09, and `bin/ctf challenges`,
`bin/ctf instance` and the challenge list all work again. The values below
were read through a `fetch` in the logged-in browser tab before that, because
the browser's own cookie is `httpOnly` and cannot be copied out.

**Challenge 53 is now worth 186, down from 290.** The team sits at 48 of 51
solves; the three open are 26 (Pwn, 752), 52 (Reversing, 484) and 53 (this
one, 186). The user 84 solve list holds 39 challenges and the team 48, the
difference being the eleven the captain solved.

Nothing on the Telegram side moved: the bot is still `nisserapser_bot`, the
group is still `NisseConnect Leads` with every permission false, and the
update queue is empty. The conclusion of the fourth pass stands — the flag is
not retrievable from the instance or the bot, and has to be derived.
