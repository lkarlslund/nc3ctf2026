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
