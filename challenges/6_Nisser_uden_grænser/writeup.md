# OP REDNOSE 6: Nisser uden grænser — writeup

| | |
| --- | --- |
| CTF | NC3CTF 2026 |
| CTFd id | 34 |
| Category | OP REDNOSE — OSINT / Forensics (tag medium,forensics) |
| Difficulty | medium |
| Points | 1000 (dynamic) |
| Flag | `NC3{we_see_you_when_youre_chatting_we_know_when_youre_awake}` |

The flag is a "we see you when you're chatting" line, which is what the artifact is: an
archived group chat. Challenge 34 shares its Flight Ops instance with 35.

## Instance

```sh
./bin/ctf instance 34 create
# https://op-rednose-6-nisser-uden-graense-<hash>-ctf.challs.challenges-nc3ctf.dk
```

It boots slowly: every route answers `503` with the "CTF challenge is loading" page for the
first seconds, then the real app appears.

## Artifact: `chat-server.img`

A 25 MB ext4 image, volume name `ROOTOLPH_CHAT`, hostname `rootolph-chat`. Only six files
survive on the partition, and the one that matters is the Openfire embedded database:

```
opt/openfire/embedded-db/openfire.script     # schema plus rows, HSQLDB 2.7.4 text log
opt/openfire/embedded-db/openfire.data       # cached rows, including message bodies
opt/openfire/embedded-db/openfire.properties
etc/hostname
```

Extract without root:

```sh
7z x -y -otmp/chat6 chat-server.img
```

(`debugfs -R 'ls -lR /'` also works; note that `-R` belongs to `debugfs`, not inside its own
command string.)

## Reading the archive

The chat is in Russian — the "gremlinsprog" of the task text. `OFCONVERSATION` lists twenty
MUC sessions across the rooms `ops`, `random`, `traffic`, `builds`, `infra`, but the message
bodies live in `OFMESSAGEARCHIVE.BODY`, and the `.script` file alone does not contain them.
So query the database pair with HSQLDB itself:

```sh
curl -sSfL -o tmp/hsqldb.jar https://repo1.maven.org/maven2/org/hsqldb/hsqldb/2.7.4/hsqldb-2.7.4.jar
java -cp tmp/hsqldb.jar tmp/Dump.java tmp/chat6/opt/openfire/embedded-db/openfire \
     OFMESSAGEARCHIVE 'CONVERSATIONID>=1015'
```

`tmp/Dump.java` is a small JDBC dumper: it opens `jdbc:hsqldb:file:<db>;readonly=true` as `SA`
with an empty password and runs `SELECT * FROM <table> WHERE <condition>`. The third argument
is the WHERE clause and the table name goes on its own.

## What the log gives up

The `infra` room on the 25th (conversation 1015) states the production panel credentials
outright, and later messages confirm them:

- login `operator`, password `Yolka!Sneg!2412` — "not staging"
- the rotated old password `Sneg_2025!` now gives 401
- the template workshop substitutes a recipient field, and a quote bug once "whitened" the
  interface — the hint that `/preview` is template rendered

## Panel

Flask behind `waitress`: `POST /login` with `username` / `password`, then `Set-Cookie:
session=` and a redirect to `/panel`. Routes: `/panel`, `/campaigns`, `/campaigns/gavekort`,
`/campaigns/santa`, `/bots`, `/infrastructure`, `/studio`, `/settings`, and `POST /preview`
with a `draft` field.

The flag is a file the app ships with, readable as `www-data` once the preview is executed:

```
/app/panel_flag.txt  ->  NC3{we_see_you_when_youre_chatting_we_know_when_youre_awake}
```

The code execution itself is OP REDNOSE 7: Jinja2 SSTI in `/preview`, driver `challenges/7_Rootolphs_sidste_kanetur/tools/go/panel`
(`challenges/OP_REDNOSE_2_Paa_den_groenne_gren/notes.md`, and
`challenges/7_Rootolphs_sidste_kanetur/writeup.md`).

## What mattered

- Knowing that Openfire keeps its archive in HSQLDB and that the `.script` file is only half
  the story: bodies are in `.data`, so a plain `grep` over the image misses them.
- The room name is the index — `infra` is where the panel credentials were posted.

## Artifacts

- Notes: `challenges/6_Nisser_uden_grænser/notes.md`
- Extracted database: `tmp/chat6/opt/openfire/embedded-db/`
- Dumper: `tmp/Dump.java` with `tmp/hsqldb.jar`
