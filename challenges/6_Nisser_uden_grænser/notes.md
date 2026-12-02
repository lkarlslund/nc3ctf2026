# OP REDNOSE 6: Nisser uden grænser (id 34, 1000 pts) — solved

**Flag:** `NC3{we_see_you_when_youre_chatting_we_know_when_youre_awake}`

Shares its Flight Ops instance with `7: Rootolphs sidste kanetur` (id 35).

```
./bin/ctf instance 34 create
# https://op-rednose-6-nisser-uden-graense-<hash>-ctf.challs.challenges-nc3ctf.dk
```

The instance boots slowly: every route answers `503` with the "CTF challenge is loading"
page for the first seconds, then the real app appears.

## Artifact: `chat-server.img`

25 MB ext4, volume name `ROOTOLPH_CHAT`, hostname `rootolph-chat`. Only six files
survive on the partition, and the interesting one is the Openfire embedded database:

```
opt/openfire/embedded-db/openfire.script     # schema plus rows (HSQLDB 2.7.4 text log)
opt/openfire/embedded-db/openfire.data       # cached rows, including message bodies
opt/openfire/embedded-db/openfire.properties
etc/hostname
```

`7z x -y -otmp/chat6 chat-server.img` extracts it without root; `debugfs -R 'ls -lR /'`
does not take `-R` inside its own command string.

The archived chat is in Russian, which is the "gremlinsprog" in the task text.
`OFCONVERSATION` lists twenty MUC sessions across rooms `ops`, `random`, `traffic`,
`builds`, `infra`; message bodies live in `OFMESSAGEARCHIVE.BODY`, and the `.script`
file alone does not contain them, so query the pair with HSQLDB itself:

```bash
curl -sSfL -o tmp/hsqldb.jar https://repo1.maven.org/maven2/org/hsqldb/hsqldb/2.7.4/hsqldb-2.7.4.jar
java -cp tmp/hsqldb.jar tmp/Dump.java tmp/chat6/opt/openfire/embedded-db/openfire \
     OFMESSAGEARCHIVE 'CONVERSATIONID>=1015'
```

`tmp/Dump.java` is a three-table JDBC dumper: it opens
`jdbc:hsqldb:file:<db>;readonly=true` as `SA` with an empty password and prints
`SELECT * FROM <table> WHERE <condition>`. The third argument is the WHERE clause, and
the table name must be passed on its own.

## What the log gives up

The `infra` room on the 25th (conversation 1015) states the production panel access
outright, and the follow-up messages confirm it works:

- login `operator`, password `Yolka!Sneg!2412` ("not staging")
- the rotated old password `Sneg_2025!` now gives 401
- the template workshop substitutes a recipient field, and a quote bug once "whitened"
  the interface — the hints that the preview is template rendered

## Panel

Flask behind `waitress`, `POST /login` with `username` / `password`, then `Set-Cookie:
session=` and a redirect to `/panel`. Routes: `/panel`, `/campaigns`,
`/campaigns/gavekort`, `/campaigns/santa`, `/bots`, `/infrastructure`, `/studio`,
`/settings`, and `POST /preview` with the `draft` field.

The flag is the file the app ships with, readable as `www-data` once the preview is
executed (see challenge 7 for the SSTI and the driver `challenges/7_Rootolphs_sidste_kanetur/tools/go/panel`):

```
/app/panel_flag.txt   ->  NC3{we_see_you_when_youre_chatting_we_know_when_youre_awake}
```
