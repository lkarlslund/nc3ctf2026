# Nissernes Trykkeri Del 2: Server-adgang — notes

CTFd id 50, category Web, dynamic ~694 pts. No files of its own; it reuses
the Del 1 template (`nissernes-trykkeri-1-mester-koden`), so it is the SAME
web instance as challenge 49.

## Premise

"Et flag ligger på selve serveren, et sted nevøen aldrig regnede med nogen
ville lede. Faktisk er det kun hans AI-agent der nogensinde har været der. Er
det mon i sikkerhed?" — a flag lies on the server itself, somewhere the nephew
never expected anyone to look. Only his AI-agent has ever been there. Is it
even in security?

So Del 2 is NOT about the REST API at all. It is about the SERVER: the files
on the box, outside the web app. The "AI-agent" hint points at a location the
agent would use — a dot-file, a hidden directory, a config the agent left.

## Instance

`./bin/ctf instance 50 create` → the same Flask/Apache instance as Del 1
(`nissernes-trykkeri-1-mester-kode-…`). The web app is identical; the flag is
on the filesystem, not behind a route.

## Where to look

Del 1 established the app layout: `app/` with `index.php`, `config.php`,
`script.js`, `style.css`, `index.html`, `.htaccess`, `lib/`, `routes/`,
`skabeloner/`. The server-side flag is likely:

- a dot-file or hidden directory at the web root or one level up
  (`.env`, `.git`, `.backup`, `.agent`, `.ssh`, `.hidden`);
- the Apache document root outside `app/` (e.g. `/var/www/html/` siblings);
- a file the "AI-agent" wrote — a name like `agent`, `.agent`, `AI`,
  `neoe`, or a temp/scratch location;
- something readable only through a misconfiguration (the `.htaccess` that
  denies `lib/` and `routes/` may itself be the clue, or a `autoindex`
  directory left open).

## Open leads

- A: directory listing / `.htaccess` misconfig at the web root.
- B: a hidden dot-file the AI-agent left (the premise's whole point).
- C: the filesystem outside the app — `..` traversal if any route serves
  files, or a known Apache path.
- D: Del 1's RCE sink (`app/skabeloner/<navn>.php`) — once a template is
  uploaded, a PHP shell can `scandir` the server and find the flag file. That
  is the natural Del 1 → Del 2 hand-off: Del 1 gets code execution, Del 2 uses
  it to read the server.

## Status

Instance created 2026-12-05 19:43Z, 1 h TTL. Same app as Del 1. The flag is on
the server; the next step is to find where, most likely via Del 1's RCE sink
or a hidden file.

## SOLVED — flag `NC3{selvudnaevnt_trykmester_med_rod_adgang}`

Del 1's shell is the whole solution. Upload a base64 eval template through the
same seven-sub-request batch, then walk the filesystem.

- `/var/www/html` holds only the app — no flag.
- `/` holds `flag.txt`, `entrypoint.sh` and `schema.sql`.
- `/flag.txt` → `NC3{selvudnaevnt_trykmester_med_rod_adgang}`.
- `/root` is permission-denied: the flag is mode `440 root:www-data`, so only
  Apache's user can read it. That is the "er det mon i sikkerhed" part.

`/entrypoint.sh` shows the pair's design: FLAG1 is substituted into
`schema.sql` (so it lands in `indstillinger`, Del 1), FLAG2 is written to
`/flag.txt` with `chmod 440` and `chown root:www-data` (Del 2). Both need Del 1's
RCE — one to query the database, one to read the file.

Quoting note: `skabelon_upload` writes `indhold` verbatim, so a payload with
quotes or `<?php` inside must be base64-encoded to survive the query string. The
first two shells failed on parse errors until the payload was passed as
`eval(base64_decode($_GET["b"]))`.
