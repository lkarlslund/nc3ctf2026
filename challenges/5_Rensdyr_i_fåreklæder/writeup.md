# OP REDNOSE 5: Rensdyr i fåreklæder — writeup

| | |
| --- | --- |
| CTF | NC3CTF 2026 |
| CTFd id | 33 |
| Category | OP REDNOSE — OSINT / Web (tag easy,web) |
| Difficulty | medium |
| Points | 1000 (dynamic) |
| Flag | `NC3{jeg_skulle_spoerge_fra_en_ven}` |

## Artifact

`raw/op-rednose_5-rensdyr-i-fareklaeder.zip` unpacks to a single file, `juleproxy.php`: a
WordPress-side "juleproxy" that POSTs a bot check-in to the group's C2 with cURL. The
relevant line is that `CURLOPT_VERBOSE` is left on and the verbose handle is written to
`wp-content/uploads/juleproxy.log` — and the uploads directory is served by the web server.
The debug log is therefore public. "Rensdyr i fåreklæder" (reindeer in sheep's clothing) is
the proxy pretending to be a Christmas blog.

## Instance

```sh
./bin/ctf instance 33 create
# connection_strings: https://proxy-op-rednose-5-rensdyr-i-fareklaed-<hash>-ctf.challs.challenges-nc3ctf.dk
```

Flight Ops allows six live instances, so a seventh create answers
`409 MaxChallengesError` until one is terminated (`./bin/ctf instance <id> terminate`).
Instance names follow the flight name, which is how the C2 host name is predicted. The
instance expires about an hour after create; `./bin/ctf instance 33 extend` renews it.

## Chain

1. **Read the log.** `GET /wp-content/uploads/juleproxy.log` on the proxy host returns a
   cURL transcript that leaks everything:
   - C2 host `myc2-op-rednose-5-rensdyr-i-fareklaed-<hash>-ctf.challs.challenges-nc3ctf.dk`
     (5.222.44.27)
   - `POST /api/checkin`, `Content-Type: application/json`
   - request header `X-Proxy-Key: INGEN_GEVIRER_AT_SE_HER`
   - server `uvicorn`, plus `x-deployment-id`, `x-team-id`, `x-terminal-id` response headers

2. **Let FastAPI describe the model.** `POST /api/checkin` with any body answers 422 and
   names the missing field, then that `bot_id` must match `^[0-9a-f]{16}$`. The validation
   errors are the API documentation.

3. **Check in.** Any 16 hex characters plus the proxy key returns the flag:

```bash
curl -sk --http1.1 -X POST \
  -H 'Content-Type: application/json' \
  -H 'X-Proxy-Key: INGEN_GEVIRER_AT_SE_HER' \
  -d '{"bot_id":"0123456789abcdef"}' \
  https://myc2-op-rednose-5-rensdyr-i-fareklaed-<hash>-ctf.challs.challenges-nc3ctf.dk/api/checkin
```

```json
{"status":"registered","flag":"NC3{jeg_skulle_spoerge_fra_en_ven}"}
```

Other C2 paths (`/api/bots`, `/api/tasks`, `/panel`, `/admin`, `/openapi.json`, `/docs`) are
404 and `/` answers `{"status":"ok"}`.

## What mattered

- Spotting that a `CURLOPT_VERBOSE` handle written into a web-served directory is a
  credential leak, not just noise.
- The `X-Proxy-Key` value is a static string in the PHP, so it is reusable across instances.
- The proxy front page ("Grangrenens Værksted", a Danish Christmas-blog theme) is decoration;
  the only route that matters is the log file.

## Artifacts

- Notes: `challenges/5_Rensdyr_i_fåreklæder/notes.md`
- Attachment: `challenges/5_Rensdyr_i_fåreklæder/raw/op-rednose_5-rensdyr-i-fareklaeder.zip`
