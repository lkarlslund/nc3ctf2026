# OP REDNOSE 5: Rensdyr i fåreklæder (id 33, 1000 pts) — solved

**Flag:** `NC3{jeg_skulle_spoerge_fra_en_ven}`

## What the artifact gives

`raw/op-rednose_5-rensdyr-i-fareklaeder.zip` unpacks to `juleproxy.php`. The script
is a small WordPress-side "juleproxy": it POSTs a bot check-in to the group's C2 with
cURL and has `CURLOPT_VERBOSE` on, with the verbose handle written to
`wp-content/uploads/juleproxy.log`. Because the upload directory is served by the web
server, that log is readable straight from the instance.

## Live instance

```
./bin/ctf instance 33 create
# connection_strings: https://proxy-op-rednose-5-rensdyr-i-fareklaed-bce3214ca7f292a4-ctf.challs.challenges-nc3ctf.dk
```

Flight Ops allows six live instances; the seventh create answers
`409 MaxChallengesError`, so terminate one first (`./bin/ctf instance <id> terminate`).
Host names are derived from the flight name, so the C2 host follows the same pattern.

## Chain

1. `GET /wp-content/uploads/juleproxy.log` on the proxy host. The cURL transcript shows:
   - C2 `myc2-op-rednose-5-rensdyr-i-fareklaed-<hash>-ctf.challs.challenges-nc3ctf.dk` (5.222.44.27)
   - `POST /api/checkin`, `Content-Type: application/json`
   - header `X-Proxy-Key: INGEN_GEVIRER_AT_SE_HER`
   - server `uvicorn`, headers `x-deployment-id`, `x-team-id`, `x-terminal-id`
2. FastAPI validation errors leak the request model. `POST /api/checkin` with any body
   answers 422 with `bot_id` required, then that `bot_id` must match `^[0-9a-f]{16}$`.
3. `POST /api/checkin` with `{"bot_id":"0123456789abcdef"}` and the proxy key answers:

   ```json
   {"status":"registered","flag":"NC3{jeg_skulle_spoerge_fra_en_ven}"}
   ```

```bash
curl -sk --http1.1 -X POST \
  -H 'Content-Type: application/json' \
  -H 'X-Proxy-Key: INGEN_GEVIRER_AT_SE_HER' \
  -d '{"bot_id":"0123456789abcdef"}' \
  https://myc2-op-rednose-5-rensdyr-i-fareklaed-<hash>-ctf.challs.challenges-nc3ctf.dk/api/checkin
```

Other C2 paths (`/api/bots`, `/api/tasks`, `/panel`, `/admin`, `/openapi.json`, `/docs`)
are 404; `/` answers `{"status":"ok"}`.

## Handover notes

- The instance expires about an hour after create; `./bin/ctf instance 33 extend` renews it.
- The proxy front page is a Danish Christmas-blog theme ("Grangrenens Værksted"); it is
  decoration, the whole route is the log file.
