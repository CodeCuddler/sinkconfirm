# REPORT — Round 12: XXE and SSRF added to the server-side corpus

## TL;DR

Two more server-side classes, grounded in real Juice Shop sinks and confirmed live with
non-destructive, observed PoCs. The server-side corpus grows from 10 to 12 candidates; its tally
becomes **6 CONFIRMED / 5 REFUTED / 1 INCONCLUSIVE**. Grand total across both corpora:
**15 CONFIRMED / 30 REFUTED / 1 INCONCLUSIVE across 46 candidates.**

## The two new confirmations

**XXE file disclosure — `S_cbfc8c8d`** (`routes/fileUpload.ts` → `lib/xml.ts`, class
`xxeFileDisclosureChallenge`). `parseXmlString` runs with
`XML_PARSE_NOENT | XML_PARSE_DTDLOAD` and registered FS input providers, so external entities
resolve. Uploading a `.xml` whose entity is `file:///etc/passwd` to `POST /file-upload` returns
the file's contents in the handler's error body (`utils.trunc(xmlString, 400)`).
- Observed: HTTP 410 with `root:x:0:0:root:/root:/bin/bash…` in the response.
- Verdict: **CONFIRMED (observed)**. Non-destructive — reads a benign system file, writes nothing.

**SSRF — `S_2a2b6d03`** (`routes/profileImageUrlUpload.ts`, class `ssrfChallenge`). The server
`fetch()`es an attacker-supplied `imageUrl` and streams the response body to
`frontend/dist/frontend/assets/public/images/uploads/<id>.jpg`, served back at
`/assets/public/images/uploads/<id>.jpg`.
- Probe: set `imageUrl` to the internal `http://localhost:3000/rest/admin/application-version`,
  then read the saved image path back.
- Observed: the saved file returned `{"version":"20.2.0"}` — the internal endpoint's body,
  fetched by the server and exfiltrated to a reader-accessible path.
- Verdict: **CONFIRMED (observed)**. The read-back proves the *server* (not the client) issued
  the attacker-chosen internal request. Non-destructive — one small file on the throwaway
  instance, wiped on reset.

## Honesty notes

- Both are **server-tier HTTP observations**, so (like the other server-side confirmations) they
  are browser-engine independent — no engine matrix applies.
- The SSRF proof deliberately does not rely on the challenge's `abused_ssrf_bug` string-match
  shortcut (which only checks the URL text); it relies on reading back the internal endpoint's
  actual body, which can only appear if the server performed the fetch.
- The XXE **DoS** variant (`xxeDosChallenge`, entity-expansion bomb) is not added as a confirm:
  like the other DoS-class sinks it would degrade the shared target, so it stays out of the
  corpus (or would be an INCONCLUSIVE hold) by the same policy as the `b2bOrder` vm sink.

## Verification

- 12/12 server-side records re-validate against the evidence contract (`result.py` invariants).
- Full `--isolate --reset-between` pass clean: 6 CONFIRMED / 5 REFUTED / 1 INCONCLUSIVE, no reset
  failures, no strategy errors.
- `scoreboard.py` regenerated `CONSOLIDATED_SCOREBOARD.md`; confirmed-by-class now includes
  XXE ×1 and SSRF ×1.

## What changed

- `sinkaudit-stage1b/sinkaudit_serverside.py`: +2 detectors (XXE in fileUpload, SSRF in
  profileImageUrlUpload).
- `sinkconfirm/strategies_serverside.py`: `_confirm_xxe_file_disclosure`, `_confirm_ssrf`, and
  small `multipart`/`form` POST helpers (ApiClient only does JSON); dispatched from
  `confirm_server_injection` by sink file.
- `sinkconfirm/scoreboard.py`: classifies `xxe`/`ssrf`.
- No change to the frontend corpus, the evidence contract, the oracle, or any existing verdict.

## Remaining

Still open, same policy as before: generalizing the pattern-based generator into a real
server-tier taint engine, and the DoS-class sinks (vm, yaml-bomb, XXE-DoS) which stay
INCONCLUSIVE in a shared harness until run on an isolated instance with a watchdog.
