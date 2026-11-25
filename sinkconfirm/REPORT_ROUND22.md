# REPORT — Round 22: fourth target Pixi (Node/Express + MongoDB) — first NoSQL target

## TL;DR

Added **Pixi** (DevSlop OWASP MEAN-stack training app) as the fourth target app and the lab's
**first NoSQL / MongoDB-backed** target. The `$where`/operator-injection surface the discovery
engine reasons about statically in round 19 is here demonstrated **live**: a JSON operator object
smuggled into a login query bypasses authentication. **4 CONFIRMED (all OBSERVED)**, reset between
each via a MongoDB golden snapshot (`mongorestore --drop`), all under the same `ConfirmResult`
evidence contract. Grand total across 4 target apps / 5 corpora: **31 CONFIRMED / 30 REFUTED /
27 INCONCLUSIVE across 88 candidates**.

## Stand-up (no systemd, no containers)

Pixi needed the heaviest stand-up so far — a database engine, a Node runtime, and an app patch:

- **MongoDB**: `mongod` is not on the host. The vendored **mongod 7.0.14** (ubuntu2204 build) +
  **database-tools 100.10.0** were fetched into `environments/pixi/vendor/mongo/bin`. Verified they
  run in this container (glibc 2.39 vs the build's 2.35 — backward-compatible): `mongod` starts,
  listens on 127.0.0.1:27017, and serves reads/writes.
- **App build**: cloned `DevSlop/Pixi@cb716a9`, patched for a modern driver — bumped `mongodb` to
  `^3.7.4`, env-ized the connection string (`MONGODB_URI || mongodb://127.0.0.1:27017/Pixidb`), and
  rewrote all **49** `mongo.connect(dbname, (err, db) => …)` call-sites to the driver-v3
  `(err, client) => { var db = client.db(); … }` form (two hardcoded-host test connects included,
  which the upstream vlab patch's regex misses). `npm install --omit=dev --ignore-scripts` → 434
  packages, clean.
- **Seed**: the shipped 192 KB Mongo dump (`vendor/seed`, 1052 docs across users/pictures/likes/
  loves/counters) is `mongorestore`d into `Pixidb`; the golden snapshot is captured with
  `mongodump`.
- **Run**: `node server.js` with `MONGODB_URI` → web UI on :8000, vulnerable API on :8090.

`pixi_confirm.py` is **self-bootstrapping**: `_ensure_up()` starts mongod, seeds if the DB is empty,
captures the golden snapshot if missing, and starts node — so a clean checkout stands the target up
end-to-end.

**Reset model — new: `mongorestore --drop`.** Unlike VAmPI/DVGA (filesystem copy of a SQLite file),
Pixi's state lives in MongoDB. Because Pixi opens a fresh `mongo.connect()` per request, restoring
the DB is a complete reset with **no app restart**. Verified: after the mutating candidates leave
2 probe users (43 total), one reset restores exactly the 41-user golden baseline.

## Confirmations (all OBSERVED, non-destructive, reset between each)

| id | class | endpoint | observed |
|---|---|---|---|
| PIXI_nosql_auth_bypass | **NoSQL injection** (auth bypass) | `POST /api/login` `{"user":{"$gt":""},"pass":{"$gt":""}}` | operator object → `findOne({email:{$gt:""},password:{$gt:""}})` matches the first user → valid JWT, **no credentials**. Negative control (plain bad creds) denied. |
| PIXI_weak_jwt_secret | **Broken authentication** (forged JWT) | `GET /api/user/info` + forged token | JWT forged offline with the hardcoded secret `owaspbrokenwebapps` (`app/server.conf`) and payload `{user:{_id:1}}` → impersonate any user, read full record incl. cleartext password |
| PIXI_idor_picture | **Broken access control** (IDOR) | `GET /api/picture/:id` | a fresh non-owner token reads picture objects owned by other `creator_id`s — the read path does no ownership check, while the sibling delete path *does* (`req.user.user._id == result.creator_id`) |
| PIXI_mass_assignment_is_admin | **Mass assignment** (priv-esc) | `POST /api/register` `is_admin:true` | `api_register` copies `req.body.is_admin` straight into the stored user → admin account; control registration without the flag stores `is_admin:false` |

These are exactly Pixi's documented headline vulns (NoSQL injection, broken auth/JWT, IDOR, mass
assignment), each grounded in source first (`app/server.js` lines 61, 164, 244, 91) and then
observed live.

## Honesty notes

- **`/api/search` is NOT claimed as NoSQL injection.** It passes `req.query.query` into
  `$text:{$search:…}`, which coerces its argument to a string — not operator injection. Claiming it
  would be a false CONFIRMED; the confirmer leaves it out.
- The NoSQL bypass is proven **relative to a negative control** (plain bad credentials are denied),
  so the observed token is attributable to the operator object, not a weak-password coincidence.
- The forged-JWT PoC mints the token **offline** (HMAC-SHA256 with the known secret, no login) and
  only reads; the mass-assignment and IDOR PoCs create a self-owned account / read foreign objects
  and change nothing else. The golden reset restores state between candidates regardless.
- All 4 Pixi records re-validate against the evidence contract (`CONFIRMED ⇒ OBSERVED + poc`).

## What changed

- New `vlab-integration/pixi_confirm.py` (MongoDB confirmer; self-bootstrapping; portable via
  `VLAB_ROOT`/`PIXI_RT`/`PIXI_GOLDEN`/`PIXI_BIN`/`PIXI_SRC`/`PIXI_SEED`/`SINKCONFIRM_PKG`/`PIXI_OUT`).
- New frozen `sinkconfirm/sample_results/results.pixi.jsonl` (4 CONFIRMED).
- `sinkconfirm/scoreboard.py`: Pixi corpus (#4) + `pixi/` class labels → **5 corpora across 4
  target apps**.
- `vlab-integration/README.md`: Pixi stand-up + confirmed table + updated next-targets line.
- Vendored under `vlab/environments/pixi/vendor/`: `mongo/bin` (mongod+tools), patched `src/`
  (+ `node_modules`), `SOURCE_COMMIT`. No change to earlier targets' verdicts, the contract, or the
  oracle.

## Remaining / next targets

**NodeGoat** (Node + MongoDB — the other MEAN target) is the natural next step now that the
MongoDB lifecycle + `mongorestore` reset shim exist and can be reused. After that, the PHP apps
(**DVWA / bWAPP / Mutillidae**) need MariaDB and are more browser/session-oriented. Each new target
remains a `<env>_confirm.py` + `results.<env>.jsonl` + a CORPORA row, reusing this same contract and
the vlab golden-snapshot reset. Pattern-based generalization Phase 3 (promoting more discovered
`$where`/`request_selector` sinks) is still open and secondary.
