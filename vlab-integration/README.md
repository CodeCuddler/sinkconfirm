# vlab integration — driving the sinkconfirm evidence contract against vlab targets

The harness grew up against OWASP Juice Shop. `vlab` (shipped separately as `vlab-9.zip`) is a
suite of 9 deliberately-vulnerable training apps, each with a uniform lifecycle contract and a
deterministic **golden-snapshot reset** API. This folder bridges the two: it drives vlab targets
with the **same `ConfirmResult` evidence contract** sinkconfirm uses (CONFIRMED only on an
observed effect + PoC; REFUTED only with positive evidence; else INCONCLUSIVE with a blocker),
and resets between candidates via vlab's snapshot model instead of Juice Shop's kill/wipe/relaunch.

## What's here

- `vampi_confirm.py` — confirms VAmPI's headline API vulnerabilities. Target #2 (after Juice
  Shop). Reuses `sinkconfirm.result.ConfirmResult`, so the honesty invariants are identical.

## Standing up VAmPI (this container has no systemd, so run it directly)

vlab's native install uses systemd; in a plain container, run the app directly and reproduce
vlab's reset semantics (stop → restore golden DB → start):

```
# 1. bundle (online, one-time): clone source @ pinned ref + download wheels
cd vlab && bash bundle/bundle.sh vampi

# 2. build a venv and launch under gunicorn, bound to localhost, vulnerable=1
RT=<runtime dir>; cp -a environments/vampi/vendor/src "$RT"
python3 -m venv "$RT/.venv"
"$RT/.venv/bin/pip" install --no-index --find-links environments/vampi/vendor/wheels \
    -r environments/vampi/vendor/requirements.vlab.txt
( cd "$RT" && vulnerable=1 tokentimetolive=60 "$RT/.venv/bin/gunicorn" -w1 -b127.0.0.1:5000 config:vuln_app & )

# 3. seed + capture the golden snapshot (the reset baseline)
curl -s localhost:5000/createdb
cp "$RT/database/database.db" <golden.db>
```

## Running the confirmer

Paths are taken from env vars (defaults match the build above):

```
VAMPI_RT=<runtime dir> VAMPI_GOLDEN=<golden.db> \
SINKCONFIRM_PKG=../sinkconfirm VAMPI_OUT=results.vampi.jsonl \
python3 vampi_confirm.py
```

It resets VAmPI to the golden snapshot before each candidate, confirms each vuln live, and writes
one `ConfirmResult` per line. Promote the frozen copy to
`sinkconfirm/sample_results/results.vampi.jsonl` so `scoreboard.py` picks it up as target #2.

## Confirmed on VAmPI (all OBSERVED, non-destructive, reset between each)

| id | class | endpoint | observed |
|---|---|---|---|
| VAMPI_edx | Excessive data exposure | `GET /users/v1/_debug` | dumps every user + cleartext password, unauthenticated |
| VAMPI_massassign | Mass assignment (priv-esc) | `POST /users/v1/register` | client-supplied `admin:true` → admin account |
| VAMPI_userenum | Username enumeration | `POST /users/v1/login` | distinct errors for existing vs unknown user |
| VAMPI_bfla_pwchange | Broken function-level authz | `PUT /users/v1/{username}/password` | attacker token changes another user's password → takeover |

## Adding more vlab targets

The pattern generalizes: stand the target up (vlab bundle/run), capture a golden snapshot, write a
`<env>_confirm.py` that (a) resets via the snapshot, (b) confirms each vuln with `ConfirmResult`,
(c) writes `sample_results/results.<env>.jsonl`, and add it to `scoreboard.py`'s CORPORA. DVGA (GraphQL), Pixi
and NodeGoat (both Node+Mongo, NoSQLi) are done; the **PHP apps** (DVWA/bWAPP/Mutillidae, need
MariaDB + a PHP runtime) are the natural next targets, then the Java WebGoat.

## Confirmed on DVGA (vlab target #3, GraphQL) — reset between each

| id | class | query | observed |
|---|---|---|---|
| DVGA_introspection | GraphQL introspection (info disclosure) | `{__schema{types{name}}}` | full schema (29 types) dumped unauthenticated |
| DVGA_cmd_injection | OS command injection (RCE) | `systemDebug(arg:"; id")` | executed `id` → uid=0(root) (`core/views.py:352` → `os.popen`) |
| DVGA_dos_batching | Denial of service (hold) | nested/batched queries | no depth/cost limit; reachable, not detonated (authorized-scope policy) |

Run: `DVGA_RT=<runtime> DVGA_GOLDEN=<golden.db> python3 dvga_confirm.py`. DVGA needs its seed-once
patch and a **venv-first PATH** (its internal `python3 setup.py` seed must use the venv interpreter).

## Confirmed on Pixi (vlab target #4, Node/Express + MongoDB) — reset between each

Pixi is the lab's **first NoSQL target** — the `$where`/operator-injection surface the discovery
engine reasons about statically is here shown live. Reset model is **`mongorestore --drop`** of a
golden Mongo snapshot (different from VAmPI/DVGA's filesystem copy): Pixi opens a fresh
`mongo.connect()` per request, so restoring the DB is a complete reset with no app restart.

| id | class | endpoint | observed |
|---|---|---|---|
| PIXI_nosql_auth_bypass | NoSQL injection (auth bypass) | `POST /api/login` `{"user":{"$gt":""},"pass":{"$gt":""}}` | operator object matches first user → valid JWT, no creds (control: plain bad creds denied) |
| PIXI_weak_jwt_secret | Broken authentication (forged JWT) | `GET /api/user/info` + forged token | JWT forged offline with hardcoded secret `owaspbrokenwebapps` → impersonate any `_id`, read full record incl. password |
| PIXI_idor_picture | Broken access control (IDOR) | `GET /api/picture/:id` | fresh non-owner token reads pictures owned by other `creator_id`s (sibling delete path *does* check ownership) |
| PIXI_mass_assignment_is_admin | Mass assignment (priv-esc) | `POST /api/register` `is_admin:true` | request body sets privileged `is_admin` field → admin account (control without flag: `is_admin:false`) |

Stand-up (self-bootstrapping — `pixi_confirm.py` starts mongod, seeds Pixidb from the shipped dump,
captures the golden snapshot, and starts `node server.js` if any are down):

```
# bundle (online, one-time): clone DevSlop/Pixi@cb716a9, patch (mongodb 3.7 driver + MONGODB_URI),
# npm install, fetch mongod 7.0.14 + database-tools into environments/pixi/vendor/mongo/bin
cd vlab && bash bundle/bundle.sh pixi

# run the confirmer (defaults match the vendored layout)
VLAB_ROOT=<vlab/vlab> PIXI_RT=<runtime dir> SINKCONFIRM_PKG=../sinkconfirm \
PIXI_OUT=results.pixi.jsonl python3 pixi_confirm.py
```

Promote the frozen copy to `sinkconfirm/sample_results/results.pixi.jsonl` so `scoreboard.py` picks
it up as target #4.

## Confirmed on NodeGoat (vlab target #5, OWASP Top 10 for Node.js) — reset between each

NodeGoat is the lab's **second NoSQL/Mongo target** and reuses the Pixi MongoDB lifecycle +
`mongorestore --drop` reset (its own mongod on 127.0.0.1:27018, independent of Pixi's 27017). Unlike
Pixi it is a **session-cookie web app with CSRF (`csurf`) enabled**, so the confirmer carries a
cookie jar and lifts the `_csrf` token from each form.

| id | class | endpoint | observed |
|---|---|---|---|
| NODEGOAT_ssjs_eval_rce | Server-side JS injection (RCE) | `POST /contributions` (auth) | `eval(req.body.preTax)` ran `require('fs').readFileSync('/etc/hostname').length + 2*7` and stored the result = server's own value; parseInt would give NaN → proves code execution |
| NODEGOAT_nosql_where_allocations | NoSQL injection (`$where`) | `GET /allocations/:userId?threshold=` | `threshold=0' \|\| '1'=='1` makes the `$where` JS predicate always-true → every user's allocations returned vs one for the baseline |
| NODEGOAT_idor_allocations | Broken access control (IDOR) | `GET /allocations/:userId` | route trusts the path `userId` over the session → user1 reads user2's allocations |

Run: `VLAB_ROOT=<vlab/vlab> NODEGOAT_RT=<runtime dir> SINKCONFIRM_PKG=../sinkconfirm python3
nodegoat_confirm.py`. It self-bootstraps mongod + seed (`node artifacts/db-reset.js`) + golden
snapshot + `node server.js`. SSJS RCE is confirmed **inside the route's `isNaN`/`<=30` numeric
guard** using a single-cell oracle, so the proof is non-destructive (an arithmetic expression + a
file-length read, no shell, no writes).
