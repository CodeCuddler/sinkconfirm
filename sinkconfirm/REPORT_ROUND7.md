# REPORT — Round 7: environment reproducibility (lsof-independent reset + sqlite3 build)

**Verdict logic: unchanged. Tally: unchanged (9 CONFIRMED / 25 REFUTED / 0 INCONCLUSIVE).**
This round is about making `setup.sh` stand the environment up *deterministically on a host that
is not the one it was built on*. Two latent assumptions in the harness were only ever satisfied
by accident on previous build hosts; a fresh sandbox exposed both as hard failures.

## How these were found

By doing exactly what the harness exists for: extracting the tarball on a brand-new session with
no memory of the prior ones and running `setup.sh`, then a confirmation pass. Neither bug is
visible by reading the code — both are environment×code interactions.

## Fix 1 — sqlite3 native addon is never built by `--ignore-scripts`

### Symptom
After a clean `setup.sh` (which installs `node_modules` fresh from the lockfiles), `node build/app`
exited immediately:

```
Error: Cannot find module '/.../juice-shop/node_modules/sqlite3/build/Release/node_sqlite3.node'
```

### Root cause
`setup.sh` installs with `npm install --ignore-scripts` (intentional, to avoid arbitrary
postinstall scripts). But `sqlite3` is a native module whose compiled addon
`node_sqlite3.node` is produced by exactly the install/postinstall step `--ignore-scripts`
suppresses. The tarball ships **no** `node_modules` (by design — the lockfiles are the
reproducible artifact), so nothing carries the binary in. Earlier rounds never saw this because
their build hosts had a pre-populated `node_modules` left over from an install that *did* run
scripts. The HANDOFF/EGRESS claim that `--ignore-scripts` means "native-build fetches normally
never fire" was simply wrong for sqlite3.

### Fix
`setup.sh` now runs, after the installs and conditional on the binary being absent:

```bash
(cd "$JUICE" && npm rebuild sqlite3)
```

`npm rebuild` runs the package's own install script with scripts enabled: it fetches the
prebuilt binary for this Node ABI (node-v127 for Node 22) from GitHub release-asset storage, or
compiles from source with node-gyp (python3/make/g++ are present). Observed: ~2s via prebuilt.
EGRESS.md now lists `objects.githubusercontent.com` (where the prebuilt actually lives) and keeps
`nodejs.org` for the from-source path's headers.

## Fix 2 — the per-candidate reset hard-depended on `lsof`, which was absent

### Symptom
Every candidate came back `INCONCLUSIVE` with blocker `reset_failed`; the reset burned the full
timeout (90s, then 120s, then 180s — raising it didn't help). The confirmer's own relaunch log
showed:

```
warn: Port 3000 is in use (ERROR)
error: Exiting due to unsatisfied precondition!
```

i.e. the *old* server was never killed, so the relaunch couldn't bind.

### Root cause
`target.py::reset_target()` → `_kill()` found the process to kill with:

```
lsof -i:3000 -sTCP:LISTEN -t
```

On this host **`lsof` was not installed** (`lsof: not found`; `fuser` also absent; `ss -ltnp`
returned nothing without privilege). With its one finder missing, `_kill` matched no pid, the
belt-and-suspenders `pkill -f <abs>/build/app` couldn't match the server's *relative* argv
`node build/app` (the very round-2 bug), so **nothing was killed**. `reset_target` then deleted
`juiceshop.sqlite` out from under the still-running old server and launched a new one, which hit
"port in use" and exited — leaving the reset to poll a dead target until timeout. This is
functionally identical to the round-2 kill-by-substring regression, re-introduced through a
missing-tool path the round-2 fix didn't anticipate.

### Fix (two independent layers)
1. **Tool, not environment:** `target.py` gained `_listening_pids(base)` which tries, in order,
   `lsof` → `ss -ltnp` (parsing `pid=`) → `fuser` → `_proc_listening_pids()`, a pure-`/proc`
   scan that maps the listening socket's inode (`/proc/net/tcp[6]`, state `0A`) to the owning
   pid via `/proc/<pid>/fd/socket:[inode]` — **no external binary at all**. `_kill` uses it
   instead of lsof-only. This means the reset works on any Linux host regardless of which
   port-inspection tool is installed, and can never again silently no-op.
2. **Environment:** `setup.sh` now `apt-get install -y lsof` when it's missing, so the preferred
   finder is normally present anyway. EGRESS.md lists `archive.ubuntu.com` /
   `security.ubuntu.com` for this.

Either layer alone fixes the bug; both ship.

### Verification of the fallback
`_proc_listening_pids(3000)` and `_listening_pids(...)` were each checked against a live server
and both returned the ground-truth pid; with lsof reinstalled the full reset dropped back to
~5s/candidate.

## End-to-end re-validation (no verdict drift)

With both fixes in place, `--isolate --reset-between`:

| candidate     | round-7 verdict          | shipped verdict | match |
|---------------|--------------------------|-----------------|-------|
| A_F_cc95cb50  | CONFIRMED (observed, PoC)| CONFIRMED       | ✔    |
| A_F_6ee6348e  | REFUTED (strong_static)  | REFUTED         | ✔    |

Per-candidate reset ~5.0–5.5s, `ok=True`. The confirmation logic, evidence contract, and the
frozen `results.jsonl` are untouched.

## What a future session should know

- These were *environment* gaps, not verdict gaps. The 9/25/0 split stands.
- If `setup.sh` is ever slimmed, do not drop the `npm rebuild sqlite3` step or the lsof install;
  the HANDOFF troubleshooting list (items 3 and 4) explains the exact failure each prevents.
- The `/proc` fallback in `target.py` is the real guarantee: even a host with none of
  lsof/ss/fuser will reset correctly. Keep it.
