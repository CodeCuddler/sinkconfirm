#!/bin/bash
# setup.sh -- deterministically reproduce this harness's environment from the tarball.
#
# What this does, in order:
#   1. Re-installs juice-shop/ node_modules and frontend/node_modules from the committed
#      lockfiles (node_modules itself is NOT shipped in the tarball -- ~856MB of installed
#      packages is not what makes this reproducible; package-lock.json is).
#   2. Re-applies the one build-environment patch that doesn't survive a fresh install
#      (the Angular CLI Node-version gate -- see MANIFEST.json build_caveats).
#   3. Verifies the frontend/server build artifacts already in the tarball still look right,
#      and rebuilds them if missing (they ARE shipped pre-built so step 3 is usually a no-op).
#   4. Installs sinkconfirm's Python requirements (playwright) and the Chromium browser if
#      it isn't already on the machine, plus Stage-1's (tree-sitter) so candidates can be
#      regenerated.
#   5. Launches Juice Shop and waits for it to answer on :3000.
#   6. Verifies the shipped Stage-1 candidates are present and prints the exact run command.
#
# THE PIPELINE, IN ONE PICTURE:
#   sinkaudit-stage1/  (the candidate GENERATOR, Stage 1)
#        |  scans juice-shop/frontend/src, emits candidates.jsonl (asserts NO verdicts)
#        v
#   candidates/juice-shop-frontend/candidates.jsonl   <-- SHIPPED, frozen Stage-1 output
#        |  (this is the INPUT the confirmer consumes; it is included so you need not
#        |   regenerate it -- but you can, see below, and it reproduces byte-for-identical IDs)
#        v
#   sinkconfirm/  (the confirmer, Stage 2+) -> CONFIRMED / REFUTED / INCONCLUSIVE verdicts
#
# Run this from the directory you extracted the tarball into:
#   bash setup.sh
#
# NETWORK: this step downloads npm/pip/Playwright deps. In a restricted sandbox, allow the
# domains in EGRESS.md FIRST, or npm/pip/Playwright will hang or 403. Analysis itself is offline.
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
JUICE="$HERE/juice-shop"
SINKCONFIRM="$HERE/sinkconfirm"
STAGE1="$HERE/sinkaudit-stage1"
CANDIDATES="$HERE/candidates/juice-shop-frontend/candidates.jsonl"
TOUCHPOINTS="$HERE/candidates/juice-shop-frontend/touchpoints.linked.json"

echo "== sinkconfirm-harness setup =="
echo "root: $HERE"

# The target app is not vendored in the repository: fetch the pinned version + harness patch.
if [ ! -d "$JUICE" ]; then
  bash "$HERE/fetch_juiceshop.sh" || { echo "ERROR: could not fetch juice-shop (needs github.com)"; exit 1; }
fi

if [ ! -d "$JUICE" ] || [ ! -d "$SINKCONFIRM" ]; then
  echo "ERROR: expected ./juice-shop and ./sinkconfirm next to this script."
  exit 1
fi
if [ ! -d "$STAGE1" ]; then
  echo "WARNING: ./sinkaudit-stage1 (the candidate generator) is missing. The shipped candidates"
  echo "         still work, but you won't be able to regenerate them."
fi

echo "-- node/npm --"
node -v || { echo "node not found"; exit 1; }
npm -v  || { echo "npm not found"; exit 1; }

# Round-7 environment fix #1: ensure lsof is present.
# sinkconfirm/target.py::reset_target() SIGKILLs whatever is LISTENING on the target port
# before each candidate. It now falls back ss -> fuser -> a pure-/proc scan if lsof is
# missing (so a confirmation run works regardless), but this launch step below and the tool's
# preferred path both use lsof, so install it when we can. On a handoff sandbox this round,
# lsof was NOT installed, which silently turned every per-candidate kill into a no-op (old
# server survived, its DB got deleted under it, the relaunched server exited 'port in use',
# and every candidate degraded to reset_failed). Needs the distro archive allowed (see
# EGRESS.md). Non-fatal: the /proc fallback covers a host where this install can't run.
if ! command -v lsof >/dev/null 2>&1; then
  echo "-- lsof missing; attempting to install (needs archive.ubuntu.com/security.ubuntu.com) --"
  if command -v apt-get >/dev/null 2>&1; then
    (apt-get update -qq && apt-get install -y lsof) >/dev/null 2>&1 \
      && echo "   lsof installed" \
      || echo "   NOTE: lsof install failed; target.py will use its ss/fuser//proc fallback."
  else
    echo "   NOTE: no apt-get; target.py will use its ss/fuser//proc fallback."
  fi
fi

export HUSKY=0
export CYPRESS_INSTALL_BINARY=0

if [ ! -d "$JUICE/node_modules" ]; then
  echo "-- installing juice-shop root deps (this can take a few minutes) --"
  (cd "$JUICE" && npm install --ignore-scripts --legacy-peer-deps --no-audit --no-fund)
else
  echo "-- juice-shop/node_modules already present, skipping --"
fi

if [ ! -d "$JUICE/frontend/node_modules" ]; then
  echo "-- installing frontend deps (this can take a few minutes) --"
  (cd "$JUICE/frontend" && npm install --ignore-scripts --legacy-peer-deps --no-audit --no-fund)
else
  echo "-- frontend/node_modules already present, skipping --"
fi

# Build caveat #1: the sandbox's Node patch version (v22.22.0) is one patch below Angular
# CLI's gate (^22.22.3). A fresh npm install pulls in the UNPATCHED file, so re-apply it.
# This is a no-op (and harmless) on a host whose Node already satisfies the gate.
NVFILE="$JUICE/frontend/node_modules/@angular/cli/src/utilities/node-version.js"
if [ -f "$NVFILE" ] && grep -q "22\.22\.3" "$NVFILE"; then
  echo "-- patching Angular CLI node-version gate for Node v22.22.0 --"
  sed -i "s/\^22\.22\.3/^22.22.0/" "$NVFILE"
fi

# Round-7 environment fix #2: build the sqlite3 NATIVE addon.
# We install with --ignore-scripts (above), which deliberately skips postinstall/native-build
# steps -- but sqlite3 genuinely needs its compiled node_sqlite3.node, and with it skipped the
# server dies on boot: "Cannot find module .../sqlite3/build/Release/node_sqlite3.node". A
# fresh install therefore ALWAYS needs this. `npm rebuild sqlite3` runs sqlite3's own install
# script with scripts enabled: it fetches the prebuilt binary for this Node ABI (needs GitHub
# release-assets, see EGRESS.md) or compiles from source via node-gyp (needs python3/make/g++,
# which are present). Conditional on the binary being absent, so it's a no-op once built.
SQLITE_NODE="$JUICE/node_modules/sqlite3/build/Release/node_sqlite3.node"
if [ -d "$JUICE/node_modules/sqlite3" ] && [ ! -f "$SQLITE_NODE" ]; then
  echo "-- building sqlite3 native addon (npm rebuild sqlite3) --"
  (cd "$JUICE" && npm rebuild sqlite3) || \
    echo "   WARNING: sqlite3 rebuild failed; the server will not boot until node_sqlite3.node exists."
fi

echo "-- checking build artifacts --"
if [ ! -f "$JUICE/build/app.js" ]; then
  echo "-- server build missing, building (tsc) --"
  (cd "$JUICE" && npm run build:server)
else
  echo "-- juice-shop/build/app.js present, skipping server build --"
fi

if [ ! -f "$JUICE/frontend/dist/frontend/index.html" ]; then
  echo "-- frontend build missing, building (ng build --configuration production) --"
  (cd "$JUICE/frontend" && npx ng build --configuration production)
else
  echo "-- frontend/dist/frontend/index.html present, skipping frontend build --"
fi

echo "-- sinkconfirm Python requirements --"
pip install --break-system-packages -q -r "$SINKCONFIRM/requirements.txt" 2>&1 | tail -5

# Round-9: provision ALL THREE Playwright engines so the confirmation MATRIX
# (`--engines auto`) reproduces multi-engine. Round 9 confirmed all 9 CONFIRMED candidates
# fire on chromium + firefox + webkit (not just chromium), closing the long-standing
# single-engine caveat; reproducing that needs firefox + webkit present. Chromium may be
# pre-provisioned at $PLAYWRIGHT_BROWSERS_PATH (no download then). firefox/webkit download
# from the Playwright CDN (see EGRESS.md) and webkit needs a few system libs via apt
# (`install-deps`, Ubuntu archive). ALL best-effort: if a browser can't be fetched the tool
# degrades honestly -- BrowserOracle.available_engines() only reports engines that actually
# launch, and `--engines auto` uses exactly those, so a chromium-only host still produces the
# same VERDICTS (each CONFIRMED's engines_confirmed just lists the engines that were present).
echo "-- provisioning Playwright browser engines (chromium, firefox, webkit) --"
python3 -m playwright install chromium firefox webkit >/dev/null 2>&1 \
  && echo "   browsers downloaded (or already present)" \
  || echo "   NOTE: one or more browser downloads failed; the tool will use whatever launches."
# webkit's system libs (best-effort; needs the Ubuntu archive + apt privilege).
python3 -m playwright install-deps webkit >/dev/null 2>&1 \
  && echo "   webkit system deps OK" \
  || echo "   NOTE: 'playwright install-deps webkit' skipped/failed; webkit may not launch here."
# Report which engines ACTUALLY launch -- this is what the confirmer will use under --engines auto.
python3 -c "from playwright.sync_api import sync_playwright
import sys
ok=[]
with sync_playwright() as p:
    for name in ('chromium','firefox','webkit'):
        try:
            args=['--no-sandbox'] if name=='chromium' else []
            b=getattr(p,name).launch(headless=True, args=args); b.close(); ok.append(name)
        except Exception:
            pass
print('   engines that launch here:', ok or '(none)')
sys.exit(0 if 'chromium' in ok else 1)
" || echo "-- chromium did not launch; run: python3 -m playwright install chromium --"

echo "-- Stage-1 (candidate generator) Python requirements --"
# Only needed if you want to REGENERATE candidates; the frozen candidates.jsonl is shipped.
if [ -f "$STAGE1/requirements.txt" ]; then
  pip install --break-system-packages -q -r "$STAGE1/requirements.txt" 2>&1 | tail -3 || \
    echo "   (tree-sitter install failed; shipped candidates still work, regeneration won't)"
fi

echo "-- launching Juice Shop --"
rm -f "$JUICE/data/juiceshop.sqlite"
# Kill whatever is actually LISTENING on :3000, by port -- not by matching the launch
# command's text. The server runs as `cd juice-shop && node build/app`, so its argv is the
# relative string "node build/app"; matching an absolute path against that never matches
# (this exact bug, in sinkconfirm/target.py's per-candidate reset, silently left every
# "killed" server instance running during this round's first full test -- see HANDOFF.md).
#
# Round-8 correction: this launch-kill used `lsof` ONLY -- the SAME single-tool dependency
# round 7 removed from target.py::_kill. It didn't bite the round-7/round-8 hosts (lsof was
# present), but a fresh host WITHOUT lsof would hit the identical silent no-op right here at
# the launch step, even though the per-candidate reset is now lsof-independent. So mirror
# target.py's finder chain (lsof -> ss -> fuser -> a pure-/proc scan via python3, which is
# always present since the tool is python) so setup.sh's own launch can never silently fail
# to free the port on a tool-poor host.
_listeners_3000() {
  local port=3000 pids=""
  if command -v lsof >/dev/null 2>&1; then
    pids="$(lsof -i:$port -sTCP:LISTEN -t 2>/dev/null || true)"
  fi
  if [ -z "$pids" ] && command -v ss >/dev/null 2>&1; then
    pids="$(ss -ltnp 2>/dev/null | grep -E "[:.]$port\b" | grep -oE 'pid=[0-9]+' | cut -d= -f2 || true)"
  fi
  if [ -z "$pids" ] && command -v fuser >/dev/null 2>&1; then
    pids="$(fuser $port/tcp 2>/dev/null | sed "s#$port/tcp:##" | tr ' ' '\n' | grep -E '^[0-9]+$' || true)"
  fi
  if [ -z "$pids" ]; then
    pids="$(python3 - "$port" <<'PYEOF' 2>/dev/null || true
import os, sys
port = int(sys.argv[1])
inodes = set()
for net in ("/proc/net/tcp", "/proc/net/tcp6"):
    try:
        with open(net) as fh:
            next(fh, None)
            for line in fh:
                f = line.split()
                if len(f) < 10:
                    continue
                local, state, inode = f[1], f[3], f[9]
                if state != "0A":
                    continue
                try:
                    lport = int(local.rsplit(":", 1)[1], 16)
                except (ValueError, IndexError):
                    continue
                if lport == port:
                    inodes.add(inode)
    except OSError:
        continue
want = {f"socket:[{i}]" for i in inodes}
out = set()
for pid in os.listdir("/proc"):
    if not pid.isdigit():
        continue
    d = f"/proc/{pid}/fd"
    try:
        for fd in os.listdir(d):
            try:
                if os.readlink(os.path.join(d, fd)) in want:
                    out.add(pid); break
            except OSError:
                continue
    except OSError:
        continue
print("\n".join(sorted(out)))
PYEOF
)"
  fi
  echo "$pids"
}
OLD_PID="$(_listeners_3000)"
if [ -n "$OLD_PID" ]; then kill -9 $OLD_PID 2>/dev/null; fi
sleep 1
# Launch fully detached. setsid puts the server in its OWN session, and ALL of its std fds
# (incl. the backgrounded subshell's stdout) are redirected to the log / /dev/null so the
# server never inherits -- and never holds open -- this script's stdout. Without that, a
# caller running `bash setup.sh | tee` (or any piped reader) hangs: the server's shell keeps
# the pipe's write-end open for the server's whole lifetime, so the reader never sees EOF even
# after setup.sh itself has exited. Redirecting here makes setup.sh return promptly either way.
( cd "$JUICE" && setsid node build/app > "$HERE/js_server.log" 2>&1 < /dev/null & ) >/dev/null 2>&1

ok=0
for i in $(seq 1 40); do
  sleep 2
  if curl -s --noproxy '*' -o /dev/null -w '%{http_code}' http://localhost:3000/ 2>/dev/null | grep -q 200; then
    ok=1; break
  fi
done

if [ "$ok" != "1" ]; then
  echo "== FAILED: Juice Shop did not come up. Check $HERE/js_server.log =="
  tail -20 "$HERE/js_server.log" 2>/dev/null
  exit 1
fi

echo "== Juice Shop is up at http://localhost:3000 =="

# Verify the shipped Stage-1 candidates are present -- this is the INPUT the confirmer needs.
if [ ! -f "$CANDIDATES" ]; then
  echo "ERROR: shipped candidates not found at $CANDIDATES"
  echo "       Regenerate them with:  python3 sinkaudit-stage1/sinkaudit.py juice-shop/frontend/src -o /tmp/sa && \\"
  echo "                              cp /tmp/sa/candidates.jsonl /tmp/sa/touchpoints.linked.json candidates/juice-shop-frontend/"
  exit 1
fi
echo "== Stage-1 candidates present: $(wc -l < "$CANDIDATES") candidates =="
echo ""
echo "RUN THE CONFIRMER (copy-paste ready):"
echo ""
echo "  cd $SINKCONFIRM && python3 -m sinkconfirm \\"
echo "    --candidates $CANDIDATES \\"
echo "    --touchpoints $TOUCHPOINTS \\"
echo "    --juice-shop $JUICE \\"
echo "    --target http://localhost:3000 --isolate --reset-between --engines auto \\"
echo "    -o results.jsonl"
echo ""
echo "  (--engines auto confirms on every browser engine that launched above -- round 9"
echo "   reproduced all 9 CONFIRMED candidates on chromium + firefox + webkit.)"
echo ""
echo "TO REGENERATE the candidates from source (optional; reproduces identical IDs):"
echo "  python3 sinkaudit-stage1/sinkaudit.py juice-shop/frontend/src -o /tmp/sa"
echo "  # outputs land in /tmp/sa/candidates.jsonl and /tmp/sa/touchpoints.linked.json"

# Round-24: handoff-integrity gate. Independent of the runtime above (fully offline, reads only
# the frozen artifacts), so run it last and NON-FATALLY -- a clean stand-up should never be
# blocked by it, but a new session should see immediately whether the frozen numbers still hold
# together (contract-valid, tally agrees with MANIFEST, scoreboard reproduces, verdicts<->candidates
# bijection, self-attack suite). If it reports a failure, trust verify_harness over any README.
echo ""
echo "-- verifying handoff integrity (offline; non-fatal) --"
python3 "$HERE/verify_harness.py" | tail -4 || \
  echo "   NOTE: verify_harness reported an inconsistency above -- investigate before trusting the tally."
exit 0
