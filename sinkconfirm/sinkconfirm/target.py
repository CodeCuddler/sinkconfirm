"""
target.py -- reset Juice Shop to a clean state BETWEEN candidates.

Why this exists: earlier full runs accumulated state across candidates (feedback rows,
registered users, admin sessions, pagination offsets) inside the SAME running server and
SAME sqlite file. That caused real contamination problems fought through ad hoc during
Stages 3-4 (a new user's dialog on a multi-sink page, stale auth cookies, a stored-XSS row
pushed off a table page by later candidates' rows). Per-candidate unique tokens (Stage 3)
made contamination DETECTABLE; this module makes it mostly not HAPPEN, by giving each
candidate a freshly reseeded server.

Juice Shop reseeds itself automatically: on startup, if data/juiceshop.sqlite is missing (or
empty), Sequelize re-syncs the schema and datacreator.ts reseeds all the static
users/products/challenges from scratch. So "reset" here means exactly: stop the running
`node build/app` process, delete the sqlite file (+ any -journal/-wal sidecars), relaunch it,
and poll until it answers 200 again. No code path inside Juice Shop itself is modified.

This is a real I/O cost (observed ~8-20s per cycle in this sandbox), paid once per candidate
when `--reset-between` is on (the default for live runs). It replaces the old model of one
reset at the very start of a run, which is what let accumulation happen in the first place.
"""
from __future__ import annotations

import os
import re
import socket
import subprocess
import time
import urllib.error
import urllib.request
from urllib.parse import urlparse

START_CMD = "node build/app"


def _is_up(base: str, timeout: float = 4.0) -> bool:
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        r = opener.open(base.rstrip("/") + "/", timeout=timeout)
        return r.status == 200
    except Exception:
        return False


def _db_ready(base: str, timeout: float = 4.0) -> bool:
    """The REAL readiness signal. Express starts serving static files (so '/' answers 200)
    before Sequelize finishes sync+reseed (datacreator.ts populating challenges/products/
    users). A candidate whose confirm() hit the API in that gap got a seeding-in-progress
    response it didn't expect -- TypeError: string indices must be integers, not 'str' (the
    code indexed a dict field into what was actually an HTML/plaintext error body) -- recorded
    as a confirm() error that had NOTHING to do with the sink being tested. Checking that
    /api/Challenges actually returns its full seeded list (116 challenges) is a precise probe
    for 'the DB layer, not just the HTTP listener, is ready'."""
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        r = opener.open(base.rstrip("/") + "/api/Challenges", timeout=timeout)
        import json as _json
        d = _json.loads(r.read().decode())
        return isinstance(d, dict) and len(d.get("data") or []) >= 100
    except Exception:
        return False


def _port_free(base: str, timeout: float = 1.0) -> bool:
    """True iff nothing is listening on base's host:port -- i.e. the OLD process has
    actually released it, not merely been sent a signal."""
    u = urlparse(base)
    host, port = u.hostname or "localhost", u.port or 80
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((host, port))
        return False  # something answered -> still occupied
    except Exception:
        return True
    finally:
        s.close()


def _captcha_ready(base: str, timeout: float = 4.0) -> bool:
    """A second DB-backed probe: /rest/captcha inserts a Captcha row per call. Seen once in
    this harness returning a non-JSON body in the same early window /api/Challenges was
    already passing -- so check this specific route too, not just one DB-backed proxy for
    'the whole DB layer is up'. cli.py's unconditional retry-on-error is the backstop if this
    timing probe still isn't enough on some future route this harness hasn't hit yet."""
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        r = opener.open(base.rstrip("/") + "/rest/captcha", timeout=timeout)
        import json as _json
        d = _json.loads(r.read().decode())
        return isinstance(d, dict) and "captchaId" in d and "answer" in d
    except Exception:
        return False


def _proc_listening_pids(port: int) -> list[str]:
    """Pure-/proc fallback finder, needing NO external binary at all. Maps the inode of any
    socket LISTENING (TCP state 0A) on `port` in /proc/net/tcp[6] to the pid that owns a
    matching socket:[inode] fd. This is the floor the other finders fall back to."""
    inodes: set[str] = set()
    for net in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(net) as fh:
                next(fh, None)  # skip header row
                for line in fh:
                    f = line.split()
                    if len(f) < 10:
                        continue
                    local, state, inode = f[1], f[3], f[9]
                    if state != "0A":  # 0A == TCP_LISTEN
                        continue
                    try:
                        lport = int(local.rsplit(":", 1)[1], 16)
                    except (ValueError, IndexError):
                        continue
                    if lport == port:
                        inodes.add(inode)
        except OSError:
            continue
    if not inodes:
        return []
    wanted = {f"socket:[{i}]" for i in inodes}
    pids: list[str] = []
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        fddir = f"/proc/{pid}/fd"
        try:
            for fd in os.listdir(fddir):
                try:
                    if os.readlink(os.path.join(fddir, fd)) in wanted:
                        pids.append(pid)
                        break
                except OSError:
                    continue
        except OSError:
            continue
    return pids


def _listening_pids(base: str) -> list[str]:
    """Find PIDs LISTENING on base's port, robust to WHICH tools the host actually has.

    The round-2 fix switched _kill from a pkill-by-command-substring (which silently matched
    nothing, because the server's argv is the RELATIVE "node build/app") to a single tool,
    `lsof -sTCP:LISTEN`. But lsof is not installed on every sandbox: a round-7 handoff host
    had NEITHER lsof NOR fuser, and `ss -ltnp` showed nothing there without privilege. When
    the one assumed tool is missing, the kill silently no-ops again -- which is the EXACT
    failure mode the round-2 note warns about (old server survives, its DB is deleted out
    from under it, the relaunched server exits on 'port in use', so every reset fails and
    every candidate degrades to INCONCLUSIVE/reset_failed). So try several finders in turn
    and, as a last resort, parse /proc directly, which needs no external tool at all."""
    u = urlparse(base)
    port = int(u.port or 80)
    pids: list[str] = []

    # 1) lsof -- preferred when present.
    try:
        out = subprocess.run(["lsof", f"-i:{port}", "-sTCP:LISTEN", "-t"],
                             check=False, capture_output=True, text=True, timeout=5)
        pids += [p.strip() for p in out.stdout.splitlines() if p.strip()]
    except Exception:
        pass
    # 2) ss -- different package; -p needs privilege (which we usually have in these sandboxes).
    if not pids:
        try:
            out = subprocess.run(["ss", "-ltnp"], check=False,
                                 capture_output=True, text=True, timeout=5)
            for line in out.stdout.splitlines():
                if re.search(rf"[:.]{port}\b", line.split("users:")[0]):
                    pids += re.findall(r"pid=(\d+)", line)
        except Exception:
            pass
    # 3) fuser.
    if not pids:
        try:
            out = subprocess.run(["fuser", f"{port}/tcp"], check=False,
                                 capture_output=True, text=True, timeout=5)
            pids += [t for t in out.stdout.replace(f"{port}/tcp:", "").split() if t.isdigit()]
        except Exception:
            pass
    # 4) pure-/proc -- no external binary at all.
    if not pids:
        pids += _proc_listening_pids(port)

    seen: set[str] = set()
    uniq: list[str] = []
    for p in pids:
        if p and p not in seen:
            seen.add(p)
            uniq.append(p)
    return uniq


def _kill(juice_root: str, base: str) -> None:
    # Find the actual LISTENING pid on the target port and SIGKILL it -- unambiguous
    # regardless of how the process was launched or what its argv looks like.
    #
    # History this guards against:
    #  - round 2: killing by command-line SUBSTRING "<juice_root>/build/app" never matched,
    #    because the server's argv is the RELATIVE string "node build/app". pkill silently
    #    killed nothing every reset; the old process kept running, a new one hit "port in
    #    use", and a losing sqlite race produced SQLITE_READONLY. Fixed by killing the
    #    listening pid instead of matching argv.
    #  - round 7: that fix hard-depended on lsof, which was ABSENT on the handoff sandbox, so
    #    the kill silently no-op'd again (same downstream symptom: reset_failed on every
    #    candidate). Fixed by _listening_pids trying lsof -> ss -> fuser -> /proc, so the
    #    kill works on any Linux host without assuming a particular tool is installed.
    for pid in _listening_pids(base):
        subprocess.run(["kill", "-9", pid], check=False,
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    # Belt-and-suspenders: also try the old command-substring match in case this server was
    # launched some other way (e.g. a differently-named entry point) the finders missed.
    app_path = os.path.join(juice_root, "build", "app")
    subprocess.run(["pkill", "-9", "-f", app_path], check=False,
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    # Don't just sleep-and-hope: confirm the port is actually free before touching the DB
    # file or relaunching, so there is never a window with two processes racing for it.
    for _ in range(20):
        if _port_free(base):
            return
        time.sleep(0.5)


def _delete_db(juice_root: str) -> list[str]:
    removed = []
    data_dir = os.path.join(juice_root, "data")
    for name in ("juiceshop.sqlite", "juiceshop.sqlite-journal", "juiceshop.sqlite-wal",
                 "juiceshop.sqlite-shm"):
        p = os.path.join(data_dir, name)
        if os.path.isfile(p):
            try:
                os.remove(p)
                removed.append(name)
            except OSError:
                pass
    return removed


def _launch(juice_root: str, log_path: str) -> None:
    # setsid + disown-style background launch, same pattern as the manual start script:
    # survives this Python process's own lifetime and isn't attached to a controlling tty.
    cmd = f"cd {juice_root!r} && setsid {START_CMD} > {log_path!r} 2>&1 < /dev/null &"
    subprocess.Popen(["bash", "-c", cmd], start_new_session=True,
                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def reset_target(juice_root: str, base: str, *, timeout: float = 90.0,
                  log_path: str | None = None) -> dict:
    """Stop, wipe DB, relaunch, and wait for health. Returns a small audit dict (never raises
    on a slow server -- the caller decides what an unreachable target after timeout means;
    see cli.py, which records it as a named blocker rather than silently proceeding)."""
    if not juice_root or not os.path.isdir(juice_root):
        return {"ok": False, "reason": "no juice_root configured; cannot reset", "elapsed_s": 0.0}
    log_path = log_path or os.path.join(juice_root, "..", "reset_juiceshop.log")
    t0 = time.time()
    _kill(juice_root, base)
    removed = _delete_db(juice_root)
    _launch(juice_root, log_path)
    def _ready():
        return _is_up(base) and _db_ready(base) and _captcha_ready(base)

    deadline = t0 + timeout
    up = False
    while time.time() < deadline:
        time.sleep(1.5)
        if _ready():
            # Require a SECOND consecutive pass ~1.5s later before declaring victory. A
            # process that is about to crash (e.g. mid-reseed error) can still answer a
            # single check right after bind; this is what a one-shot probe missed, and what
            # let candidates run against a server that died or was still seeding moments
            # later (ConnectionReset/Refused, or a seeding-in-progress response mistaken for
            # API data -- see _db_ready/_captcha_ready) instead of being waited out or retried.
            time.sleep(1.5)
            if _ready():
                up = True
                break
    elapsed = time.time() - t0
    return {"ok": up, "db_removed": removed, "elapsed_s": round(elapsed, 1),
            "timeout_s": timeout, "reason": None if up else "target did not come back up within timeout"}
