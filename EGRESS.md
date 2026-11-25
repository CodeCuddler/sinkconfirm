# Egress allowlist for the next session

The analysis runs **offline**, but standing the environment up (`setup.sh`) downloads
dependencies. In a network-restricted sandbox, allow the domains below *before* running
`setup.sh`, or the npm/pip/Playwright steps fail — usually with a confusing hang or a 403 from
the egress proxy, not a clean "blocked" message.

This list was derived from the actual install/build/run chain, not from memory:
- npm registry in effect is `registry.npmjs.org`; every juice-shop and frontend dependency
  resolves from the registry (the only non-registry URLs in `package.json` are `homepage`/`bugs`
  metadata, not dependency sources — there are no git/github/tarball deps).
- pip pulls `playwright` and `tree-sitter`(+`tree-sitter-typescript`) from PyPI.
- Playwright's browser CDN is `cdn.playwright.dev`, which redirects to
  `playwright.download.prss.microsoft.com`.

## Required — setup.sh needs these

Exact domains:

```
registry.npmjs.org                       # npm: all deps (metadata + tarballs)
pypi.org                                  # pip: index for playwright + tree-sitter
files.pythonhosted.org                    # pip: the wheels themselves
cdn.playwright.dev                        # Playwright browser download (redirects onward)
playwright.download.prss.microsoft.com    # Playwright Chromium/ffmpeg binaries
github.com                                # sqlite3 PREBUILT native binary (release asset) + npm postinstall fallbacks
codeload.github.com                       # github tarball/zip fetches
objects.githubusercontent.com            # github RELEASE-ASSET storage -- where the sqlite3 .node prebuild actually lives
nodejs.org                                # node-gyp headers IF sqlite3 compiles from source instead of prebuilt
archive.ubuntu.com                        # apt: install lsof (round-7 fix; see note below)
security.ubuntu.com                       # apt: lsof + its deps (libtirpc) security pocket
```

Two of these became load-bearing in round 7 (they used to be "belt-and-suspenders"):
- **sqlite3 native addon.** setup.sh installs with `--ignore-scripts`, so sqlite3's compiled
  `node_sqlite3.node` is NOT produced by the plain install and the server cannot boot without
  it. setup.sh now runs `npm rebuild sqlite3`, which fetches the prebuilt binary from GitHub
  **release-asset storage** (`objects.githubusercontent.com`, reached via `github.com`), or
  compiles from source via node-gyp (`nodejs.org` headers; python3/make/g++ are already on the
  box). Allow the github hosts or the server dies at startup with "Cannot find module
  node_sqlite3.node".
- **lsof via apt.** The per-candidate reset must SIGKILL the server listening on :3000; its
  preferred finder is lsof. A handoff sandbox this round shipped WITHOUT lsof, which silently
  turned every reset into a no-op (see note below). setup.sh now `apt-get install -y lsof`,
  which needs the Ubuntu archive. The tool has a tool-free `/proc` fallback so a run still
  works if this install is blocked, but allowing the archive keeps the primary path intact.

Wildcard forms (if your egress config prefers suffix matching — these cover the above plus CDN
edges and are the safer choice):

```
*.npmjs.org
*.npmjs.com
*.pythonhosted.org
*.playwright.dev
*.prss.microsoft.com
*.githubusercontent.com        # objects./release-assets. — github release-asset storage
*.github.com
*.nodejs.org
```

## Not required — safe to leave blocked

These are optional Juice Shop challenge integrations and startup reachability pings. They do
**not** block the server from booting (verified: the server comes up with these as warnings),
and the confirmation harness never uses them.

```
*.owasp-juice.shop     # startup reachability pings (howto-llm, local3000, localmac, ...) — warnings only
*.owasp.org            # 20th-anniversary ping — warning only
github.blog            # startup ping — warning only
www.alchemy.com        # web3 challenges only ("Mint the Honey Pot", "Wallet Depletion")
# localhost:11434      # Ollama/LLM chatbot challenges only (localhost anyway — no egress)
```

## Deliberately excluded — do NOT re-add

```
fonts.googleapis.com   # NO LONGER needed: VT323 is self-hosted since round 2.
fonts.gstatic.com      # Re-adding these would mask a regression if the self-hosted font broke;
                       # leave them blocked so an offline-font failure surfaces loudly.
```

## Notes for whoever configures this

- **Browser engines (round 9: now all three).** Chromium is often pre-provided at
  `/opt/pw-browsers` (`PLAYWRIGHT_BROWSERS_PATH`), so its download may never be hit. As of
  round 9 `setup.sh` also installs **Firefox and WebKit** so the confirmation matrix
  (`--engines auto`) reproduces multi-engine — both download from the same Playwright CDN
  (`cdn.playwright.dev` → `playwright.download.prss.microsoft.com`; keep both allowed), and
  **WebKit additionally needs system libraries** pulled via `playwright install-deps webkit`
  from the Ubuntu archive (`archive.ubuntu.com` / `security.ubuntu.com`, already required for
  lsof). All of it is best-effort: if a browser or its deps can't be fetched, the tool degrades
  honestly (`available_engines()` reports only engines that launch) and a chromium-only host
  still reproduces identical verdicts. If every engine is already provisioned, the CDN hosts can
  stay blocked with no effect.
- **The github.com / nodejs.org entries are belt-and-suspenders.** `setup.sh` installs with
  `--ignore-scripts`, so native-build and postinstall fetches normally never fire. Allow them
  anyway: a blocked fetch there fails confusingly rather than cleanly, and allowing them costs
  nothing.
- **Everything else is localhost.** Once set up, the confirmer only talks to the target at
  `http://localhost:3000` (enforced by the tool's own authorization allowlist and the browser's
  off-target request abort), so no egress is needed for a confirmation run.
- **Round-7 host-difference lessons (both are now handled by setup.sh, listed so you know WHY
  the extra domains above are needed):** the build sandbox had lsof pre-installed and a
  pre-populated node_modules carried the sqlite3 binary; the round-7 handoff host had neither.
  (1) A fresh `--ignore-scripts` install leaves sqlite3 with no native binary -> server won't
  boot -> `npm rebuild sqlite3` (github release-assets). (2) No lsof -> every per-candidate
  reset silently kills nothing -> old server survives, its DB is deleted under it, relaunch
  hits "port in use", every candidate -> reset_failed/INCONCLUSIVE -> `apt-get install lsof`
  (ubuntu archive). If you must run with these domains blocked: node-gyp can build sqlite3
  from source offline only if the headers are cached, and target.py's /proc fallback makes the
  reset work without lsof -- but allowing the domains is the clean path. deb.nodesource.com is
  NOT needed (apt-get update logs a harmless 403 for it; the Ubuntu archive is what matters).
