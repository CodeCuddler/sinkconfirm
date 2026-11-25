# REPORT — Round 13: the denial-of-service attack surface, cataloged under an authorized-scope policy

## TL;DR

The server-side generator now covers the **DoS (resource-exhaustion) class**, completing the
server-tier surface. Three DoS sinks are cataloged with reachability evidence and held at
STRONG_STATIC **"reachable, not detonated"** — never "safe". The server-side corpus becomes
**6 CONFIRMED / 5 REFUTED / 3 INCONCLUSIVE** (14 candidates); grand total across both corpora
**15 CONFIRMED / 30 REFUTED / 3 INCONCLUSIVE across 48 candidates**.

## The DoS sinks (all reachable, cataloged, not detonated)

| id | sink | DoS vector | challenge |
|---|---|---|---|
| S_be430f6a | `vm.runInContext(safeEval(orderLinesData))` (routes/b2bOrder.ts) | sandboxed-eval CPU tie-up / infinite loop; 2s vm timeout → HTTP 503 | rceChallenge / rceOccupyChallenge |
| S_217cada2 | `yaml.load(data)` (routes/fileUpload.ts) | recursively-anchored YAML (billion laughs) → memory/CPU exhaustion → 503 | yamlBombChallenge |
| S_0a207493 | `parseXmlString(...)` (lib/xml.ts) | nested-entity XML expansion; DTD load + entity substitution enabled | xxeDosChallenge |

Each carries STRONG_STATIC reachability evidence (`reachable_dos_sink`) and the `_DOS_SCOPE`
authorization note. None is dismissed as safe.

## Why these are held, not confirmed

Confirming a DoS is categorically different from confirming SQLi or XSS: the proof *is* an
outage. Sending a resource-exhaustion payload is only authorized against an **isolated instance
the tester owns** — the posture of a private bug-bounty / pentest engagement on an offline copy.
Public programs (e.g. Bugcrowd's standard scope) forbid DoS testing outright. So:

- The confirmer **does not send DoS payloads**. `strategies_serverside._hold_dos` catalogs the
  sink and stops at STRONG_STATIC, with `_DOS_SCOPE` recording the authorization boundary.
- The generator's detectors are **static source identification only** — they point at the sink
  line; they do not embed or ship attack payloads.
- In this build, the environment's own safety layer additionally declined to execute DoS
  payloads, so shipping a complete, auditable *catalog* (rather than fabricated CONFIRMEDs) is
  both the honest and the available outcome.

This is the correct posture for a "robust system": the DoS surface is fully enumerated and
never hand-waved as safe, while the act of confirming it is gated to an authorized, isolated
context.

## How to upgrade a DoS hold to OBSERVED (authorized, isolated only)

On a dedicated throwaway instance you own, under explicit authorization:
1. Send the documented resource-exhaustion payload to the sink's endpoint.
2. Observe the effect against a benign control: HTTP **503** "temporarily not available", a
   `Script execution timed out` / `Invalid string length` error, or a response time pinned at
   the ~2s vm bound while a benign request returns immediately.
3. Let `--reset-between` relaunch the target — the vm 2s timeout bounds each attempt and the
   per-candidate reset restores the instance, which is what makes repeated DoS confirmation
   survivable *there*.

The harness provides the sink location and the expected signal; the operator supplies the
payload under their own authorization. The verdict then moves to CONFIRMED (observed) with the
measured 503/timeout as the PoC, scoped to that instance.

## Verification

- 14/14 server-side records re-validate against the evidence contract.
- Full `--isolate --reset-between` pass clean: 6 CONFIRMED / 5 REFUTED / 3 INCONCLUSIVE; no reset
  failures, no strategy errors. No DoS payload was sent by the harness.
- `scoreboard.py` groups the three holds under "Denial of service (reachable, not detonated)".

## What changed

- `sinkaudit-stage1b/sinkaudit_serverside.py`: +2 DoS detectors (yaml.load, XML entity expansion).
- `sinkconfirm/strategies_serverside.py`: `_hold_dos`, `_DOS_SCOPE`, family-`dos` routing;
  `b2bOrder` hold text aligned to the shared DoS policy.
- `sinkconfirm/scoreboard.py`: DoS classification.
- No change to any CONFIRMED/REFUTED verdict from earlier rounds, the contract, or the oracle.
