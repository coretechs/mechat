# TASK — Security audit round 5 (deep, independent re-read)

- **Task:** Read-only deep audit of mechat (crypto, protocol, network, availability)
  by a fresh reader, looking for what rounds 1–4 + curve25519 deep audit missed.
  No code changes — findings go to the decision owner, fixes get their own task.
- **Stage:** contract → reproduce (probe) → verify → deliver

## Acceptance criteria

| # | Behavior | Check |
| --- | --- | --- |
| 1 | Baseline green before any probing | `npm test` 78/78 → evidence/task27-baseline.txt |
| 2 | Full protocol surface enumerated (every socket event × guards × rate limit, every HTTP route, every client sink) | table in evidence/security-audit-r5.md §surface |
| 3 | Vendor pin still intact | `sha256sum -c evidence/curve25519.sha256` → OK (verified at contract time) |
| 4 | A-8o origin check confirmed live in installed deps (not dead code) | source inspection: socket.io dist/index.js initEngine forwards opts → engine.io build/server.js:172 allowRequest call (verified at contract time) |
| 5 | Every NEW finding probe-verified against the real server (or marked inspection-only with reason) before adoption | evidence/audit-r5-probe.js + audit-r5-probe.txt |
| 6 | Report delivered: findings classified Bug / Design gap / Hygiene / Ops, each with severity, attack model, and relation to prior-round IDs | evidence/security-audit-r5.md |
| 7 | Index + handoff updated | AUDIT-INDEX.md round-5 row; WORKSTATE.md stage + next action |

## Evidence required

| Claim | Evidence required |
| --- | --- |
| baseline green | task27-baseline.txt |
| each finding is real | audit-r5-probe.txt (live-server output) or marked inspection-only |
| pin intact | sha256sum -c output (in probe log) |
| allowRequest live | grep citations in report (socket.io dist + engine.io build) |
| no regression | `npm test` still 78/78 after probing (read-only, must hold) |

## Boundaries

- Do not touch: app/ (any file), test/, config/ — read-only audit, zero code changes.
- Do not redo: rounds 1–4 + curve25519 deep findings (X-*, C-*, K-*, M-*, R-*, N-*,
  T-*, B-*, V-*, A-1..A-9, L-*, I-*) are on record in evidence/ and DECISIONS.md —
  cross-reference them, do not re-report. curve25519.js math was deeply audited;
  verify the pin + integration points only.
- Probe discipline (LESSONS): probe the path an attacker actually controls;
  probe suspected findings before adopting; save probe outputs under evidence/.
- Ports: use 6595+ (outside the established cluster per LESSONS).

## Done when

Report at evidence/security-audit-r5.md delivered with every new finding
probe-verified (or explicitly inspection-only), index + WORKSTATE updated,
and `npm test` still 78/78.
