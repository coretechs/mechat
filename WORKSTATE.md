# WORKSTATE.md

> The handoff. Update on every stage change and before pausing. A new session
> resumes from `Next action`, never from chat history.

- **Stage:** BOARD CLEAR — workspace cleanup delivered.
  Gates: **58/58 unit, 37/37 browser**; CI green on 054ece1 (Actions API,
  pre-cleanup). Evidence kept: evidence/task17-unit.txt,
  evidence/task17-browser.txt (+ reds task17-browser-red.txt,
  task18-boundary-red.txt), evidence/crypto-audit.md (audit + cross-check
  summary), evidence/curve25519.sha256 (vendored-file pin — the header in
  app/js/curve25519.js points at it).
- **Current task:** none in flight.

- **What shipped (waves):**
  - **1–10:** deps + Node 26, test suite + CI, robustness, room-list,
    messageid, dead-code sweep, dependency triage, second-pass audit,
    crypto audit (+ external-report cross-check).
  - **11–16:** socket boundary, rendering XSS, key fingerprints/TOFU,
    wire format v2, room PBKDF2 + history auth, two security sprinkle
    rounds (B-0…B-24, V-1…V-13).
  - **17–18 (round-3 review):** padXor append-not-reparse (38× on
    16KiB, byte-identical), NaN length error, /msg slicing, receipt/
    caching redesign (replace-by-id under receipt.recipient, own DMs
    cached at send, 500-entry cap), socketsByName Map, explicit
    roomHashes/roomSalts sweep (getRooms pure), type/messageid boundary
    guards with cross-branch rules, __dirname-safe startup,
    TextEncoder/TextDecoder, shared util.js, dead code out.
  - **Cleanup:** history squashed to a single commit; TASKS/1–16 +
    ROADMAP, retired evidence logs, and the six one-off probe/verify
    scripts removed (54 files); PROJECT.md/README refreshed; living
    references fixed (BACKLOG, DESIGN-NOTES, boundary.test.js header).
  - **Deferred by decision owner:** B-2 (computeSecrets ECDH cache —
    recompute-per-users-event stands).

- **Design gaps** (documented, not bugs — revisit on feature expansion):
  - **DG-4:** No replay protection — if message integrity beyond MAC needed.
  - **DG-5:** No failed-join rate limit — if room passwords become attack surface.
  - **N-6:** No TLS (plain HTTP) — ops decision (nginx or https.createServer).
  - **DG-1:** No forward secrecy — if "strangers" feature added (ratchet design).

- **Decisions:** see DECISIONS.md (append-only log, all of them).
- **Next action:** Board clear. Pick the next task when the user names one.
  Confirm CI green on the squashed commit (the force push re-triggers the
  workflow).