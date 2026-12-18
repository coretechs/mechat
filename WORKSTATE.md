# WORKSTATE.md

> The handoff. Update on every stage change and before pausing. A new session
> resumes from `Next action`, never from chat history.

- **Stage:** BOARD CLEAR — task 20 (UI font size +20%) delivered.
  Gates: **58/58 unit, 37/37 browser** after the CSS change; 32/32 layout
  probe (geometry/clipping, desktop+mobile); font probe: 16 elements × 2
  viewports all exactly 1.2000×. Evidence: evidence/task20-fonts.txt
  (before/after table), task20-fonts-{before,after}.txt, task20-layout.txt,
  task20-tests.txt; shots: evidence/task20-{desktop,mobile}-{before,after}.png
  (probe: evidence/fontcheck.js, evidence/fontlayout.js).

- **Current task:** none in flight.

- **What shipped:**
  - **1–10:** deps + Node 26, test suite + CI, robustness, room-list,
    messageid, dead-code sweep, dependency triage, second-pass audit,
    crypto audit (+ external-report cross-check).
  - **11–16:** socket boundary, rendering XSS, key fingerprints/TOFU,
    wire format v2, room PBKDF2 + history auth, two security sprinkle
    rounds (B-0…B-24, V-1…V-13).
  - **17–18 (round-3 review):** padXor append-not-reparse, NaN length
    error, /msg slicing, receipt/caching redesign, socketsByName Map,
    roomHashes/roomSalts sweep, type/messageid boundary guards,
    __dirname-safe startup, TextEncoder/TextDecoder, shared util.js.
  - **19 (cyberpunk UI):** index.html + app.css rewritten (neon panels,
    corner brackets, glitch brand, scanlines, matrix rain, custom
    scrollbars, mobile stacking preserved); new app/js/fx.js — boot
    sequence (skippable), decrypt-scramble on live messages (cache stores
    final text; history batches replay quiet via FX_QUIET), WebAudio blips
    with snd toggle, UTC clock. client.js/ui.js untouched; fx.js hooks by
    rebinding. Server: +1 bundle concat line. Google Fonts link degrades
    to monospace offline.
  - **20 (font size +20%):** app.css only — `html { font-size: 120% }`
    root switch + body 15px→18px. Every rem/em font size (desktop and the
    mobile media query) scales exactly 1.2×; verified by before/after
    computed-style probe and 32-check layout probe (no overflow, no
    panelHead clipping, chat input roomy post-login).

- **Design gaps** (documented, not bugs — revisit on feature expansion):
  - **DG-4:** No replay protection — if message integrity beyond MAC needed.
  - **DG-5:** No failed-join rate limit — if room passwords become attack surface.
  - **N-6:** No TLS (plain HTTP) — ops decision (nginx or https.createServer).
  - **DG-1:** No forward secrecy — if "strangers" feature added (ratchet design).
  - **DG-6 (task 19):** fx.js monkey-patches by rebinding — a future refactor
    that calls displayMessage internally through a saved reference would
    bypass the fx hooks. Keep fx at the end of the bundle concat.

- **Decisions:** see DECISIONS.md (append-only log, all of them).
- **Next action:** Board clear. Pick the next task when the user names one.