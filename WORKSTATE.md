# WORKSTATE.md

> The handoff. Update on every stage change and before pausing. A new session
> resumes from `Next action`, never from chat history.

- **Stage:** TASK 27 (security audit round 5, read-only) DELIVERED — report +
  probe evidence at evidence/security-audit-r5.md (audit-r5-probe*.js/.txt).
  10 new findings R5-1..R5-10 (2 Medium availability, 2 Low, 1 Ops, 5 Info) +
  8 hypotheses rejected (incl. A-8o allowRequest verified live in installed
  deps). Crypto core re-verified clean; vendor pin OK. Gates: 78/78 unit
  before AND after probing (task27-baseline.txt / task27-postprobe.txt).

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
  - **21 (file transfer):** ⬆ icon per registry row → file picker → 50MB
    max → 64KiB chunks streamed through the counter-block cipher (per-chunk
    HMAC, 16-deep ack window) over relayed file:begin/chunk/ack events.
    Receiver: MAC-verified buffer, ⬇ indicator beside the sender's name,
    click to download. New app/js/files.js; server relay + guards +
    filebegin/filechunk/fileack buckets; ui.js row icon; hidden file
    input; indicator CSS. Browser F-0…F-5 prove byte-identical E2E
    downloads (node-hashed), tamper-abort, recovery, and the local cap.
  - **22 (cancel + cleanup):** live indicators click-to-cancel both sides
    over relayed `file:cancel` (server frees the send slot on cancel);
    download click drops rx entry + indicator; peer-row-gone drops the
    transfer on the next render. Browser F-6/F-7/F-8. Remaining v1 gaps:
    memory-only (no resume), DM-only.
  - **23 (file buttons):** ⬆/⬇ glyphs → labeled chip buttons (`⬆ UL`,
    `⬇ DL 42%`, ready `⬇ DL <size>`): bordered, tinted per state, hover
    glow. Cosmetic + label text only; all flows re-proven.
  - **24 (server tab spacing):** `#serverTab` padding-left 0 → 0.55em —
    the "server" text no longer touches the panel border.

- **Design gaps** (documented, not bugs — revisit on feature expansion):
  - **DG-4:** No replay protection — if message integrity beyond MAC needed.
  - **DG-5:** No failed-join rate limit — if room passwords become attack surface.
    (Task 25 closed the HTTP half of this: /messages/:room is throttled and
    the wire hash is PBKDF2-based; the socket-side join-probe half remains.)
  - **N-6:** No TLS (plain HTTP) — ops decision (nginx or https.createServer).
    (Task 25 made the cookie Secure-flag and the CSP's ws: scheme wait on it.)
  - **DG-1:** No forward secrecy — if "strangers" feature added (ratchet design).
  - **DG-7 (audit r4 / A-1):** Room-hash gate is still a bearer credential —
    PBKDF2 slows guessing but a strong password sniffer with the salt still
    cracks offline at PBKDF2 cost; a challenge-response history gate (or TLS,
    N-6) is the structural close.
  - **DG-8 (audit r4 / A-8):** Google Fonts CSS over plain HTTP — self-host
    when N-6 lands (ops choice, deferred by task 26).
  - **DG-6 (task 19):** fx.js monkey-patches by rebinding — a future refactor
    that calls displayMessage internally through a saved reference would
    bypass the fx hooks. Keep fx at the end of the bundle concat.

- **Decisions:** see DECISIONS.md (append-only log, all of them).
- **Next action:** Decision-owner call on round-5 findings (see
  evidence/security-audit-r5.md §5 for prioritization). Recommended cheap
  bundle if approved: receipt token bucket (R5-1) + connection-size cap in the
  live allowRequest hook (R5-2) + maxHttpBufferSize 256KB (R5-9) — ~3 lines.
  Also on the table: R5-3 room-squat policy, R5-4 host-templated CSP (pairs
  with N-6 proxy work).