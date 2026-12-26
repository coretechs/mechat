# WORKSTATE.md

> The handoff. Update on every stage change and before pausing. A new session
> resumes from `Next action`, never from chat history.

- **Stage:** TASK 31 (room verifier/encryption-key split + failed-join
  throttling) DELIVERED — 82/82 unit, 60/60 browser. Wire `hash` is now
  the HKDF verifier only (enc key never transmitted); failed joins
  throttled per-IP/per-room; `trust proxy` in prod; 64-hex hash
  validation + open-salt normalization; constant-time compares;
  `APP.roomPasses` dropped. Evidence: `evidence/task31-{reproduce,
  unit,browser,reverify,trustproxy}.txt`. Remaining by decision: Tier 2
  (PAKE) / Tier 3 (DM-distributed room key, rekey) deferred — verifier
  is still a bearer credential, ex-members can rejoin. Prior: TASK 30 (registry toggle mobile-only) DELIVERED — base
  `#backToList { display: none }` rule moved out of the ≤640px query;
  gate D-1 (desktop hides button) red-checked. 60/60 browser, unit green.
  Prior: TASK 29 (mobile two-view refactor) DELIVERED + fixed — mobile
  lands on the registry list (62dvh); view switch lives at user-action
  sites (row taps, /join, /msg), not createTab (processMessage auto-opens
  the server tab); `‹ registry` back button; M-4..M-9 gate; rows 1rem
  / ~42px tap targets. 78/78 unit, 59/59 browser.

- **Current task:** none in flight (Task 31 delivered 2026-12-26). Round-6 efficiency review (2026-12-18):
  10 findings E-1…E-10 written to TASKS/BACKLOG.md ("OPEN — round 6"
  section) — code-analysis only, not probe-verified yet.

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
  - **DG-5:** CLOSED by Task 31 — failed joins throttled per-IP (20) and
    per-room (10), checked before the hash compare.
  - **N-6 (CLOSED 2026-12-17):** TLS is live — production runs behind
    nginx, which terminates TLS; no native https (`ssl/` is legacy). Tail:
    R5-5 trust-proxy (promoted to P1 — every prod user shares one history
    bucket today) + prod-side verification of the Secure-cookie / CSP-wss
    branches (tasks 25/26 coded them waiting on this).
  - **DG-1:** No forward secrecy — if "strangers" feature added (ratchet design).
  - **DG-7 (audit r4 / A-1):** PARTIALLY closed by Task 31 — wire hash is
    now an HKDF verifier, not the encryption key, so the server/sniffer
    cannot decrypt without recovering the password. The verifier remains
    a bearer credential (anyone holding it joins; ex-members can rejoin);
    full close needs Tier 3 (DM-distributed random room key + rekey) or
    Tier 2 (PAKE), both deferred.
  - **DG-8 (audit r4 / A-8):** Google Fonts CSS is a third-party dependency —
    self-host when convenient; no longer waits on N-6 (the link is already
    `https://`, no mixed content under TLS).
  - **DG-6 (task 19):** fx.js monkey-patches by rebinding — a future refactor
    that calls displayMessage internally through a saved reference would
    bypass the fx hooks. Keep fx at the end of the bundle concat.

- **Decisions:** see DECISIONS.md (append-only log, all of them).
- **Next action:** Decision-owner call on round-5 findings. Open backlog
  written to TASKS/BACKLOG.md ("OPEN — round 5" section, P0–P3 + design
  gaps); prioritization in evidence/security-audit-r5.md §5. **Also
  2026-12-18: round-6 efficiency backlog added (TASKS/BACKLOG.md
  "OPEN — round 6", E-1…E-10) — probe-verify before contracting; E-1
  needs the B-2 un-defer decision.** Recommended
  cheap bundle if approved: receipt token bucket (R5-1) + connection-size
  cap in the live allowRequest hook (R5-2) + maxHttpBufferSize 256KB
  (R5-9) — ~3 lines, one server task. Also on the table: R5-3 room-squat
  policy, R5-4 host-templated CSP (unblocked — nginx already live), R5-5
  `trust proxy` for the nginx hop (promoted to P1 — prod degrades today:
  all users share one history bucket). Docs update 2026-12-17: production
  topology recorded (nginx TLS proxy, no native https) in PROJECT.md,
  WORKSTATE.md, TASKS/BACKLOG.md, DECISIONS.md + the audit docs.