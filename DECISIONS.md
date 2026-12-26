# DECISIONS.md

> Append-only. One line per decision: what was chosen and why. Never edit or
> delete past entries; supersede them with a new one.

- 2026-12-16 — Workflow source: "Harness, Loops and Graphs" (Rel1vs337) and
  "Harness Engineering" (0xPontiuz); template adopts state-in-files,
  single-writer, evidence-gated done.
- 2026-12-17 — Initialized mechat from vibetemplate: harness files copied in
  alongside the existing project; mechat's README and app/ kept as-is.
- 2026-12-17 — Current phase: refactor/harden mechat with behavior
  preservation; tier T0 (single agent).
- 2026-12-17 — Verification standard: no test suite yet; minimum check is
  server-start + HTTP status sweep (evidence/intake-baseline-check.txt),
  plus browser check for UI-affecting changes.
- 2026-12-17 — Crypto files (crypto.js, curve25519.js, js-sha256.js), the
  key-exchange flow, and Android keyboard workarounds are sensitive; no
  framework/bundler migration without user approval.
- 2026-12-17 — Task 1: test suite built with Node's built-in node:test +
  socket.io-client 2.5 (devDep only); tests spawn the real server with a
  NODE_CONFIG port override instead of refactoring server.js for testability.
- 2026-12-17 — Task 1 result: 22/22 green on Node 26.15 with current deps;
  this is the regression gate for Task 2 (package upgrades).
- 2026-12-17 — Task 2: upgrades done wave-by-wave (dead deps → express 5 +
  config 5 → socket.io 4), suite green after each wave; browser verification
  added as `npm run test:browser` (playwright devDep, chromium headless).
- 2026-12-17 — Client secret derivation refactored to computeSecrets() in
  ui.js (called on key generation + every users update) to fix the
  cookie-name reconnect race that socket.io 4's fast handshake exposed.
- 2026-12-17 — Task 3: triage source of truth is the full old-lockfile
  `npm audit --json` (superset of Dependabot's alert list); result: HEAD has
  0 vulnerabilities, all 21 old-tree packages resolved by Task 2 upgrades, no
  overrides or accepted risks; 8 stale 2022–2023 Dependabot PRs to close.
- 2026-12-17 — Task queue (user-approved order): 4 room-list correctness,
  5 message-id consistency, 7 CI, 6 dead-code sweep, 8 robustness; task 9
  (real device) deferred.
- 2026-12-17 — Task 4: rooms list sorted server-side (single source of
  truth) and defensively re-sorted client-side; `.filter(Boolean)` on both
  sides against null holes.
- 2026-12-17 — Task 5: message-id wire format unified to `messageid`;
  type-2 decrypt keeps `|| message.id` fallback for pre-fix room history;
  room receipts deliberately out of scope (future feature).
- 2026-12-17 — Task 6: pure dead-code/docs sweep — no behavior change
  allowed by contract (authcode write-only removed, socket.id logging,
  README protocol table).
- 2026-12-17 — Task 7: single-job CI (ubuntu-latest, Node 26, npm ci →
  unit → playwright chromium → browser check); verified green via Actions
  API (public read, no token needed).
- 2026-12-17 — Task 8 scope (decision owner): all three items — rate
  limiting, history pruning, rooms coalescing; style "strict and simple"
  (constants in server.js, no config, no deps).
- 2026-12-17 — Task 8: room-history leak proved memory-only by probe
  (adapter drops empty rooms; join path resets history) — fixed anyway at
  disconnect. History cap tested via MECHAT_MAX_HISTORY env override +
  mini-server, since 500 rate-limited broadcasts aren't drivable in time.
- 2026-12-17 — Task 8 limits: messages 10 burst/5 per sec; room join+leave
  10 burst/1 per 6s; names 5 burst/1 per 6s; rooms broadcast coalesced
  100ms trailing edge.
- 2026-12-17 — Task 9: crypto audit read-only; fixes go to
  TASKS/BACKLOG.md (B-1..B-11), promoted to contracts one at a time.
  Rendering XSS (X-1, X-2) probe-verified with chromium before filing.
- 2026-12-17 — Audit scope decision: rendering surfaces (innerHTML sinks)
  are in-scope for a crypto audit because message/room-name control is the
  crypto-adjacent attacker surface; sender-name and room-list paths verified
  safe and recorded as such.
- 2026-12-17 — og-audit cross-check: external report's new claims adopted
  only after probe verification (N-1..N-7 + C3 rollup); its deps section
  marked stale (Tasks 2–3 already fixed it); C-1 disagreement documented,
  not silently resolved. Backlog reorganized: P0 server-killers added.
- 2026-12-17 — Task 10: second-pass audit filed as its own task with a
  protocol-surface enumeration (every event × arg × failure mode) so
  "nothing else" is checkable, not vibes. Probed before filing; T-3
  proves Task 8's prune dead (socket.io 4 adapter-delete order) —
  recorded as a silent regression, fix (B-19) tracked per-socket.
- 2026-12-17 — Wave 1 decision-owner calls: uncaughtException log-and-
  continue backstop = include; B-0b = byte-array validation + all-zero
  rejection only, full low-order-point check deferred to wave 4 (needs
  curve math server-side).
- 2026-12-17 — Task 11 contract finding: task 8's disconnect prune was
  never committed (720b094 diff has no prune hunk despite the commit
  message) — B-19 ships it per-socket (joinedRooms Set), not as a
  resurrection of dead code.
- 2026-12-17 — Task 11: B-20 also coalesces the users broadcast
  (broadcastUsers, 100ms trailing edge) — the backlog's "also consider"
  half, same pattern as broadcastRooms. Prune observability via env-gated
  /_debug/state (MECHAT_DEBUG_ROOMS=1), Task 8's env-override precedent.
- 2026-12-17 — Task 11 delivered: 40/40 unit + 14/14 browser. Backstop
  stated as an inspection-only gap (post-guards no known payload reaches
  it). Next: wave 2 rendering hardening (B-1 + B-2 + B-23).
- 2026-12-17 — Task 12 decision owner: B-2 charset — "fix B-2", enforce
  `/^#[a-z0-9-_.#+]{1,20}$/i`, breaking for odd-named rooms (no grandfather).
- 2026-12-17 — Task 12: constant-entity innerHTML sinks kept as-is
  (audited safe, documented); APP.messages cache stays innerHTML — safe by
  escaped outerHTML serialization of text nodes. B-23 guard covers /leave
  too (same parsed[1] crash, found in the sink read).
- 2026-12-17 — Task 12 delivered: 41/41 unit + 19/19 browser. New browser
  checks made abort-tolerant (soft()) so one failure no longer hides the
  rest — red evidence covers every finding. Next: wave 3 fingerprints.
- 2026-12-17 — Task 13 decision-owner calls: fingerprint format = first
  8 hex of sha256(pubKey); scope = persist keys + real TOFU (keys
  regenerate per page load today, so a cross-session cache without
  persistence false-alarms on every reload); plus a logout/clear-identity
  link (verbatim: "give the user a button or link to logout/clear
  identity for a fresh login").
- 2026-12-17 — Task 13: logout clears the FULL identity (cookie + keys +
  fp cache) so a fresh login under the same name doesn't trip its own
  TOFU; no confirm dialog (room passwords are in-memory-only already —
  a misclick is no worse than F5). Stored keys are {p,k}, s dropped.
- 2026-12-17 — Task 13: stale-secret race found (DM inside the 100ms
  coalesced-users window fails MAC at the receiver — pre-existing since
  task 11's coalescer); check waits for users-list propagation; LESSONS
  entry added; permanent fix deferred to wave-4 key versioning. Delivered:
  41/41 unit + 24/24 browser. Next: B-11 then wave 4.
- 2026-12-17 — B-11 delivered (sprinkle): client js-sha256 0.9.0 → 1.1.0
  (npm UMD build); sha256.hmac verified against node reference before
  use; 41/41 + 24/24 green on the swap.
- 2026-12-17 — Task 14 decision-owner calls: "get rid of legacy path and
  just upgrade the format" — NO version field, no v1 decrypt branch, no
  `|| id` fallback (stored history is in-memory and dies with the deploy
  restart; server-concatenated client means both sides update together);
  B-8 bundled ("fix and get rid of legacy path" — 2-byte length prefix).
- 2026-12-17 — Task 14: wire format verified EXTERNALLY — node:crypto
  impl in the browser check decrypts captured wire envelopes (DM exact
  text, binding failures, UTF-8 room key), not a mirror of client code.
  Build repairs: framing split out of cipher() (double-prefix), `||` →
  `!== undefined` for open-room passwords. Delivered: 41/41 unit +
  30/30 browser. Next: wave 5.
- 2026-12-17 — Task 15 decision-owner calls: PBKDF2 = JS over js-sha256
  (crypto.subtle needs a secure context; mechat.io is plain HTTP per N-6
  → green-in-tests/broken-in-prod; JS is sync, no race with the history
  event; N=50k constant) · B-21 enforce membership · B-22 cap 500.
- 2026-12-17 — Task 15: new socket event `room info` (salt lookup,
  ack-wrapped, unrate-limited — O(1) no-broadcast read); join ack carries
  the salt; saltless creation generates server-side (also the fix for
  direct-emit tests after the signature grew an arg — the suite hung on
  the shifted callback until the one-line boundary shift). Delivered:
  45/45 unit + 32/32 browser. og's C3 chain closed. Next: sprinkles.
- 2026-12-17 — Sprinkles: B-7 constant-time MAC; B-24 self-DM once;
  B-9 APP.keys {p,k}; B-10 curve25519 pinned (lineage + checksum, URL
  unrecorded — predates repo history); B-15 cap **pair** (backlog said
  pick one; both, because either alone leaves a reachable rejection —
  server 32836 hex covers the client's 16384-byte cap exactly).
- 2026-12-17 — Board clear: every BACKLOG entry shipped (47/47 unit,
  33/33 browser). Still-open design notes: ratchet/forward secrecy, TLS
  deployment (N-6), receipt spoofing, room join auth beyond H(pass).
- 2026-12-17 — Post-delivery audit (Dec 17, 2026) identified 5 defensive
  hardening items (V-1, V-3, V-6, V-12, V-13) — not critical, but close
  intent gaps. Task 16 contract created (`TASKS/16-security-sprinkle-
  round2.md`); promote from backlog if desired (~45 min effort). Design
  gaps (DG-4 replay protection, DG-5 failed-join rate limit) documented
  for future feature work.
- 2026-12-17 — Task 16 promoted from backlog and built. Three contract
  deviations, each forced by code the contract didn't see: (1) V-1 guard
  scoped to the ROOM branch — the contract's blanket `typeof message.hash
  !== "string"` after the recipient guard would drop every DM (DMs carry no
  hash; existing tests + real client broken); (2) V-3 cap is
  `MECHAT_MAX_ROOMS` env-overridable (default 100) and tested via
  mini-server at cap 3 — the 10-burst join rate limit makes the contract's
  "150 rapid joins" check undrivable (task-8 precedent); (3) V-13 regex is
  `/^[0-9a-f]*$/` not `+` — padXor seeds `hexToByteArr("")` and `+` would
  throw on every encrypt/decrypt.
- 2026-12-17 — Task 16 delivered: 53/53 unit (47 + 6 new: 3 socket V-1/V-3/
  V-12, 3 unit V-6/V-13 in test/security.test.js loading the real client
  scripts in a vm), 33/33 browser. Client unit tests prove pbkdf2Sha256
  still matches node's pbkdf2Sync after the salt guard. Evidence:
  evidence/task16-unit.txt, evidence/task16-browser.txt.
- 2026-12-17 — Round-3 review (efficiency + best practices over the whole
  codebase): findings A-1…A-3 (probe-verified: quadratic padXor 119ms→3ms,
  "NaN characters" precedence bug, /msg indexOf slicing), B-1…B-7, C-1…C-6.
  **B-2 (computeSecrets ECDH caching) explicitly deferred by the decision
  owner** — everything else in scope. Contracts: TASKS/17 (client),
  TASKS/18 (server).
- 2026-12-17 — Task 17 calls: padXor appends blocks instead of re-parsing
  the whole pad (output byte-identical — the pad IS the counter stream;
  proven by a unit test asserting the raw stream + a 16KiB round-trip) ·
  B-1 final design after TWO probe corrections: key = receipt.recipient
  (the processor is always the original sender; its tab is the peer),
  receipts REPLACE the cache entry by id (✗→✓) instead of appending, own
  DMs are cached at send time (they used to ride in on the receipt path
  alone — a receipt lost to an inactive tab lost the message), cache is an
  array of {id, html} capped at 500 (C-6, server-history parity) ·
  C-2 TextEncoder/TextDecoder replace escape/unescape · C-4 util.js becomes
  the shared module (guarded module.exports, curve25519.js precedent) so
  server and bundle run one copy of the hex/timestamp helpers.
- 2026-12-17 — Task 18 calls: socketsByName Map maintained at set-name /
  disconnect (O(1) receipts/DMs/name-checks) · explicit roomHashes/roomSalts
  sweep in leave+disconnect, getRooms() pure, getUsersInRoom always returns
  an array (B-5) · B-6 rules: `type` present ⇒ integer 1–3, cross-branch
  room={2,3} DM={1,3}; `messageid` present ⇒ string ≤64; absent tolerated
  (direct-emit clients — the suite emits a type-1 no-messageid packet) ·
  B-7 next() in the else branch only · B-3 VERSION read is
  __dirname-relative · dead ENV/https/escapeHtml/validateUrl removed ·
  ogaudit.txt + AGENT-NOTE.md moved to evidence/ (historical artifacts),
  engines: node>=26.
- 2026-12-17 — Workspace cleanup (decision owner: squash history, delete
  old artifacts, drop the probes). History squashed to a single commit
  (force push — every commit was from the same day; the trail lives in this
  log + the docs). Removed: TASKS/1–16 contracts + ROADMAP (all waves
  delivered), 50 retired evidence logs (red/green runs, old audits,
  one-off probes), and test/{probe-task10, probe-p8, security-probes,
  verify-og, verify-og2, verify-receipt}.js (findings adopted into the
  live suites; npm test never loaded them). Kept in evidence/:
  crypto-audit.md (the audit record, §8 cross-check), curve25519.sha256
  (the vendored pin — app/js/curve25519.js points at it), and the current
  task17/18 red+green logs. PROJECT.md (was: "socket.io 2.x", "Tests:
  none yet") and README refreshed; living references fixed. CI was green
  on 054ece1 (the commit being squashed).
- 2026-12-17 — Task 19: cyberpunk UI overhaul (decision owner: "blow my
  mind, keep native JS"). Scope: visual only — index.html + app.css
  rewritten, new app/js/fx.js (boot sequence, matrix rain canvas,
  decrypt-scramble, WebAudio blips + snd toggle, UTC clock), server.js
  gains one concat line (fx.js → bundle). fx hooks client functions by
  REBINDING (displayMessage, processMessage, processMessages, selectTab,
  sendTo) so client.js/ui.js stay untouched — tab cache stores final
  text, only the live pane animates; history batches replay quiet
  (FX_QUIET). All test-pinned DOM contracts preserved: ids, tab
  firstElementChild=label, .fingerprint/[data-room]/data-name, message
  row structure, title regex satisfied via meta description. Scramble
  converges ≤750ms and always writes the exact target on the last frame.
  Sound: lazy AudioContext unlocked on first gesture, all blips wrapped.
  Google Fonts (Share Tech Mono/Orbitron) via link, degrades to monospace.
  Evidence: 58/58 unit, 37/37 browser, 13/13 UI probe + mobile probe,
  4 screenshots. Three probe reds were probe bugs (self-/msg predates:
  computeSecrets skips self; tab-switch hid panes from the scrape).
- 2026-12-17 — Task 19 follow-up: sound fix (decision owner: "sound doesnt
  seem to play"). Probe (evidence/snd-probe.js, kept as a reusable probe)
  found two real bugs + one tuning issue: (1) socket listeners captured the
  original processMessage/processMessages refs at client.js load, before
  fx.js rebinding — receive blips never fired; fixed with socket.off/on
  re-registration of the wrappers. (2) sound was not gated by FX_QUIET —
  a 500-message room join would have machine-gunned blips; now silent in
  history replays. (3) gains roughly doubled (0.03→0.06 sends/receives etc.)
  — square wave at 0.03 is nearinaudible. Gates re-run: 58/58 unit,
  37/37 browser; probe shows bob's 520/780Hz receive blips firing,
  ctx running@48k, zero swallowed errors, zero pageerrors.
- 2026-12-17 — Task 20: UI font size +20% via a single root switch —
  `html { font-size: 120% }` scales every rem/em rule (desktop and mobile
  media query together, since mobile sizes are all rem too) plus body's
  one px size bumped by hand 15→18. Chosen over editing ~20 individual
  font-size declarations: two lines, exactly 1.2× everywhere, and future
  size tweaks live in one place. Probed before/after: 16 elements × 2
  viewports all exactly 1.2000.
- 2026-12-17 — Task 21: file transfer (50MB max). Server is a dumb relay
  for file:begin/chunk/ack (stamps `from`, guards, token buckets, strict
  per-transfer seq, ≤8 concurrent sends/socket); everything else E2E like
  a DM: same counter-block cipher (H(fileId‖tag‖k‖secret)) with per-chunk
  HMAC, 64KiB chunks, 16-deep ack window, filename MACed inside the meta
  blob. New app/js/files.js (before fx.js, DG-6 held); MAC ctx carries
  BOTH endpoints after the first cut's one-sided `to` mismatched on the
  receiver. Receiver buffers ≤4 transfers in memory, MAC-verifies before
  decrypt, clickable ⬇ indicator per row. Stated gaps: memory-only (no
  resume), no cancel, DM-only, no rx cleanup after download.
- 2026-12-17 — Task 22: cancel + indicator cleanup. Live indicators are
  click-to-cancel on both sides over a relayed `file:cancel` (filecancel
  bucket; the canceler's server-side send slot frees immediately, so the
  8-cap releases). Cleanup: download click drops the rx entry + indicator;
  a transfer whose peer row vanished is dropped on the next users render.
  Closes two of task 21's stated gaps (cancel, rx cleanup).
- 2026-12-17 — Security audit round 4 (read-only, user-requested): full
  re-read against the round-1..3 record + probe verification
  (evidence/audit2-probe.js → audit2-probe.txt) before adoption. 9 new
  findings A-1..A-9 (evidence/security-audit-2.md); headline: A-1 —
  GET /messages/:room?hash= is a silent, unthrottled H(pass) password
  oracle (~7.4k guesses/s probed); Task 15's PBKDF2 protects the room key
  but not the route's bare-hash gate. One suspected finding DIED on its own
  probe (F-D: /js/:file.js prototype lookup — Express 5 null-prototype
  locals). No fixes contracted yet — report to decision owner.
- 2026-12-17 — Task 25: server hardening (audit round 4). A-1: per-IP token
  bucket (20 burst / 1 per 2s / 429) on /messages/:room + OPENROOMHASH becomes
  PBKDF2("", fixed salt "0"x32) — hardcoded constant, provenance test vs node's
  pbkdf2Sync (no boot-time KDF). A-2: message packets BUILT from an allowlist
  (type/messageid/recipient/message + stamped sender/ts; hash checked not
  copied); receipts normalized, sender server-stamped, routing still by the
  sent sender. A-3s: zero-byte file:begin stores no send state. A-4: messageid
  present ⇒ 64-hex. A-5: CSP/nosniff/frame/referrer headers, x-powered-by off.
  A-8o: socket.io allowRequest origin check (foreign Origin 403; none/same 200;
  node clients unaffected). js-sha256 → devDependencies (server's last npm
  use was the old constant). Knowledge-proof route gate REJECTED: strictly
  weaker than the PBKDF2 wire hash (another bearer credential). 74/74 unit.
- 2026-12-17 — Task 26: client hardening (audit round 4). A-1 wire: /join,
  /msg and /me room branches carry APP.roomKeys[room] as the hash (the value
  already derived pre-join — task 15's synchronous derivation rides it); open
  rooms use OPENROOMSALT (crypto.js) so the flag stays constant. A-3c: abort
  paths and the peer-row-gone drop emit file:cancel (peer rx dies, server
  slot frees). A-6: rx stall timer 120s (re-armed per chunk) + 100MB aggregate
  cap. A-7: filesOnAck window + per-seq uniqueness (no false done/pump from
  ack spam). A-8c: cookie SameSite=Lax (+Secure under https). Deferred:
  Google Fonts self-hosting (ops). Gates: 78/78 unit, 50/50 browser (new:
  A-1 wire-hash cross-check, A-8c cookie), audit2-reverify probe green.
  Test churn: non-hex messageids → mid() hex literals (A-4); the browser
  gate's own "history-msg-1" injection was caught by the new guard mid-run —
  the check proving the check.
- 2026-12-17 — Security audit round 5 (read-only, user-requested, fresh reader):
  10 new findings R5-1..R5-10 (evidence/security-audit-r5.md), all probe-verified or
  inspection-only. Headlines: R5-1 receipt is the only unthrottled socket event
  (probe: 20000/20000 relayed ~5k/s to a named victim); R5-2 no connection cap +
  O(N)×O(N) users/rooms broadcasts (probe: 120 MB serialized per users broadcast at
  N=1000, ~60-120 GB across a teardown burst, 27% of one core sustained); R5-3 room
  name squatting via join-create; R5-4 CSP ws:/wss: unscoped; R5-5 per-IP history
  bucket shared behind a proxy; R5-9 engine.io 1MB payload vs ~131KB protocol max.
  8 hypotheses investigated and rejected — incl. A-8o allowRequest verified LIVE in
  installed deps (socket.io forwards opts → engine.io build/server.js:172, not dead
  code) and name-claim TOCTOU (synchronous check-then-set, no await window). Crypto
  core re-verified clean; vendor pin OK; baseline 78/78 before AND after probing. No
  fixes contracted — report to decision owner; recommended bundle = receipt bucket +
  size cap in allowRequest + maxHttpBufferSize 256KB (~3 lines).
- 2026-12-17 — Production topology (decision owner): mechat.io runs behind
  **nginx**; TLS terminates there and is **live** — no native
  `https.createServer` (`ssl/` is legacy). N-6 closes as an implementation
  item; its tail is R5-5 (`trust proxy` for the hop — PROMOTED to P1: nginx
  is already in prod, so every user shares one history bucket TODAY) and a
  prod-side verification of the already-coded Secure-cookie / CSP-wss
  branches. R5-4 (host-templated CSP) and DG-8 (self-host fonts; the link is
  already `https://`, no mixed content) are no longer blocked on N-6.
- 2026-12-18 — Round-6 efficiency review (code analysis, not probe-verified):
  10 findings E-1…E-10 added to TASKS/BACKLOG.md (P1 = client efficiency
  round 2: E-1 computeSecrets memo — promotes deferred B-2, needs
  un-defer; E-2 users-list no-op guard; E-3 fragment-batched history
  replay; P2 = E-4 join-payload cap decision + E-5 months hoist; P3 =
  E-6/E-7/E-8 hex-table byte-identical bundle; E-10 blinkTab prune is
  bug-adjacent). E-* items follow the LESSONS rule: probe before
  contracting.
- 2026-12-19 — Task 28 (mobile/keyboard one-off cleanup): viewport drops
  `maximum-scale=1, user-scalable=0` (old a93fab6 zoom lock) and mobile
  inputs go 0.7rem→0.85rem (16.3px ≥16px, so focus-zoom is never needed);
  the dd4e394 "android+chromium keyboard idiocy" `preventDefault()` in
  nameInput.onkeyup is removed (keyup is non-cancelable for text
  insertion; chatInput never had it — asymmetry resolved by deletion);
  init() no longer focuses nameInput (fx.js boot finish owns startup
  focus); mobile vh gets dvh fallbacks; #chatInput mobile height
  0.7rem→1.6rem; getCookie returns "" not 0, getUser/getRoom null not
  false, dead getPubKey deleted; blink timer guards closed tabs; mobile
  layout now gated by browser-check M-1..M-5 at 390×844 instead of
  ad-hoc evidence scripts; stale stash@{0} (task-8 prune, superseded by
  task 11 / B-19) dropped. Gates: 78/78 unit, 55/55 browser.
- 2026-12-19 — Dim-text pass: --text-dim #5a6b82 → #7e90aa (~5.9:1 on
  --bg, still dim-family, no clash with --text) + placeholder opacity
  0.8 → 0.9; user call: "dark/dim gray text is too dim". Single variable
  covers every dim site (clock, panelDeco, tabs, server_msg, myUser…).
- 2026-12-19 — Task 29 (mobile two-view): mobile (≤640px) now lands on
  the registry list (62dvh) instead of a 13vh strip; tapping a user/room
  row (createTab) switches to chat view; `‹ registry` back button in the
  chat panelHead returns. Driven by `body[data-view]`, inert on desktop.
  Row spans get tap padding. Gate: M-4..M-7 (list default, tap→chat+DM
  tab, back→list). 78/78 unit, 57/57 browser.
- 2026-12-19 — Task 29 fix: setView("chat") moved out of createTab
  (processMessage auto-opens the server tab, which flipped the view on
  every server message) to the user-action sites — user/room row taps
  and /join + /msg commands. M-8: re-tapping an existing user re-enters
  chat view. 58/58 browser.
- 2026-12-19 — Mobile registry tap targets: user/room rows 0.6rem →
  1rem (19.2px) + 0.6rem vertical padding (~42px rows); fingerprint
  stays 0.8em-relative, UL chip fixed 0.8rem. Gate M-9 (rows ≥16px).
  59/59 browser.
- 2026-12-19 — Task 30: `‹ registry` back button is mobile-only. Root
  cause: its `display:none` rule lived only inside the ≤640px query, so
  desktop rendered a default button. Moved to a base rule (app.css, next
  to .panelDeco); the query keeps only the chat-view re-show. Gate D-1
  (desktop display === none) added; red-checked (inline-block without
  the rule). 60/60 browser.
- 2026-12-26 — Task 31: room wire hash split from encryption key (blah.txt
  Critical). deriveRoomKeys: ONE PBKDF2 master → HKDF "mechat-room-enc-v1"
  (APP.roomKeys, never transmitted) + HKDF "mechat-room-auth-v1"
  (APP.roomVerifiers, sent as `hash`); server stores/compares only the
  verifier; OPENROOMHASH recomputed as the auth verifier; hash must be
  64 lowercase hex and OPENROOMHASH creation normalizes the salt to the
  fixed open salt. Iterations STAY 50k: measured 298 ms at 50k in JS/V8,
  600k would block ~3.6 s per synchronous join — the split, not the
  iteration count, is what removes server decryption access. Breaking
  change accepted (memory-only rooms die with the deploy restart).
- 2026-12-26 — Task 31: failed-join throttling — token buckets per client
  IP (20 burst) and per room (10 burst), 1/6s refill, consumed only on a
  real mismatch and checked before the hash compare (correct verifier is
  also rejected while a bucket is empty: standard lockout tradeoff).
  trust proxy = 1 only in prod env or MECHAT_TRUST_PROXY=1 (dev/test stay
  direct so XFF can't be spoofed); socket IP uses the LAST XFF entry when
  trusted. Hash compares are constant-time (timingSafeEqual). Plaintext
  APP.roomPasses store dropped. Tier 2 (PAKE) and Tier 3 (DM-distributed
  random room key + rekey) deferred — verifier remains a bearer
  credential and ex-members can rejoin with it; stated, not hidden.
