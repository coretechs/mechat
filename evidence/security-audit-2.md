# Security Audit — Round 4 (2026-12-17)

> Full re-read of `app/server.js`, `app/js/{client,crypto,ui,files,fx,util}.js`,
> `index.html`, config, package.json against the round-1..3 record
> (`evidence/crypto-audit.md`, BACKLOG, DESIGN-NOTES) — every already-covered
> item is listed as carried, not re-reported. Every new suspicion was probed
> against the live server before adoption: probe `evidence/audit2-probe.js`,
> output `evidence/audit2-probe.txt`, plus a response-header capture.
> Threat model as round 1: server semi-trusted, peers are other browsers,
> network attacker ⊆ server attacker (N-6: plain HTTP today).

---

## New findings

### A-1 (HIGH, probe-verified) — `GET /messages/:room?hash=` is an unthrottled room-password oracle

Task 15 closed og's C3 rollup with two moves: PBKDF2 for the room **key**, and a
`hash` gate on the history **route**. But the gate it checks is still bare
`H(pass)` — the join credential (R-1) — and the route is plain Express: the
socket events are token-bucketed, HTTP requests are not.

- Probe F-A: room `#probe` password `s3cret`. `?hash=deadbeef` → 404,
  `?hash=sha256("s3cret")` → 200. **500 sequential guesses in 68 ms
  (~7,400/s on loopback)**; a handful of parallel connections scales it.
- The attack is **silent**: socket-side probing (DG-5) posts "[attacker] has
  joined" to the room; this route posts nothing.
- Full chain: guess `pass` → H(pass) → 200 → password confirmed, and the same
  response carries the history ciphertext; the attacker holds `pass`, derives
  `PBKDF2(pass, salt)` (salt is public via `room info`), decrypts everything.
  Reverse direction also: a passive network observer on plain-HTTP already
  sniffs the join hash (it transits every `join room` and room message) and
  gets a **confirmation oracle** for free.
- Severity: High for password rooms with weak passwords (minutes-to-hours for
  a GPU-free loopback-speed dictionary; the 50k-iteration PBKDF2 protects
  nothing here because the guesser never needs it until after the gate).
- DG-5 ("failed-join rate limit") documented the socket half only; this HTTP
  half was in neither audit.
- Fix options (decision owner): per-IP/per-socket token bucket on the route
  (simplest, matches Task 8 style); or make the route demand proof of
  knowledge that isn't the join credential (e.g. gate on `HMAC(roomKey,
  room)` — the client can compute it from the PBKDF2 output, a hash-sniffer
  cannot); or both.

### A-2 (MEDIUM, probe-verified) — message objects relay/stored with no key allowlist

The `message` handler validates `type`, `messageid`, `message`, `recipient`,
`hash` — then stores and relays **the whole object** (`message.sender = ...;
messages[room].push(message)`). Only `message.message` is size-capped.

- Probe F-B: raw client emits a room message with `evil: "E"×200000` and
  `nested: {…}`. The fields survive into room history and are replayed to
  every joiner (`/messages/probe` dump: 200,311 bytes, `evil` intact).
- Impact: memory exhaustion + amplification (500-message history × unbounded
  per-message fields, replayed to each joiner) at the 5/s message rate limit.
  No XSS — the client renders only known fields via textContent (verified by
  reading `createMessage`/cache path; the extra fields are inert).
- Fix: normalize on the server — build the stored/emitted packet from an
  explicit field set (`type, messageid, recipient, hash`, the E2E blob in
  `message`, plus server-stamped `sender, ts`), both branches.

### A-3 (MEDIUM-LOW, probe-verified) — file-send slot leak: zero-byte and abort paths never free server state

`socket.fileSends` entries are deleted **only** in the `file:chunk` handler
(final seq). Two client paths never send a chunk, or never notify:

1. **Zero-byte file**: no chunks exist; the entry lives until disconnect.
   (Client-side, `filesPump` with `total = 0` arms the stall timer and the
   transfer never completes — no ack ever arrives.)
2. **Local abort**: `filesTxAbort` (30s stall, or the `filesRenderAll`
   peer-row-gone drop) calls `filesTxCleanup(id, why, false)` — **notify=false,
   no `file:cancel`** — so the server slot survives too.

- Probe F-F: nine zero-byte `file:begin` sends, then a tenth → "too many
  concurrent file sends (8)". Eight such events (a flaky peer, a cancelled-
  then-restarted upload pattern) brick file sending on that socket until
  reconnect.
- Fix: server — delete the entry at `file:begin` when `size === 0` (nothing
  will ever chunk it) and/or when re-beginning the same id is disallowed;
  client — abort paths emit `file:cancel` (notify=true) so the peer and the
  server slot both release.

### A-4 (LOW, probe-verified) — `messageid` has no charset validation server-side

Boundary rule is "string, ≤64 chars" (B-6). Probe F-C: `messageid` of
`'" onload="x'` relays fine. Consequences are minor today — it lands in the
pad seed (any string works) and in `sr.id` via property assignment (inert) —
but it's the one wire field whose format the server doesn't pin, and it feeds
`getElementById` receipt lookups and DOM ids. The client always emits 64 hex
chars; `FILE_ID_RE` already exists for file ids.
Fix: `/^[0-9a-f]{64}$/` when present (absent stays tolerated per B-6).

### A-5 (LOW-MED) — no security headers, no CSP

Header capture on `/`: no `Content-Security-Policy`, no
`X-Frame-Options`/`frame-ancestors`, no `X-Content-Type-Options`,
`X-Powered-By: Express` leaked. Post-Task-12 rendering is textContent-only,
so CSP is defense-in-depth — but the app has **zero inline script/style**,
which makes a strict policy nearly free:
`default-src 'self'; script-src 'self'; style-src 'self' fonts.googleapis.com;
font-src fonts.gstatic.com; connect-src 'self' ws: wss:; img-src 'self' data: blob:`.
Framing headers kill clickjacking (name-box / logout overlays). One
middleware block in server.js.

### A-6 (LOW) — receiver file buffers: no stall timer, no aggregate cap, no expiry

`FILES.MAX_RX = 4` × 50 MB = **200 MB pinned indefinitely**. TX has a 30s
stall timer; RX has none — a peer that begins 4 transfers and sends nothing
(or trickles) holds the memory until the user cancels or the peer row
vanishes. Requires an E2E-capable peer (`filesOnBegin` drops without the
shared secret), so it's a malicious-peer/bugged-client issue, not anonymous.
Fix: rx stall timer mirroring tx; optional total-buffer cap.

### A-7 (LOW) — `filesOnAck` does not validate seq against the window

Any ack from the peer (`from === t.peer` is the only check) decrements
inflight and pumps. A malicious peer can drive `inflight` to 0 and force a
premature `filesTxDone` (or extra pumping). Sender-side "done" is advisory —
the receiver MACs every chunk independently — so impact is a lying UI, not
integrity. Note for completeness alongside receipt spoofing (C-2 family).

### A-8 (INFO/LOW) — transport/identity hygiene

- **Cookie**: `name` cookie carries no `SameSite`/`Secure` (JS must read it —
  `SameSite=Lax` + `Secure` under TLS are free once N-6 lands).
- **CSWSH**: socket.io has no `allowRequest`/origin check — any website can
  open a socket. No session auth exists to steal, so today's yield is an
  anonymous peer connection; revisit with any auth.
- **Google Fonts**: third-party CSS over plain HTTP — substitutable and a
  tracking vector; degrades to monospace offline. Self-hosting removes it.

### A-9 (INFO) — `compression()` on every response

BREACH/CRIME check: no response today contains a secret alongside
attacker-influenced plaintext — the rooms broadcast carries a `hash: true/
false` **boolean** (Task 15 already de-secreted it), users carry public keys,
history routes gate on the hash *in the query*. Not exploitable now; zlib
pressure is rate-bounded. Flag: re-audit if any future response embeds a
token/hash in the body.

---

## Probed, no finding (this round)

- **`/js/:file.js` prototype lookup** — suspected `app.locals["constructor"]`
  truthy-hit; Express 5's locals are null-prototype. `constructor.js`,
  `tostring.js`, `hasownproperty.js` all 404 (probe F-D).
- **`/messages/:room` hash array param** (`?hash=a&hash=b`) — fails `===`, 404s.
- **Non-hex `message.message`** — stored/relayed (A-2 family) but the client
  decrypt path catches `hexToByteArr`'s throw and renders an error row.
- **Room-info existence oracle** — shape re-confirmed (salt vs null),
  rate-limited, silent-fail — known V-12.
- **`file:chunk` non-hex ct** — server relays (charset unchecked), receiver's
  `fileDecrypt` throws → caught → rx abort. Handled.

## Carried (re-verified by code read, no new information)

K-1 key authentication (TOFU mitigates, TLS half open — N-6) · N-7 name-grab ·
receipt spoofing (A-7 is its file sibling) · DG-4 replay · DG-5 socket-side
join probing (A-1 is the HTTP sibling) · room passwords as bearer H(pass)
(R-1) · private keys in localStorage (Task 13 trade-off) · no forward secrecy
(DG-1) · stale-secret users-broadcast race (Task 13, wave-4 key versioning) ·
`/messages` (server tab) open by design · curve25519 K-3 dead sign path ·
uncaughtException backstop (documented decision).

## Sound (verified this round)

Rendering: every wire-reachable string lands via `textContent`/`dataset`/
property assignment; the `APP.messages` HTML cache is escaped-outerHTML
serialization (selectTab re-parse safe). File-transfer crypto: tag-split pad
domains, both-endpoints MAC ctx, per-chunk MAC + length checks, strict
in-order server seq, hex caps derived not magic, sanitize at both ends.
Pad/ctx string concatenation is unambiguous everywhere (fixed 64-hex
messageId/secret/fileId fields). Room-creation salt validation. Rate-limit
buckets cover every socket event. `hkdfSha256`/`pbkdf2Sha256` shapes correct
(cross-checked against node in the browser gate historically).

---

## Severity summary

| ID | Severity | Status | One-liner |
| --- | --- | --- | --- |
| A-1 | **High** (probe) | new | `/messages/:room?hash=` silent H(pass) oracle, ~7.4k guesses/s, no rate limit |
| A-2 | Medium (probe) | new | message objects stored/relayed whole — arbitrary fields ride into history |
| A-3 | Med-Low (probe) | new | file-send slot leak: zero-byte + local-abort paths never notify the server |
| A-4 | Low (probe) | new | `messageid` charset unpinned server-side |
| A-5 | Low-Med | new | no CSP / framing / nosniff headers; X-Powered-By leaked |
| A-6 | Low | new | rx file buffers: no stall timer, 4×50MB pinned indefinitely |
| A-7 | Low | new | `filesOnAck` accepts any seq from the peer — false done |
| A-8 | Info/Low | new | cookie flags, CSWSH (no origin check), Google Fonts over HTTP |
| A-9 | Info | new | compression() inventory — not exploitable today, revisit rule |

Suggested priority: **A-1** (route throttle or knowledge proof) → **A-2**
(field allowlist, also shrinks history memory) → **A-3** (two-line client
notify + server zero-byte delete) → **A-5** (one middleware block) → A-4,
then A-6/A-7 sprinkles.

---

## Resolution — shipped as Tasks 25/26 (2026-12-17)

| Finding | Fix | Where |
| --- | --- | --- |
| A-1 | Room wire hash becomes **PBKDF2(pass, salt)** — the client's roomKey (same value, derived before the join emit; server stays hash-opaque). Open rooms join with the FIXED salt `"0"×32`, so `OPENROOMHASH = PBKDF2("", salt)` stays a constant (hardcoded in server.js + crypto.js, provenance cross-checked in security.test.js against node's pbkdf2Sync). Plus a **per-IP token bucket** (20 burst, 1/2s, 429) on the route. Knowledge-proof gate rejected: strictly weaker — another bearer credential. Post-fix probe: 500 PBKDF2 guesses → 481×429 (evidence/audit2-reverify.txt). | server.js, client.js, crypto.js |
| A-2 | Message handler **builds** the stored/emitted packet from an allowlist (`type, messageid, recipient, message` + stamped `sender, ts`; `hash` checked, never copied). Receipts normalized the same way, `sender` server-stamped (routing still by the sent sender). | server.js |
| A-3 | Server: zero-byte `file:begin` relays but stores no send state. Client: abort paths (`filesTxAbort`, peer-row-gone drop) emit `file:cancel` — peer rx dies and the server slot frees. | server.js, files.js |
| A-4 | `messageid` present ⇒ `/^[0-9a-f]{64}$/` (absent still tolerated). | server.js |
| A-5 | Header middleware: CSP (strict — the app has zero inline script/style), nosniff, X-Frame-Options DENY, Referrer-Policy, `x-powered-by` off. | server.js |
| A-6 | RX stall timer (120s, re-armed per chunk) + 100MB aggregate rx cap with status rejection. | files.js |
| A-7 | `filesOnAck` window + uniqueness: one decrement per seq ever, acks outside `[seq−18, seq)` ignored. | files.js |
| A-8 | Cookie `SameSite=Lax` (+`Secure` under https). Socket origin check (`allowRequest` — foreign Origin 403, none/same 200). **Deferred:** self-hosting Google Fonts (ops choice). | util.js, server.js |
| A-9 | No code change (revisit rule documented above). | — |

Gates: 78/78 unit (69 + 9 new: A-1 flag/throttle/reverify, A-2 relay+receipt,
A-3s, A-4 ×2, A-5, A-8o, provenance) + 50/50 browser (48 + A-1 wire hash +
A-8c cookie). js-sha256 moved dependencies → devDependencies (the server's
last npm use was the old OPENROOMHASH; the client keeps its vendored copy).

Test-literal churn: every non-hex `messageid` in the suites became a 64-hex
`mid()` value (A-4). One test-literal caught by the new guard mid-delivery:
the browser check's history injection ("history-msg-1") — the guard doing its
job on the gate itself.