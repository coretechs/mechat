# TASK 25 — server hardening (audit round 4: A-1 throttle, A-2, A-3s, A-4, A-5, A-8o)

- **Task:** Close the server-side findings of the round-4 audit
  (evidence/security-audit-2.md): route throttle + PBKDF2-based room hash
  constant, message/receipt field allowlist, zero-byte file slot, messageid
  charset, security headers, socket origin check.
- **Stage:** DELIVERED (2026-12-17) — 78/78 unit, 50/50 browser, audit2-reverify green

Design calls (documented in DECISIONS.md):
- A-1: room `hash` becomes `PBKDF2(pass, salt)` (= the client's roomKey)
  instead of `sha256.hex(pass)` — server stays hash-opaque; open rooms use a
  FIXED salt `"0"×32` so `OPENROOMHASH = pbkdf2("", FIXED)` stays a constant
  (computed once at boot, cross-checked against node's pbkdf2Sync in tests).
  Knowledge-proof alternative rejected: strictly weaker (another bearer
  credential). Route throttle: per-IP token bucket, capacity 20, 1 per 2s,
  429 on empty; buckets pruned when the map outgrows 1024.
- A-2: the `message` handler builds the stored/emitted packet from an
  allowlist — `type, messageid (only if valid), recipient, message` +
  server-stamped `sender, ts`; `hash` is checked then dropped (both branches).
  Receipts normalize the same way with `sender` STAMPED to socket.name
  (kills receipt routing spoofing); `messageid`/`recipient` passed through
  only when strings ≤64 / strings.
- A-3s: `file:begin` with `size === 0` relays but stores no send state
  (nothing will ever chunk it; slot dies at disconnect otherwise).
- A-4: `messageid` present ⇒ `/^[0-9a-f]{64}$/` (absent still tolerated,
  B-6 precedent).
- A-5: header middleware — CSP (`default-src 'self'; script-src 'self';
  style-src 'self' https://fonts.googleapis.com; font-src https://fonts.gstatic.com;
  connect-src 'self' ws: wss:; img-src 'self' data: blob:; frame-ancestors
  'none'; base-uri 'self'; object-src 'none'`), `X-Content-Type-Options:
  nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: same-origin`,
  `app.disable("x-powered-by")`.
- A-8o: socket.io `allowRequest` — Origin present ⇒ its host must equal the
  request Host; no Origin ⇒ allow (node clients, tools).

## Acceptance criteria

| # | Behavior | Check |
| --- | --- | --- |
| 1 | `/messages/:room` over capacity/refill returns 429; under it, 200/404 as before | http test: 30 rapid GETs → at least one 429, room still readable after bucket refills (test with MECHAT env override if needed) |
| 2 | `OPENROOMHASH` is PBKDF2("", "0"×32); open-room flag in `rooms` broadcast still boolean and correct (open vs locked) | unit test: server constant === node pbkdf2Sync hex; socket test: open join → flag false, password join → flag true |
| 3 | Room message relayed/stored carries only allowlist fields | socket test: message with `evil`/`id`/extra fields → relayed packet keys ⊆ {type,messageid,recipient,message,sender,ts}; history replay likewise |
| 4 | Receipt `sender` is server-stamped; bogus/missing fields normalized | socket test: receipt emitted with `sender: "someone-else"` → delivered to the EMITTER's peer route per stamped name; receipt with junk fields doesn't crash |
| 5 | Zero-byte `file:begin` consumes no send slot | socket test: 9 zero-byte begins (rate: bucket allows 10) then a size-65536 begin relays with no cap message |
| 6 | `messageid` present but not 64-hex → dropped; 64-hex → relayed | boundary test: `"m1"`, 65×`a`, `{}` → dropped; sha256-hex id → relayed |
| 7 | Every HTTP response carries CSP/nosniff/frame/referrer; no X-Powered-By | http test: GET / headers |
| 8 | Origin mismatch on the socket.io handshake rejected; matching/no origin accepted | http test: fetch handshake with Origin evil/same/none |

## Evidence required

| Claim | Evidence required |
| --- | --- |
| criteria 1–8 | `npm test` green log incl. the new tests |
| no regression | full suite (existing 69) green — messageid literals in tests updated to hex64 |

## Boundaries

- Do not touch: client files (task 26 owns client.js/files.js/util.js crypto
  constant consumption), fx.js, index.html, cipher internals, rate-limit
  constants style (keep "strict and simple", constants in server.js).
- Do not redo: B-6/B-18 guards stay (they run before the allowlist).
- Test-literal churn for A-4 is expected: messageid `"m1"`-style → hex64.

## Done when

`npm test` fully green with the new tests in place.