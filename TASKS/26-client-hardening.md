# TASK 26 — client hardening (audit round 4: A-1 wire hash, A-3c, A-6, A-7, A-8c)

- **Task:** Close the client-side findings of the round-4 audit: room hash on
  the wire becomes the PBKDF2-derived room key, file-transfer abort paths
  release server slots, rx buffers get a stall timer + aggregate cap, acks
  get a window check, the name cookie gets flags.
- **Stage:** DELIVERED (2026-12-17) — 78/78 unit, 50/50 browser, audit2-reverify green

Design calls:
- A-1 (wire): `/join` sends `hash = APP.roomKeys[room]` (the PBKDF2 output
  already derived synchronously before the join emit — task 15); new rooms
  with `pass === ""` use the FIXED salt `"0"×32` (exported from crypto.js as
  `OPENROOMSALT`), so open rooms keep the constant-hash flag. `/msg` and
  `/me` room branches send `hash = APP.roomKeys[recipient]` instead of
  `sha256.hex(roomPass)`. DM branches unchanged (server ignores hash on DMs).
- A-3c: `filesTxAbort` notifies (cancel → peer rx dies + server slot frees);
  the `filesRenderAll` peer-row-gone drop emits `file:cancel` too.
- A-6: rx stall timer (120s without a chunk → abort + notify) and an
  aggregate in-flight cap (100MB across rx entries; begin over cap → status
  rejection).
- A-7: `filesOnAck` accepts only unseen seqs within
  `[t.seq - WINDOW - 2, t.seq)` — forged/duplicate acks can neither pump nor
  falsely complete.
- A-8c: `setCookie` adds `SameSite=Lax` always and `Secure` when the page is
  https.
- Deferred (stated, not built): self-hosting Google Fonts (ops choice),
  knowledge-proof route gate (rejected design, see task 25).

## Acceptance criteria

| # | Behavior | Check |
| --- | --- | --- |
| 1 | Joining a password room puts the PBKDF2 key on the wire as `hash`; node-side cross-check decrypts a room message with `pbkdf2Sync(pass, salt)` and the wire hash equals it | browser check: intercept/derive — node computes pbkdf2Sync(pass, salt from room info) and compares to the hash the client sent (readable from APP.roomKeys / wire capture); existing room-decrypt cross-check keeps passing |
| 2 | Open room (`/join #room` no password) joins with fixed salt + constant hash; second client joins the same open room and decrypts history | browser check: two pages, open room, node-side hash === OPENROOMHASH constant |
| 3 | Cancel/abort of a transfer emits `file:cancel` | browser or unit: stalled/aborted send produces a cancel (F-check via probe or files.js vm test) |
| 4 | Stalled rx aborts after the timer and the aggregate cap rejects oversized begins | files.js logic test (vm, like security.test.js): fake timers or short-circuited constant |
| 5 | Forged acks (duplicate/out-of-window seq) neither pump nor complete | files.js vm test: ack spam on a tx → inflight not driven to 0 falsely |
| 6 | Name cookie carries SameSite=Lax (+Secure under https) | browser check: context.cookies() sameSite assertion |
| 7 | No observable regression: DM/room/file round-trips, receipts, fingerprints | existing 48 browser checks + full unit suite |

## Evidence required

| Claim | Evidence required |
| --- | --- |
| 1–7 | `npm test` + `npm run test:browser` green logs |
| A-1 chain closed | probe re-run: audit2-probe variant — route hash is now PBKDF2-based + throttled (evidence output) |

## Boundaries

- Do not touch: server.js (task 25), cipher internals, fx.js hooks,
  index.html, Android keyboard workarounds, curve25519/js-sha256.
- Do not redo: task 15's synchronous-derivation-before-join-emit design
  (the wire hash rides on it, not beside it).

## Done when

`npm test` and `npm run test:browser` fully green, probe re-run filed.