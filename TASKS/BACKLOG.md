# BACKLOG

> Proposed fixes from audits and task findings. One entry per fix; finding
> IDs referenced `evidence/crypto-audit.md` unless noted (N-* came from the
> external ogaudit cross-check, probe-verified at delivery; those working
> logs were retired in the workspace cleanup — crypto-audit.md §8 keeps the
> cross-check summary). Promote an entry to a task contract
> (templates/TASK.md) when it is scheduled.

## OPEN — round 5 (2026-12-17; findings R5-* from evidence/security-audit-r5.md)

### P0 — availability bundle (probe-verified; ~3 lines, one server task)

- **R5-1. Rate-limit `receipt`** — the only socket event with no bucket.
  Add `receipt: { capacity: 20, refillPerSec: 10 }` (a client emits one per
  received DM) and enforce in the `socket.on("receipt")` handler, silent-drop
  shape (file:chunk precedent). Probe: 20000/20000 relayed at ~5k/s today.
  - Gate: socket test — 500 rapid receipts, only bucket-many reach the
    target, server + target alive.
- **R5-2. Cap concurrent connections** — no connection limit exists; every
    set-pubkey/disconnect ships the O(N) users list to all N sockets (probe:
    120 MB serialized per broadcast @ N=1000). In the existing (verified-live)
    `allowRequest` hook: reject with `callback(null, false)` when
    `io.sockets.sockets.size >= MAX_SOCKETS` (constant, env-overridable like
    its siblings, default ~500).
  - Gate: socket test with `MECHAT_MAX_SOCKETS=3` — 4th connect refused,
    established sockets undisturbed; default-cap test omitted (undrivable).
- **R5-9. `maxHttpBufferSize: 256 * 1024`** — engine.io default 1 MB vs the
    ~131 KB protocol max leaves a ~2 ms JSON-parse per junk packet per socket.
  - Gate: socket test — 300 KB junk packet dropped, 131 KB file:chunk
    still relays (file-transfer suite covers the real path).

### P1 — decision + cheap

- **R5-3. Room squatting policy (decision owner picks)** — join-create lets a
    named attacker reserve up to 100 room names/socket with their own hash
    (probe-verified: locked room appears list-wide, blocks creation until
    they leave). Options: (a) do nothing (nuisance-level, rate-limited);
    (b) server-wide room cap (e.g. 500) so squatting can't scale;
    (c) server-tab system line on room creation (visibility).
- **R5-4. Host-templated CSP** — `connect-src 'self' ws: wss:` allows
    WebSocket to any host. Build from `req.headers.host` (the same value
    A-8o already trusts): `connect-src 'self' ws://<host> wss://<host>`.
    - Gate: HTTP test — header carries the request host (http + https).
- **R5-5. `trust proxy` for the nginx hop — PROMOTED from P2 (live in
    prod today)** — production runs behind **nginx** (TLS terminated there,
    2026-12-17) and trust-proxy is unset, so `req.ip` is nginx for every
    request: all users share one 20-burst/1-per-2s history bucket and the
    A-1 oracle throttle degrades to global. `app.set("trust proxy", 1)` (the
    single hop); nginx must REPLACE `X-Forwarded-For` (not append, which
    leaves a spoofable tail); bucket stays keyed on `req.ip`. Document
    bucket keying either way.
    - Gate: socket/HTTP test — with XFF from the trusted hop the bucket keys
      on the forwarded IP; without the header it keys on the socket address.

### P2 — nginx/TLS tail

- **N-6 — CLOSED (2026-12-17, decision owner):** production runs behind
    **nginx**; TLS terminates there and is **live**. No native
    `https.createServer` (`ssl/` is gitignored legacy). Remaining is
    verification, not code (prod-side): the Secure-cookie branch is active
    under https (task 26 A-8c), the CSP `wss:` path is served, websocket
    upgrade is proxied. R5-5 moved to P1 (degrades prod today); R5-4 and
    DG-8 are no longer blocked on it.
- **DG-8. Self-host fonts** — no longer waits on N-6; the fonts link is
    already `https://` (no mixed content). Self-host to drop the third-party
    dependency — schedule when convenient.

### P3 — hardening when touched (unscheduled)

- **R5-8. `socketReady()` on `room info`** — anonymous sockets can probe room
    existence/salt today; one line closes it (DG-5 family).
- **R5-10. `filecancel` bucket 10 → 16** — a mass-cancel can emit 12
  (8 tx + 4 rx); two drops today leak a send slot until disconnect and a
  peer rx until the 120 s stall. One constant.
- **R5-6. `historyBuckets` cap** — prune only runs past 1024 entries; add an
  insertion-time cap (e.g. evict oldest at 4096). Multi-source-IP only.
- **R5-7. TOFU change policy (behavior change, decision)** — on fingerprint
    change the client warns once then re-caches the NEW key, letting a
    name-grabber poison the cache against the real owner. Alternative: keep
    the old fingerprint until an explicit "trust new key" gesture.
- **B-2 (deferred by decision owner, round 3)** — computeSecrets ECDH cache;
    efficiency only, listed for completeness. → Promoted as **E-1** (round 6);
    ship it only when the decision owner un-defers.

### Design gaps — protocol-scale (not bugs; scheduled only on decision)

- **K-1-low. Low-order-point pubkey rejection** (deferred wave 4) —
  `validPubKey` rejects only the all-zero point. A first-connection MITM
  supplying a small-subgroup pubkey makes the "shared secret" a value
  anyone can compute → those DMs are decryptable by everyone. Needs the
  curve math on both ends (multiply by cofactor / reject Z ∈ small-subgroup
  set). **Outranks all round-5 items in crypto severity.**
- **DG-1. Forward secrecy** — Double Ratchet; 24–36 h, wire change.
- **DG-4. Replay protection** — a captured (messageid, ct) re-relays and
  re-decrypts; needs per-conversation sequence/last-id state in the MAC
  context.
- **DG-7. Room hash = bearer credential** — TLS (live at nginx, so sniffing
  needs a MITM position) and a challenge-response history gate are the
  structural closes.
- **Receipt authenticity** — receipts are spoofable (documented); MACing
  them under the conversation secret is a small protocol add if it ever
  matters beyond the cosmetic ✓.

## OPEN — round 6 efficiency review (2026-12-18; findings E-* from code analysis, NOT probe-verified — probe before contracting, per LESSONS)

### P1 — biggest client-side wins (one task: "client efficiency round 2")

- **E-1. Memoize `computeSecrets` (= promote deferred B-2)** — `ui.js:167`:
  every users broadcast (fires on every connect/disconnect/pubkey cluster)
  re-derives curve25519 for ALL users. Cache pubkey-hex per name
  (`APP.secretsFor`), derive only changed pairs → O(changes). ⚠️ Was
  explicitly deferred by the decision owner in task 17 — needs un-defer.
  - Gate: browser check — secret count stable across a no-op users
    broadcast; spy on curve25519.sharedSecret (0 calls when nothing
    changed, 1 when a key changes).
- **E-2. Skip `updateUsers` rebuild when the list is unchanged** —
  `ui.js:97`: full `innerHTML=""` rebuild + re-fingerprint + TOFU-cache
  localStorage write on every event. Cheap guard: serialize {name,pubKey}
  pairs, compare, bail if identical. Kills most rebuilds (users events fire
  on no-op clusters) and stops resetting row hover state.
  - Gate: browser check — DOM node identity stable across a duplicate
    users event; list still rebuilds when it changes.
- **E-3. Batch history replay rendering** — `client.js:272` + `:197`:
  joining a 500-message room forces a layout per message
  (`displayMessage` reads `scrollHeight` each time). Accumulate the batch
  in a DocumentFragment, one scroll at the end. Must live in
  processMessage/displayMessage so the fx.js rebind chain (DG-6) survives.
  - Gate: browser check — 500-message join renders, scroll pinned, fx
    quiet-replay intact; timing before/after recorded.

### P2 — decision + cheap constants

- **E-4. Cap or paginate the join history payload (decision)** —
  `server.js:509`: `socket.emit("messages", messages[room])` ships up to
  500 × 32KB hex ≈ 16MB worst case, decrypted synchronously on the client
  (one-tick freeze vector). Options: replay only the most recent N (e.g.
  100), or leave and document. Behavior change — decision owner picks.
- **E-5. Hoist the months map in `getFormattedUTCTimestamp`** —
  `util.js:15`: object rebuilt per call, per message, both sides. One line.

### P3 — hex hot paths (separate task, byte-identical proof required)

- **E-6. Lookup-table hex conversion** — `util.js:43` (`byteArrToHex`) +
  `:56` (`hexToByteArr`): per-byte concat/parseInt. A 256-entry table is
  output-identical and speeds every cipher path + file transfer (chunks
  round-trip hex twice per side). util.js is shared with the server →
  task-17-style byte-identical cipher test gates it.
- **E-7. `filePad` per-byte parseInt** — `files.js:44`: ~52M parseInts for
  a 50MB transfer per side. Subsumed by E-6's table (same helper shape);
  `fileDecrypt`'s re-serialize (`files.js:65`) is inherent to the wire
  format — note only.
- **E-8. `padXor` preallocated pad** — `crypto.js:55`: `concat` in a loop
  still copies per block (better than the old re-parse, task 17 A-1).
  Prealloc a Uint8Array. Capped at 16KiB messages → low priority.
- **E-9. Debounce the matrix-rain resize** — `fx.js:49`: resize reallocs
  the canvas per event. Rare in practice; note-only unless touched anyway.

### Bug-adjacent (fold into the P1 task)

- **E-10. Prune `blinkTab` on closeTab** — `client.js:251`/`:451` +
  `ui.js:82`: a pending blink for a closed tab throws
  (`getElementById` → null → `.firstElementChild`) in the 1s interval,
  forever, once per tick. Delete the key in closeTab (or null-guard).
  - Gate: browser check — close a tab mid-blink, no console errors over
    several ticks.

## Status — 2026-12-17 (all entries below shipped; Task 16 delivered; round-3 review shipped as Tasks 17–18)

**Completed entries** (shipped, probe-verified, CI-gated):

| Entries | Where |
| --- | --- |
| B-0a, B-0b, B-18, B-19, B-20 | Task 11 — socket boundary (`TASKS/11-socket-boundary.md`) |
| B-1, B-2, B-23 | Task 12 — rendering (`TASKS/12-rendering.md`) |
| B-3 | Task 13 — key fingerprints (`TASKS/13-key-fingerprints.md`) |
| B-4, B-5, B-8, B-16 | Task 14 — wire format v2 (`TASKS/14-wire-format-v2.md`) |
| B-6, B-17, B-21, B-22 | Task 15 — room KDF + history auth (`TASKS/15-room-kdf-history-auth.md`) |
| B-7, B-9, B-10, B-11, B-15, B-24 | sprinkles (see commits) |
| V-1, V-3, V-6, V-12, V-13 | Task 16 — security sprinkle round 2 (`TASKS/16-security-sprinkle-round2.md`) |
| A-1…A-3, B-1, C-1…C-6 (client) | Task 17 — client efficiency fixes (`TASKS/17-client-efficiency-fixes.md`) |
| B-3…B-7, C-2…C-4 (server) | Task 18 — server internals cleanup (`TASKS/18-server-internals-cleanup.md`) |

Round-3 review items are from the Dec 17 2026 efficiency/best-practices
review (not an audit); **B-2 (computeSecrets ECDH cache) deferred by the
decision owner**.

**Design gaps** (documented, not bugs — revisit on feature expansion):

| Gap | Description | When to revisit |
| --- | --- | --- |
| **DG-4** | No replay protection | If message integrity beyond MAC is needed |
| **DG-5** | No failed-join rate limit | If room passwords become real attack surface |
| **N-6** | No TLS (plain HTTP) | ~~Ops decision~~ **Closed 2026-12-17:** nginx TLS live in prod; tail = R5-5 trust-proxy |
| **DG-1** | No forward secrecy | If "strangers" feature added (ratchet design) |

## P0 — Server-killers (remote DoS, probe-verified, one-liners)

### B-0a. Guard the receipt handler — finding N-3
- One line: `let s = getSocketByName(receipt.sender); if(s) s.emit(...)`.
  Probe-verified: unknown sender → `s.emit is not a function` → **process
  exit**. Remote, any named client, zero effort.
- Gate: socket test — receipt from unknown sender, server survives.

### B-0b. Validate pubkeys as byte arrays — finding N-2
- `setSocketPubKey`: require `Array.isArray(pubKey)`, every element an
  integer 0–255 (rejects the 32-char string AND the NaN array that kills
  the server in `byteArrToHex`). Also reject degenerate DH outputs while
  at it (zero/low-order Z).
- Gate: socket tests — string pubkey rejected, NaN array rejected + server
  alive, valid key still accepted.

### B-18. Harden the socket boundary — findings T-1, T-2 (+ family)
- The pattern behind every P0 crash: **no input validation at the socket
  boundary**. One fix covers the family:
  - `const ack = typeof next === "function" ? next : () => {}` wrapper for
    all four ack-style events (set name, set pubkey, join room, leave room)
    — kills T-1 (ack-less emit) everywhere, probed at two sites, same
    shape at four.
  - `message` handler: `typeof message.recipient === "string"` guard —
    kills T-2.
  - `join room`/`leave room`: string guard on `room` before `.substring`.
  - Belt-and-braces (optional, decision owner): a top-level
    `process.on("uncaughtException")` log-and-continue as the last line of
    defense — a chat server should not die on one bad packet.
- Gate: socket tests — ack-less emit on each event, missing recipient,
  non-string room: all rejected/dropped, server alive.

## P1 — Rendering XSS (probe-verified, no crypto redesign needed)

### B-1. Escape message content at render time — finding X-1
- `createMessage` (ui.js:250): `t.innerHTML = message.message` →
  `t.textContent = message.message` (message text is never intentionally
  HTML; line breaks come from the `<br>` siblings already).
- Audit the other innerHTML sinks while there: ui.js:242/246 (sender — safe
  today via server-side name validation, but escape anyway so the safety
  doesn't depend on a server-side rule), ui.js:18/47 (tab names → B-2).
- Gate: browser check extended with an XSS probe (send `<img src=x onerror>`
  as chat text; assert it renders as text, no element).

### B-2. Validate room names server-side + escape tab names — finding X-2
- Server: apply a charset rule to room names on join (same spirit as
  `validNameFormat`, e.g. `^[a-z0-9-_#+.]{1,20}$`); reject with the existing
  type-4 pattern. **Breaking-change note:** existing rooms with odd names
  stop being joinable — accept or grandfather before merging.
- Client: `createTab` name → `textContent` (keeps `t.id` as-is; getElementById
  tolerates anything — finding X-5 noted for future querySelector users).
- Gate: socket test (raw-socket join with `<svg…>` rejected), browser check
  (crafted name renders as text).

## P2 — Key authentication (design gap, biggest crypto impact)

### B-3. Key fingerprints / safety numbers — findings K-1, N-6, N-7
- Display a short fingerprint of each peer's pubkey (e.g. first 8 hex of
  H(pubKey), or a 3-word emoji code) in the user list; users compare out of
  band on first contact.
- TOFU cache: remember name→pubKey fingerprints (localStorage); warn on
  change. Server already broadcasts pubkeys with every users event, so the
  data is all client-side.
- Threat notes from the cross-check: fingerprints cover server-substitution
  but **not network MITM** — that half needs TLS (N-6: `https` module
  imported, unused; client uses `location.protocol`). And name-grabbing a
  disconnected user inherits their conversations (N-7) — fingerprints make
  the grab visible only after the fact.
- Gate: browser check asserts fingerprint element renders and is stable
  across reloads.

## P3 — Cipher hardening (wire-format changes; version them)

### B-4. Counter-based pad + context binding + real MAC key — findings C-1, C-2, N-1
- Pad: `H(messageId ‖ counter ‖ secret)` blocks instead of the uncountered
  chain (removes the two-time-pad failure mode structurally). Note: og rates
  the current chain "done well"; C-1 is the missing *structural* guarantee —
  disagreement documented in the audit §8.
- MAC: HMAC-SHA256 (bundled js-sha256 ships `sha256.hmac`) with the secret
  as a **UTF-8-encoded key** — not `hexToByteArr(secret)`, which mangles
  room passwords to zero bytes (N-1, probe-verified: "P@ssw0rd!" → five
  zeros; "zzzz"/"yyyy" collide). Bind `recipient ‖ type ‖ messageid` into
  the MAC input (kills ciphertext portability across conversations/rooms).
- **Wire format change** → new message version field or new type; old
  messages in room history must still decrypt (keep the legacy path like
  Task 5's `|| id` fallback). Decision owner: worth the complexity now?
- Gate: round-trip tests for both versions + legacy-history decryption
  (mirror Task 5's browser check).

### B-5. HKDF for the DH secret — finding K-2
- `secret = HKDF(Z, salt=messageIds?, info="mechat-dm-v2")` instead of bare
  `sha256.hex(Z)`. Node side: not needed (server never derives). Client:
  small HMAC-SHA256 helper over the existing js-sha256.
- Bundles naturally with B-4 (same wire change).

### B-6. Room password: salted KDF — findings R-2, C3 (og rollup)
- og's Critical C3 is the chain: unauthenticated `GET /messages/:room` +
  raw-password encryption + unsalted single SHA-256 → **offline dictionary
  at SHA-256 speeds** for anyone who fetches history.
- Salted KDF: `PBKDF2(pass, roomSalt, N)` via WebCrypto (available in
  browser); store/compare salted hash per room; encrypt with the derived
  key. Room salt = random from first joiner (or room name as cheap salt).
- Pair with B-17 (auth on /messages/:room) — the KDF alone doesn't stop
  the fetch.
- Interacts with B-4's versioning. Unsalted-hash rooms keep the legacy path.

### B-17. Authenticate /messages/:room — finding C3
- Room history endpoint currently returns full ciphertext history with no
  auth (server.js:233-237). Require the room hash (or a join-state proof)
  to read history. Same class: `/messages` (server tab) is unauthenticated
  by design — document it.
- Gate: HTTP test — no-auth read rejected, with-hash read OK.

## P4 — Small, independent (each shippable alone)

### B-19. Fix the dead disconnect prune — finding T-3
- Probe P8: `socket.rooms` is empty inside the disconnect handler (socket.io
  4 deletes from the adapter first) — Task 8's prune iterates nothing.
  Track joined rooms per socket (`socket.joinedRooms = new Set()`, add on
  successful join, delete on leave) and iterate that in disconnect.
- Gate: socket test with the prune observable — join, disconnect, rejoin
  with a hook that proves deletion (e.g. MECHAT_MAX-style instrumentation
  or inspect via a debug endpoint the test adds).

### B-20. Rate-limit set pubkey — finding T-4
- Add a `pubkey` bucket (e.g. 5 burst, 1/6s) and enforce in the
  `set pubkey` handler; also consider coalescing the `users` broadcast
  like `broadcastRooms` does.
- Gate: socket test — 30 emits → ≤ bucket + refill users events.

### B-21. Room membership check on room messages — finding T-5
- Require `socket.rooms.has(room)` in the message handler's room branch
  (hash check alone admits anyone who learned the password).
- Decision note: is "anyone with the hash can post" a feature? Rooms are
  hash-authenticated anyway — probably enforce membership; ask the
  decision owner if unsure.
- Gate: socket test — non-member with correct hash: dropped.

### B-22. Cap room history — finding T-7
- Wire the dead `HISTORY = 50` constant (or pick a sane cap, e.g. 500 like
  the server tab) — splice oldest in the room-message push path.
- Gate: socket test — cap holds under a paced burst.

### B-23. Client command guards — finding T-8
- `/join` and `/msg` with no argument: guard `parsed[1]` before use, fall
  into the default error branch. Client-only, trivial.

### B-24. Self-DM double delivery — finding T-6
- `if(recipient === socket) socket.emit(...) else { socket.emit(...); recipient.emit(...); }`
  — or compare ids. Cosmetic + duplicate receipts.

### B-7. Constant-time MAC compare — finding C-3
- Byte-loop XOR-accumulate compare in `decryptMessage` instead of
  `toString() ===`. Ten lines, no wire change.

### B-8. Remove `.trim()` — finding C-4
- Whitespace-corrupting trim in `decryptMessage`; strip the pad-space
  suffix by length instead (cipher knows the plaintext length only if the
  sender encodes it — check what the pad-32 fill implies for round-trip).
  May need a length prefix → bundles with B-4 if so.

### B-9. keygen without signing scalar + trim bundle — findings K-3, K-4
- Call `core(P, null, k, null)`-equivalent in keygen (patch the vendored
  file — see B-10 for pinning) or accept `{p, k}` and drop `s` from
  APP.keys immediately (pure client change, no wire impact).

### B-10. Pin the vendored curve25519 — finding K-5
- Add a header: source (Matthijs van Duin 2006, public domain, via the Nxt
  port lineage), fetched-from URL, date, sha256 of the file. Commit the
  checksum. Zero code change.

### B-11. Unify js-sha256 — finding H-1
- Client: bump the bundled js-sha256.js to 1.1.0 to match the server dep
  (same API surface used: `.hex`, `.digest`, and `.hmac` once B-4 lands).
  Gate: full suite + browser.

### B-15. Length cap mismatch — finding N-4
- Server caps hex length at 16384 (= 8192 bytes); client caps input at
  16384 chars — multibyte UTF-8 over ~4K chars encrypts past the cap and
  is silently rejected (probe-verified). Pick one: raise the server cap to
  32832 (= 16384 bytes + 64 hex MAC) or cap client chars by byte length.
  Gate: socket test with a multibyte 8K-char message.

### B-16. Encrypt /me — finding N-5
- type-3 messages skip encryption entirely (client.js:118-128): /me actions
  are cleartext on the wire and in room history. Encrypt like type-1/2 and
  decrypt on receive; or accept plaintext and document it. Bundles with
  B-4 if the version field lands.

## Later / note-only (no entry needed yet)

- R-1/R-3 (hash-is-password, hash on every message): design consequences of
  the current scheme; revisit only if rooms get real auth.
- Receipts are spoofable (any client can emit a receipt for any messageid) —
  cosmetic trust level; fine for a personal deployment. (N-3 is the crash
  half, now in P0; the spoof half stays here.)
- `/messages` (server tab) is unauthenticated history read — same class as
  R-1; B-17 covers the room endpoint.
- No forward secrecy: session keys live as long as the page; a compromised
  key decrypts that session's messages. Ratchet = the big one, if ever.
- Stale in og's report: socket.io 2.x / request / fs / 21 npm vulns —
  already fixed on HEAD by Tasks 2–3 (audit: 0 vulns, socket.io 4.8.4).
- Dead constants on re-read (task 10): `HISTORY = 50` (→ B-22),
  `ENV` (config value never used — drop when convenient), `https` import
  (→ B-3/N-6 notes).