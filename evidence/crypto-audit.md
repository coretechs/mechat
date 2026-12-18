# Crypto Audit — mechat.io (2026-12-17)

> Task 9 (TASKS/9-crypto-audit.md). Read-only audit of the E2E crypto
> implementation with verified findings; proposed fixes live in
> `TASKS/BACKLOG.md`. Probes: `evidence/probe-xss.js` +
> `evidence/probe-xss-results.txt`.

Threat model assumed: client-server chat over socket.io; the **server is
semi-trusted** (it sees ciphertexts, room hashes, names, pubkeys — it is the
distribution point for everyone's public keys). Peers are other browsers.
Network attacker ⊆ server attacker.

---

## 1. Cipher (`app/js/crypto.js` — `cipher`, `encryptMessage`, `decryptMessage`)

A SHA-256-based stream cipher: keystream = H(messageId ‖ secret), extended by
H(messageId ‖ previous block) until long enough; XOR with message bytes
(space-padded); then a 32-byte MAC = H(ciphertext ‖ secret) appended.

**Findings:**

- **[C-1] Keystream is a hash chain with no counter — reuse on (messageId,
  secret) collision is a two-time pad.** messageId comes from the per-page
  chain (see §3), secret from DH or the room password. Two messages from the
  same page session with the same messageId XOR to the same pad. Probability
  is negligible *per design* (chain never repeats), but nothing structurally
  prevents it: no counter, no domain separation between DM and room use of
  the same secret. Impact: plaintext recovery of two messages. **Medium.**
- **[C-2] MAC is H(ct ‖ secret), not a keyed MAC (no HMAC, no EtM key
  separation).** SHA-256 of a concatenation is fine *as* an EtM construction
  (secret acts as key only if you accept the naive composition), but it's
  unkeyed-hash-with-appended-secret: equivalent security for a random secret,
  weaker justification. More importantly the MAC **doesn't bind the
  recipient, sender, room, or type** (no AAD): a ciphertext+MAC is
  portable across conversations — an attacker (or malicious server) can
  re-deliver a room ciphertext into a DM tab (or vice versa) if the secret
  matches (room password rooms make this concrete: same room password in two
  rooms → messages are interchangeable between them). **Medium.**
- **[C-3] MAC comparison is not constant-time.**
  `macBytes.toString() === macDigest.toString()` (crypto.js:64) compares
  comma-joined strings, exiting early on first differing byte. Browser-side
  timing oracle for a remote attacker is impractical (network jitter), but
  it's a free fix. **Low.**
- **[C-4] `.trim()` after decryption corrupts trailing/leading whitespace.**
  `byteArrToUTF8Str(...).trim()` (crypto.js:65) — a message ending in spaces
  silently loses them; a message that is *only* spaces decrypts to "".
  Correctness bug in the crypto path, not just cosmetic. **Low.**
- **[C-5] Keystream padding leaks length semantics only.** Cipher pads
  missing bytes with 32 (space) — combined with C-4 this is consistent but
  means ciphertext length == plaintext length exactly (fine) — no finding
  beyond C-4. **Info.**

## 2. Key exchange (`curve25519.js`, `generateKeys`, `getSharedSecret`)

Vendored **Matthijs van Duin's Curve25519 (2006, public domain)** — the
header names him and D.J. Bernstein; same family as the Nxt `curve25519.cpp`
port (the `recip` chain comment matches nxt_crypto_js verbatim). Exports
`keygen`, `sharedSecret`, plus unused `sign`/`verify` (EC-KCDSA).

- **[K-1] No authentication of public keys — server/Man-in-the-middle can
  substitute keys.** The server is the pubKey distribution point
  (`set pubkey` → `users` broadcast). A malicious server (or anyone who can
  win a name race) substitutes their key; both sides compute a shared secret
  with the attacker and neither notices. **No key fingerprinting, no safety
  numbers, no TOFU cache.** This is the classic E2EE-chat gap and the
  highest-impact finding in the audit. Impact: full DM decryption by an
  active attacker. **High (design).**
- **[K-2] Single-shot KDF: secret = H(Z), no HKDF, no context/domain
  separation.** `getSharedSecret` = `sha256.hex(Z)` (crypto.js:50). The raw
  Montgomery u-coordinate is fine to hash once (256-bit output from a
  ~128-bit-strength curve point), but the same value is used as: the DM
  cipher secret, the MAC secret, and — for rooms — the *room password* is
  the cipher+MAC secret directly. No info-theoretic break; standard practice
  says HKDF with context labels. **Low-Medium (design).**
- **[K-3] keygen always computes `s` (signing scalar) — data-dependent
  timing on a path the app never uses.** `keygen(seed)` calls
  `core(P, s, k, null)` with non-null `s`; the file's own warning (line 842)
  says that path is data-dependent-timing. mechat never signs, so the leaked
  timing is the private scalar's sign bit via the s-computation — in-browser,
  across origins, this is a stretch, but `keygen(seed, null)`-style
  (passing s = null) would remove it for free. Also `sign`/`verify`/~200
  lines of EC-KCDSA are dead weight in the bundle. **Low.**
- **[K-4] Private key material retained on APP.keys.** `generateKeys`
  returns `{p, s, k}`; `APP.keys` holds all three (including the signing
  scalar `s`) for the page lifetime, and `APP.pubKey = APP.keys.p`. Nothing
  reads `s` after keygen. Minor hygiene: keep `{p, k}` only. **Low.**
- **[K-5] Vendored file has no provenance header/pin.** 875 lines, public
  domain, but no version, no source URL, no checksum in the repo beyond the
  file itself. A future maintainer can't tell a tampered copy from the
  original. **Low (supply chain).**

## 3. Message-id chain (`getMessageId`, crypto.js:70–78)

Per-page: `messageIV = H(random 32B)`; each call: `messageId = H(messageId ‖
messageIV)`.

- **[M-1] Chain is sound for uniqueness** (IV is CSPRNG-derived, chain
  never repeats within a session) but IDs are 256-bit hex *strings*
  concatenated into the pad seed — fine. The chain and cipher share the
  `messageId + secret` composition, so pad-derivation and ID-derivation use
  the same primitive with different inputs — acceptable.
- **[M-2] IDs restart per page load; the IV differs per load, so no
  cross-session collision concern.** Two tabs of the same user have
  independent IVs. **No finding — verified.** Note: receipts key the DOM by
  messageid; two tabs could theoretically produce the same id only if both
  loaded the same IV (2^-256). **Info.**

## 4. Room-password scheme (client `/join` + server room hashes)

`hash = H(password)` sent on join; server stores and compares; room messages
encrypt with the **raw password** as secret and carry the hash.

- **[R-1] The hash *is* the password (bearer credential).** Joining requires
  only `H(pass)` — the server never checks knowledge of `pass` itself.
  Anyone who obtains the hash (server storage, wire sniff pre-TLS on a room
  join, or just being in the room) can join and **decrypt all history**
  (history is encrypted under the same password). Equivalent to password
  equivalence — a design consequence, worth documenting. **Info/design.**
- **[R-2] No salt: same password in two rooms = same hash and same secret.**
  Combined with [C-2] (no AAD), ciphertexts move between those rooms.
  Unsalted H(pass) also enables rainbow lookup for common passwords.
  **Medium (design).**
- **[R-3] Room messages re-send the hash on every message** (wire), letting
  the server verify without state per message — fine, but it also means the
  hash (≡ password) transits every room message. **Info** (follows R-1).

## 5. Rendering surfaces of crypto-adjacent data (probe-verified)

Not cipher internals, but the audit's job is what an attacker with
message-level control gets. `escapeHtml()` exists (util.js:1) with
**zero call sites**.

- **[X-1] Message-content XSS — PROVEN (probe).** `createMessage`
  (ui.js:250) does `t.innerHTML = message.message`. Any sender's chat text
  is HTML. Probe: DM `<b onclick=…>` rendered as a live element, handler
  fired; room payload `<img src=x onerror=…>` **fired**
  (`window.__imgXss === 1`). Full page-context XSS from one chat message:
  read `APP.secrets`, `APP.keys`, cookies, DOM, and the socket. **High.**
- **[X-2] Room-name XSS — PROVEN (probe).** Server validates room length
  only (no charset). Join notice + `createTab` (ui.js:47 `n.innerHTML =
  name`) render a raw room name: probe joined `#<svg onload=x>` via raw
  socket, live `<svg>` with handler attribute appeared in tabs and in the
  join notice of every member. 20 chars is enough for real payloads.
  **High.**
- **[X-3] Sender-name path — SAFE.** Sender = `socket.name`, validated
  server-side `[a-z0-9-_]{1,20}` (server.js `validNameFormat`).
  **Verified safe.**
- **[X-4] Room-list path — SAFE.** `updateRooms` uses `createTextNode`.
  **Verified safe.**
- **[X-5] `t.id = name + "_tab"` / `getElementById(name + "_tab")`** —
  ids with markup work for getElementById but would break any future
  querySelector-based code. Note for whoever fixes X-2. **Info.**

## 6. Hash library split

- **[H-1] Client bundles js-sha256 0.9.0 (2017); server uses npm js-sha256
  1.1.0.** Same algorithm, divergent codebases — the room OPENROOMHASH and
  client hashes must agree (they do, SHA-256 is SHA-256), but the drift is
  maintenance debt and the client copy is 9 years old. **Low.**

## 7. Server-side crypto touchpoints

- `OPENROOMHASH = sha256("")` — constant, correct.
- Room join compares `roomHashes[room] !== hash` (string compare, hex) —
  not constant-time; irrelevant (both sides public-ish per R-1). **Info.**
- Removed in Task 6: write-only `socket.authcode` — no loss (was never
  read). **Verified.**

## 8. Cross-check against the external report (`ogaudit.txt`, 2026-12-17)

An external audit (ogaudit.txt) was compared finding-by-finding. Everything
in it was re-verified with probes before acceptance
(`evidence/ogaudit-crosscheck.txt`; probes kept as `test/verify-og.js`,
`test/verify-og2.js`, `test/verify-receipt.js`).

### Adopted — findings the original audit missed

- **[N-1] Room-password hex mangling in the MAC key (og M1) — CONFIRMED.**
  `encryptMessage`/`decryptMessage` compute the MAC over
  `ct ‖ hexToByteArr(secret)`, but for rooms the secret is the raw password
  *string*, parsed as hex. Non-hex pairs → NaN → zero bytes: `"P@ssw0rd!"`
  → five zero bytes; `"zzzz"` and `"yyyy"` produce **identical MAC key
  material** (probe: same MAC over the same ct). Both sides mangle
  identically so it verifies — but the MAC key is "password parsed as hex,"
  not the password: roughly half the entropy lost, all of it for
  non-hex passwords. (The *cipher* pad is unaffected — it concatenates the
  secret string directly.) og's fix stands: `sha256.hmac` with a UTF-8 key
  (the bundled library ships hmac). **High for room integrity** (folded
  into backlog B-4/B-12).
- **[N-2] No pubkey validation — CONFIRMED, and worse than stated.**
  `setSocketPubKey` checks `pubKey.length === 32` only. A 32-*character
  string* passes and is broadcast to every client in the users list
  (probe). An array of 32 NaNs passes too — and **crashes the whole
  server**: `byteArrToHex` → `x.toString()` on null → uncaught TypeError →
  process exit (probe, full trace). og rated it Medium (small-subgroup
  collapse); the DoS dimension makes it High for availability: one packet,
  server down, all rooms' state gone (history is in-memory anyway).
  No on-curve/low-order/zero-secret checks anywhere. **High** (B-13).
- **[N-3] Receipt handler crashes on unknown sender — CONFIRMED.**
  `getSocketByName(receipt.sender)` returns 0; `s.emit` →
  `TypeError: s.emit is not a function` → **server process dies**
  (isolated probe). og listed it as a low/hygiene note; measured, it's a
  remote DoS: any named client sends one receipt event. **High** (B-14,
  one-line guard).
- **[N-4] Length-check mismatch — CONFIRMED.** Server caps
  `message.message.length` (hex, 2 chars/byte) at 16384 → 8192 bytes of
  ciphertext; client caps *input* at 16384 chars. A multi-byte UTF-8
  message over ~4K chars encrypts past the cap and is silently rejected
  (probe: 20000-hex wire message → "exceeded max message length"). og's
  "over ~4K chars" is right. **Medium** (B-15: cap chars client-side to
  match, or raise the server cap to 32768+64).
- **[N-5] `/me` is plaintext — CONFIRMED by code.** type-3 messages skip
  `encryptMessage` entirely (client.js:118-128) — /me actions are visible
  in cleartext on the wire even in DMs, and the server broadcasts them
  unencrypted in rooms. og's low/hygiene rating; agreed, though in a DM
  the recipient already holds the secret, so exposure is mainly the
  server/network observer and room history. **Medium-Low** (B-16).
- **[N-6] Plain HTTP — the network-MITM half of K-1.** og notes `https` is
  imported but unused (server.js:22) and the client connects via
  `location.protocol`. My audit covered server-substitution (K-1) but not
  the plaintext-transport dimension explicitly. Deployment concern more
  than code; goes in the backlog notes under B-3. **Medium (deployment).**
- **[N-7] Name-grab inheritance.** og: identity is name-only — grabbing a
  disconnected user's name inherits their conversations (room history is
  keyed by room, DM tabs by name). True given R-1 + no key auth; a
  consequence of K-1/C-2 rather than separate. Folded into B-3's threat
  notes. **Info/design.**

### Already covered (concordant)

| og | mine | verdict |
| --- | --- | --- |
| C1 XSS (content + room names, escapeHtml unused) | X-1, X-2 (probe-verified) | concordant |
| C2 unauthenticated DH | K-1 | concordant |
| C3 room offline dictionary (/messages unauth + unsalted + raw pass) | R-1, R-2 + "later" note on /messages | **og's severity rollup is better** — three of my entries are one Critical attack chain. Adopted: C3 as a consolidated Critical in the backlog (B-17: auth on /messages/:room + PBKDF2 via WebCrypto) |
| M3 no KDF on DH | K-2 | concordant |
| M4 trim/padding + length leak | C-4 (trim) — I called length leakage Info | og's rollup adopted |
| non-constant-time MAC | C-3 | concordant |
| MAC binds nothing (msg id swap, receipts forgeable) | C-2 | concordant |
| dead authcode | §7 (removed in Task 6) | concordant — og audited pre-Task-6 tree |
| socket.io 2.x / request / fs / 21 vulns | Tasks 2–3 | **stale in og** — fixed on HEAD (audit 0, socket.io 4.8.4); og's report predates the upgrade work |
| CSPRNG/clamping/nonce-chain/EtM "done well" | §7 + verified-sound list | concordant |

### One disagreement

- og lists the nonce chain under "done well" ("no keystream reuse across
  messages"); I rated it **C-1 Medium** (no counter, no domain separation —
  structurally nothing *prevents* reuse). og is right that the current
  implementation never reuses; I'm flagging the missing structural
  guarantee. Keeping C-1 as Medium but noting the disagreement.

### Net result

7 new findings adopted (N-1..N-7; two of them — NaN-pubkey crash and
receipt crash — are **remote unauthenticated server-DoS**, i.e. the report
found availability bugs my audit didn't), 1 severity rollup adopted (C3),
1 stale section (deps — already fixed by Tasks 2–3), 1 noted disagreement.
Backlog grows B-12..B-17.

## 9. Second-pass audit (TASKS/10 — what both audits missed)

Fresh full re-read of server.js, client.js, ui.js, crypto.js, util.js,
curve25519 core, and the room/message lifecycle. Every new suspicion
probe-verified (`evidence/task10-probes.txt`, probes: `test/
probe-task10.js`, `test/probe-p8.js`). Findings marked **new** (neither
prior audit) or **refinement** (of an adopted finding).

### Protocol surface enumeration

Every socket event, every argument, failure modes:

| Event | Args | Failure modes found |
| --- | --- | --- |
| `set name` | name, ack | **T-1** no-ack crash; N-2-family name rules OK |
| `set pubkey` | pubKey, ack | N-2 (string/NaN); **T-1** no-ack (same shape); **T-4** no rate limit |
| `join room` | room, hash, ack | **T-1** no-ack crash; non-string room → `.substring` crash (same family) |
| `leave room` | room, ack | T-1 family (unprobed, same `next()` shape) |
| `message` | obj | **T-2** missing `recipient` → crash; **T-5** no membership check; **T-6** self-DM double delivery; N-4 length mismatch |
| `receipt` | obj | N-3 crash (adopted); spoofable (noted) |
| `disconnect` | — | **T-7** task-8 prune is dead code |
| HTTP `/messages/:room` | — | C3 (adopted) |
| client `/join`, `/msg` | — | missing-arg client TypeError (cosmetic, T-8) |

### New findings

- **[T-1] Ack-less emit crashes the server — three sites probed (HIGH, new).**
  `set name`, `join room` (and same shape: `set pubkey`, `leave room`) call
  `next(result)` unconditionally. A raw client emitting **without an ack
  callback** → `next is not a function` → **process exit**. Probes P1, P2:
  one emit each, server dead. og found the receipt crash (N-3); this is the
  same family at four more sites — the server treats every emit as
  ack-carrying. **High** (remote DoS, zero effort).
- **[T-2] `message` without `recipient` crashes the server (HIGH, new).**
  `message.recipient.substring(0, 1)` on undefined → process exit (probe
  P3, server.js:369). One event, server dead. **High.**
- **[T-3] Task 8's disconnect prune is DEAD CODE (refinement, new proof).**
  Probe P8 (patched server, log inside the handler): `socket.rooms` is
  **empty** when `disconnect` fires — socket.io 4 deletes the socket from
  the adapter *before* the handler runs, so the prune loop iterates nothing.
  The room-orphan memory leak is back. Still memory-only (join path resets
  `messages[room]`, unobservable via HTTP), but the Task 8 fix doesn't do
  what it claims. Fix: capture room names at join time on the socket
  (`socket.joinedRooms` Set) and iterate that in disconnect. **Medium**
  (self-inflicted regression, silently).
- **[T-4] `set pubkey` has no rate limit — O(users) amplification (new).**
  The only named-socket event without a bucket (probe P4: 30 emits → 30
  full `users` broadcasts to every client). Compounds Task 8's intent.
  **Medium.**
- **[T-5] Room messages: no membership check (new).** Probe P5: a named
  non-member with the correct hash injects into the room; members receive
  it. Sender is server-set (injection, not impersonation), but the room's
  message stream admits outsiders who ever learned the hash. **Medium**
  (design).
- **[T-6] Self-DM double delivery (new, probe P6).** `socket.emit` +
  `recipient.emit` fire on the same socket → message delivered twice,
  receipt emitted twice. Cosmetic. **Low.**
- **[T-7] Room history uncapped + `HISTORY = 50` dead constant (new, probe
  P7).** Server tab caps at 500; rooms cap at nothing. `HISTORY = 50`
  (server.js:19) is defined and never used — the intended cap was never
  wired. **Low-Medium** (memory).
- **[T-8] Client command crashes on missing args (new, code-read).**
  `/join` alone → `parsed[1].substring` TypeError; `/msg` alone → same in
  `indexOf`. Client-side only (keydown handler), cosmetic. **Low.**
- Also dead on re-read: `ENV` (config value read, never used), `https`
  import (= N-6), `escapeHtml` (= X-1). curve25519 core re-read: ladder
  bit order and clamping are standard LE X25519 — **no finding**; the
  K-3 keygen-timing note stands.

### Checked, no finding (explicit)

- Room create race (two simultaneous creators, different hashes): last
  writer wins, first joiner's history lost — theoretical, both get fresh
  rooms; noted only.
- `delete message.hash` before room broadcast: correct (history + wire
  agree); DMs with a stray hash field: harmless.
- `getRooms()` hash pruning vs disconnect prune interaction: consistent
  once T-3 is fixed (both go through adapter state).
- Receipt spoofing (any client, any messageid): noted in backlog "later".
- curve25519: clamp/ladder standard; `sharedSecret` mutates Z arg (fine,
  caller passes fresh array); sign/verify dead (K-3/B-9).
- Client: cookie name → setName flow (guarded since Task 8 computeSecrets);
  initSocket reload loop; receipt DOM lookup; APP.messages HTML cache
  re-render (X-1 surface, no new class).
- Server boot: `messages[HOST]` initialized in listen callback — a
  broadcast before listen would throw, but no broadcast path exists that
  early.

### Net

8 new findings (T-1..T-8), one of which (T-3) exposes a **silent Task 8
regression**; two more High remote-DoS joins the P0 tier (T-1, T-2). The
"one unguarded `next()`" and "one unguarded `.substring()`" pattern —
no input validation at the socket boundary — is the through-line: B-18
wraps it as a single hardening fix.

---

## Severity summary

| ID | Severity | One-liner |
| --- | --- | --- |
| X-1 | **High** (verified) | message text renders as HTML — XSS from any chat message |
| X-2 | **High** (verified) | room name renders as HTML — XSS via crafted room name |
| K-1 | **High** (design) | no pubkey authentication — MITM/substitution |
| N-1 | **High** (verified) | room password hex-mangled in MAC key — "P@ssw0rd!" → zero bytes, MAC-key collisions |
| N-2 | **High** (verified) | no pubkey validation — 32-char string accepted, NaN array **crashes the server** |
| N-3 | **High** (verified) | receipt from unknown sender **crashes the server** (remote DoS) |
| C3 (og) | **Critical** (rollup) | unauth /messages/:room + unsalted raw-pass rooms → offline dictionary |
| C-1 | Medium | no counter/domain separation in pad derivation |
| C-2 | Medium | MAC doesn't bind recipient/context — ciphertext portability |
| R-2 | Medium | unsalted room hash; cross-room ciphertext interchange |
| N-4 | Medium | length cap mismatch — multibyte messages >~4K chars silently rejected |
| N-6 | Medium (deploy) | plain HTTP transport — network-MITM half of K-1 |
| N-5 | Med-Low | /me actions unencrypted even in DMs |
| C-3 | Low | non-constant-time MAC compare |
| C-4 | Low | `.trim()` corrupts whitespace |
| K-2 | Low-Med | no HKDF / domain separation on DH secret |
| K-3 | Low | keygen computes unused signing scalar (timing + dead code) |
| K-4 | Low | `s` retained on APP.keys |
| K-5 | Low | vendored curve25519 unpinned/unattributed |
| H-1 | Low | client/server js-sha256 version drift |
| N-7, M-1/M-2, R-1, R-3, X-3/4/5, server notes | Info | documented, no action alone |

What is *sound*: CSPRNG seeding (`getRandomValues`), clamping (in keygen),
MAC correctness (encrypt-then-MAC over ciphertext), the messageId chain,
UTF-8 handling (unescape/encodeURIComponent round-trip is correct),
sender-name validation, room-list rendering.

Proposed fixes, priority-ordered: **`TASKS/BACKLOG.md`**.