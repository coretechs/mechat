# Security Audit — mechat.io — Round 5 (deep, independent re-read)

**Date:** 2026-12-17 · **Auditor:** fresh reader (security/network/crypto), no prior
context from rounds 1–4 beyond the recorded findings.
**Mode:** read-only. Zero code changes. Every new finding probe-verified against the
real server (evidence/audit-r5-probe.js + audit-r5-probe2.js → evidence/audit-r5-probe.txt)
or explicitly marked inspection-only. **Contract:** TASKS/27-security-audit-round5.md.

---

## 0. Preconditions verified before probing

| Check | Result |
|---|---|
| Baseline green | 78/78 unit (evidence/task27-baseline.txt) |
| Vendor pin | `sha256sum -c evidence/curve25519.sha256` → OK |
| A-8o origin check live? | **YES — not dead code.** socket.io 4.8.4 `dist/index.js` `initEngine()` forwards the full opts to `engine.io attach(srv, opts)`; engine.io `build/server.js:172-178` calls `allowRequest` on every handshake, `success=false` → 403. Round 4's probed 403 has a real enforcement point. |
| curve25519 integration | `keygen(k)` clamps in place; `sharedSecret(Z,k,P)` fills scratch Z. Client stores {p,k}; `getSharedSecret` passes a fresh `[]` scratch. Consistent with the deep audit; math not re-derived. |
| Crypto core re-check | MAC-verify-before-decrypt order intact (decryptMessage, fileDecrypt); macEquals constant-time; HKDF extract/expand correct; PBKDF2 loop matches RFC 2898 1-block form; MAC binds recipient+type+messageid (messages) and both endpoints (files). No regression found. |

## 1. Protocol surface enumeration

**Socket events (server.js):**

| Event | Key guards | Rate limit |
|---|---|---|
| set name | string, ≤20, ≠"server", uniqueness, charset | name 5 / 1-per-6s |
| set pubkey | validPubKey (32 ints 0-255, not all-zero) | pubkey 5 / 1-per-6s |
| room info | string, # prefix | roominfo 10 / 1-per-6s |
| join room | name required, hash string, charset, ≤21, 100-room cap, hash match | room 10 / 1-per-6s |
| leave room | name required, membership | room 10 / 1-per-6s |
| message | object, msg string, type∈{1,2,3}∪absent, messageid 64-hex∪absent, ≤32836 hex, allowlist-built packet, room: hash+membership, DM: type cross-branch | message 10 / 5-per-s |
| **receipt** | messageid 64-hex, recipient non-empty string, unknown-sender guard | **NONE** ← R5-1 |
| file:begin | to/id/size/blob bounds, 8-send cap | filebegin 10 / 1-per-6s |
| file:chunk | to/id/seq/ct bounds, strict in-order, declared-size check | filechunk 64 / 100-per-s |
| file:ack | to/id/seq | fileack 128 / 150-per-s |
| file:cancel | to/id | filecancel 10 / 1-per-6s |

**HTTP routes:** `/` (index), `/js/:file.js` (null-prototype locals map — F-D re-confirmed
dead), `/css` (static), `/favicon.ico`, `/messages` (open by design),
`/messages/:room` (PBKDF2 wire-hash gate + per-IP bucket 20/1-per-2s),
`/_debug/state` (env-gated, off), `/socket.io/*` (engine). No traversal, no unguarded
read beyond the two documented-open endpoints.

**Client sinks (innerHTML):** `selectTab` (cached outerHTML of escaped text nodes),
`processReceipt` line 298 (constant entity), `createTab` separators (constants),
`toggleName`/user/room lists (text nodes). Message text, names, rooms all reach the
DOM as text nodes. No new sink found (rounds 1/2 coverage holds).

**Storage:** localStorage keys `mechat.keys.<name>` (private key — documented),
`mechat.fp` (TOFU cache), cookie `name` (JS-readable by design, SameSite=Lax, Secure
under https). All consistent with prior rounds.

## 2. New findings (round 5)

Severity scale: **Medium** = real availability impact with a modest attacker budget;
**Low** = nuisance / hardening; **Ops** = deployment-dependent; **Info** = hygiene.

### R5-1 — `receipt` is the only socket event with no rate limit — **Medium (availability)**

Every other event has a token bucket; `socket.on("receipt", …)` (server.js 627-639)
has none.

**Probe (audit-r5-probe.txt, P1):** attacker relayed **20000/20000 receipts** to a named
victim at ~5000/s — zero throttling. Contrast on the same socket: 30 rapid `set name`
emits → 2 accepted (bucket working). The victim's `processReceipt` pays a ≤500-entry
linear scan per receipt (measured 1.1 µs no-match in V8) — small per event, so the
victim-tab impact is secondary; the primary impact is **unbounded server relay + egress
to a targeted user**, and the volume scales with the attacker's socket count (see
R5-2 — there is no connection cap). A receipt also flips ✗→✓ for any cached messageid
the attacker knows (the documented receipt-spoofing gap gets an unthrottled channel).

**Fix direction:** one bucket (e.g. receipt: 20 / 10-per-s — a legitimate client emits
one per received DM) + same silent-drop shape as file:chunk.

### R5-2 — No connection cap; every identity event ships O(N) payloads to O(N) sockets — **Medium (availability)**

There is no limit on concurrent connections and no per-IP connect throttle. The
broadcast fan-out is quadratic in total cost: `users` payload grows with N and is
delivered to all N sockets; every **set pubkey** and every **disconnect** triggers it,
and every **set name** / **disconnect** additionally triggers a `broadcastMessage` to
all sockets.

**Probe (audit-r5-probe2.txt):** N=1000 raw sockets with identity on this machine:
- largest users payload **119,891 B → ×1000 recipients = 120 MB serialized per single broadcast**;
- 1000-socket teardown burst ≈ **~60-120 GB serialized** (list shrinks as sockets drop);
- server CPU **27% of one core sustained** just holding 1000 live sockets (churn phase),
  23% over the teardown settle window — on a 1-core VPS that is 100%.

The existing per-socket buckets do not help (an attacker needs no per-socket rate —
it is the *count* of sockets that does the damage). Attack: open 1-2k sockets
(~KB each, cheap to hold), then churn; the server pins CPU and egress serving
120 KB × N per event, up to 10 events/s (100 ms coalescer).

**Fix direction (structural, any one of):** cap `io.sockets.sockets.size` in the
existing `allowRequest` hook (e.g. 500 → 403 beyond), a per-IP connect token bucket,
or make `getUsers()` delivery lazy/paginated. Cheapest first line: the size cap in
`allowRequest` — the hook is already live (verified §0).

### R5-3 — Room name squatting via join-create — **Low**

`join room` on a nonexistent room **creates it with the attacker's chosen hash**
(server.js 497-506). Probe (P3): attacker joined nonexistent `#squat` → success;
`#squat` appeared in every client's room list as **locked** (hash:true); a victim's
empty-password join → "invalid password" (creation blocked); after the squatter
disconnected, the name released and the victim could create it.

Impact: an attacker can reserve up to 100 room names per socket (MAX_ROOMS_PER_SOCKET)
for as long as they stay connected, cluttering the room list with locked rooms and
preventing legitimate creation of those names. Bounded by the room bucket (10 burst /
1-per-6s) and the 100-room cap, but unlimited across sockets (R5-2).
**Fix direction:** require a name (or anything identity-ish) before create-branch, or
auto-expire rooms that are empty+untouched after T seconds, or make create-branch
visible (server-tab notice "room created by X").

### R5-4 — CSP `connect-src 'self' ws: wss:` allows WebSocket to ANY host — **Low (hygiene)**

Probe (curl headers, audit-r5-probe.txt context): the shipped CSP scopes everything
else but `ws:`/`wss:` without a host = any WebSocket destination. Today no script
needs a foreign WS (socket.io connects same-origin), so it is latent — but it
pre-approves exfiltration-by-WebSocket for any future or injected script the CSP was
meant to contain.
**Fix direction:** emit the CSP with the request host templated
(`ws://<host> wss://<host>` from `req.headers.host` — the same value A-8o already
trusts) — one line in the headers middleware.

### R5-5 — `/messages/:room` throttle is per-**IP** — shared bucket behind a proxy — **Ops**

`historyAllowed(req.ip)` (server.js 137-151). Express trust-proxy is not set, so:
direct deploy → correct per-client-IP throttling (and no X-Forwarded-For spoofing —
the *secure* default); behind any reverse proxy → **all users share one 20-burst /
1-per-2s bucket**, and one client exhausts history reads for everyone (availability),
while the A-1 password-oracle throttle degrades to global.
**Fix direction:** when N-6's proxy lands, `app.set("trust proxy", …)` for the
specific hop + keep the bucket keyed on `req.ip`; until then, document that the
throttle is per-remote-socket-address.

### R5-6 — `historyBuckets` map grows unbounded between prunes — **Info**

Pruning only runs when the map exceeds 1024 entries and only evicts >5-minute-old
buckets (server.js 139-143). A single source IP = 1 bucket, so local exhaustion is
impossible; a many-source-IP client (botnet/CGNAT pool) can pin memory (each entry
~60 B — 100k IPs ≈ 6 MB, 1M ≈ 60 MB). Inspection-only: not drivable from one host.
**Direction:** cap the map (e.g. drop oldest on 4096) if this ever matters.

### R5-7 — TOFU cache auto-re-caches after the one warning — **Info (known trade-off)**

ui.js 118-121: on fingerprint change the client warns once, then unconditionally
writes the *new* fingerprint into `mechat.fp`. A name-grabber (attacker takes a
known name with a fresh key) can therefore poison the cache so the **real** owner
trips the warning on their next connection while the attacker's key stays cached.
Task 13 chose "warn once and re-cache" deliberately; restated here with the
poisoning angle made explicit. **Direction (optional, behavior change):** on change,
warn and *keep the old* fingerprint (or require an in-UI "trust new key" gesture)
until the user confirms.

### R5-8 — Anonymous sockets can query `room info` — **Info (DG-5 family)**

Probe (P3): a socket with **no name** emitted `room info squat` and received the
room's salt (32 hex). Room existence + salt without any identity. Rate-limited
(10 burst / 1-per-6s), salt is non-secret (joiners always learn it), and DG-5's
throttling stands — but "no name required" is one step looser than join
(which requires a name). **Direction (optional):** add `socketReady()` to the
`room info` handler.

### R5-9 — engine.io `maxHttpBufferSize` default 1 MB vs ~131 KB protocol max — **Low (hygiene)**

The largest legitimate packet is a file:chunk (~131 KB hex); engine.io still
accepts 1 MB JSON per packet, so each socket can make the server JSON-parse up to
1 MB of junk per packet (probe: ~2 ms/parse in V8; allowlist drops the extra fields
*after* parsing). Bounded per socket by the buckets, but it multiplies R5-2's
attacker budget ~7.6×. **Direction:** `maxHttpBufferSize: 256 * 1024` in the
socket.io opts — still 2× the protocol max, kills the parse gap.

### R5-10 — `filecancel` bucket (10) < theoretical max simultaneous cancels (12) — **Info**

A client can hold 8 tx + 4 rx transfers; a mass-cancel (peer rows vanish / 120 s
stalls) can emit up to 12 `file:cancel`s within the 1-per-6s refill window. Two are
then silently dropped. Consequences are bounded by design: a dropped owner-cancel
leaks the server send slot until disconnect (≤8 slots) and a dropped rx-cancel
lingers ≤120 s (stall timer). **Direction:** raise the bucket to 16, or exempt
owner-cancels of in-flight ids (server already `fileSends.delete(id)`s them — the
bucket check runs first, so today it can drop them).

## 3. Hypotheses investigated and REJECTED

| Hypothesis | Why it dies |
|---|---|
| Name-claim TOCTOU (two sockets grab a freed name → socketsByName/users-list split) | `setSocketName` is fully synchronous (check-then-set with no await) on a single-threaded event loop; the disconnect free is synchronous too. No interleaving window. Considered, not vulnerable. |
| A-8o `allowRequest` is dead code in socket.io 4 (deprecated in v3) | Verified live in installed deps — see §0. engine.io enforces it per handshake. |
| `file:chunk` missing hex check (vs file:begin blob) lets junk crash/mislead the receiver | Receiver `fileDecryptChunk` sits in try/catch → MAC/parse failure aborts that transfer; a third party can't target a victim's real transfer (256-bit random fileid + server-stamped `from` + MAC under the sender's key). Cosmetic asymmetry only. |
| Raw client spoofs file:begin/chunk to another user | `from` is server-stamped; envelopes must authenticate under the *sender's* shared secret; receiver requires `r.from === f.from`. Only the sender can forge its own envelopes (which is just sending a file). |
| Ack spam makes a sender mark a transfer done | A-7 (window + per-seq uniqueness) + `ack.from` must equal the peer (server-stamped). Verified in code; round-4 test A-7 stands. |
| Receipt flood freezes the victim's browser (as first hypothesized) | Measured 1.1 µs/receipt no-match scan → ~1% of one core at the observed ~5k/s relay rate. The freeze claim is overstated; the unthrottled *relay* stands (R5-1), severity adjusted accordingly. |
| `/js/:file.js` prototype/constructor lookup | Express 5 null-prototype locals (round-4 F-D re-confirmed); map lookup only, no fs. |
| Cookie/identity cross-origin abuse | SameSite=Lax is not sent on cross-site WS/XHR; A-8o blocks foreign-origin handshakes; cookie value is charset-validated at set time. |

## 4. Prior-round design gaps — re-confirmed open (no change, no new angle)

- **K-1 TOFU only / no key authentication** — stands. R5-7 sharpens the cache-poisoning
  consequence but changes nothing structurally.
- **Low-order-point pubkey check (deferred wave 4)** — still the most consequential
  open crypto item: a first-connection MITM supplying a low-order pubkey makes the
  "shared secret" a value anyone can compute (validPubKey rejects only the all-zero
  point). Re-listed so it is not buried by the new availability findings.
- **DG-1 no forward secrecy**, **DG-4 no replay protection** (messageid/hash chain
  is per-page; a captured (messageid, ct) re-relays and re-decrypts), **DG-7 room hash
  = bearer credential**, **N-6 no TLS** (now also R5-5's trust-proxy consequence),
  **DG-8 Google Fonts over HTTP** — all unchanged.
- **Receipt spoofing** — stands, now with an unthrottled channel (R5-1).

## 5. Recommendations (prioritized)

1. **R5-1 + R5-2 together** (one small server task): add the `receipt` bucket and a
   connection-size cap in the live `allowRequest` hook (plus `maxHttpBufferSize`
   256 KB — R5-9). These three lines close the entire new availability surface.
2. **R5-3** room-squat policy decision (expire empty rooms vs identity-before-create)
   — decision owner's call, cheap either way.
3. **R5-4** host-templated CSP — one line, do it while R5-5's proxy work (N-6) is on
   the table so the header logic lives in one place.
4. **Info items** (R5-6/7/8/10): no action required; R5-8's `socketReady()` is a
   free hardening if touched.
5. Keep the low-order-point check (K-1 family) on the list — it outranks all round-5
   items in crypto severity.

## 6. Evidence

| File | Content |
|---|---|
| evidence/task27-baseline.txt | 78/78 unit before probing |
| evidence/audit-r5-probe.js / audit-r5-probe2.js | probe sources (P1 receipt flood, P2 conn flood, P3 squat + anon oracle, P9 1MB payload) |
| evidence/audit-r5-probe.txt | live-server output (P1/P3/P9 + corrected P2) |
| CSP header | curl capture in this session (see R5-4) |
| Pin | `sha256sum -c evidence/curve25519.sha256` → OK |

Post-probe regression check: `npm test` re-run at delivery (read-only task — must stay 78/78).
