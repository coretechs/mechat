# TASK — 21 · File transfer (registry icon → click-to-receive)

- **Task:** Click a file icon next to a username in the network registry to
  send that user a file (max 50MB), streamed through the same counter-based
  block cipher as messages. The receiver sees a clickable indicator next to
  the sender's name and clicks it to download.
- **Stage:** delivered (contract → build → verify → deliver all green).

## Result

- **New `app/js/files.js`** (bundle: after ui.js, before fx.js — DG-6 held):
  cipher (pad stream H(fileId‖tag‖k‖secret), per-chunk HMAC-SHA256, constant-
  time compare, MAC'd filename blob), 64KiB chunks, 16-deep ack window,
  30s stall abort, sender progress + receiver ⬇ indicator + download.
- **Server:** relay for file:begin/chunk/ack with `from` stamping; guards
  (id/size/blob/ct formats, 50MB cap, ≤8 concurrent sends, strict seq,
  disconnect cleanup); filebegin/filechunk/fileack rate buckets.
- **UI:** ⬆ icon per registry row (ui.js), hidden file input, indicator CSS.
- **Bugs found and fixed during the build (all probe-caught):**
  1. pad generated from block 0 for EVERY chunk (whole-file XOR reuse) →
     offset = seq·CHUNK;
  2. `concat`-in-loop pad generation → O(n²), hung the suite → push-based;
  3. MAC ctx keyed on `to` only → mismatched on the receiver (silent MAC
     failure, 6/6 F-checks red) → ctx carries both endpoints;
  4. server `file:chunk` handler missing its `rateAllowed` call →
     200-chunk burst all relayed;
  5. test port 6552 collided with a stray listener under `npm test` → 6593.
- **Gates:** 67/67 unit (9 new protocol tests, fresh sender per test),
  45/45 browser (F-0…F-5: icon, filechooser flow, byte-identical download
  with unicode filename, 700KB node-hashed, tamper-abort, recovery, local
  50MB cap), 5/5 mobile probe. Two consecutive green `npm test` runs.
- **Stated gaps (v1):** memory-only receiver buffer (no resume/persistence),
  no cancel, DM-only, no rx cleanup after download, filename visible in
  indicator title (E2E-encrypted on the wire until then).

## Design (decisions recorded up front)

### Transport
Server is a **dumb relay** for three new events; all crypto is E2E between
the two clients (same trust model as DMs — server sees routing + ciphertext):

| Event | Direction | Payload |
| --- | --- | --- |
| `file:begin` | sender → server → recipient | `{ to, id, size, blob }` — blob = encrypted+MACed filename |
| `file:chunk` | sender → server → recipient | `{ to, id, seq, ct }` — ct = hex, ≤ 2·64KiB + 64 hex MAC |
| `file:ack` | recipient → server → sender | `{ to, id, seq }` — window flow control |

Server stamps `from: socket.name` on relayed begin/chunk/ack. Chunk size
`CHUNK = 65536`; 50MB = 800 chunks. Sender keeps `WINDOW = 16` chunks
in flight (emit + per-chunk ack), so throughput isn't RTT-bound per chunk.

### Cipher
Reuse the message scheme's primitives (`padXor` shape, HMAC-SHA256, constant-time
`macEquals`, 2-byte length framing), **not** `encryptMessage` directly:

- Pad stream per transfer: block k = `H(fileId ‖ tag ‖ k ‖ secret)`, tag ∈
  {"chunk", "meta"} — **separate streams for meta and chunk 0**: sharing one
  stream would let a sender who chooses the filename leak the first ~512 bytes
  of the file (XOR pad reuse across two known-plaintext messages).
- Chunk: no per-chunk framing (offsets are fixed by seq; last chunk is short).
  MAC ctx `to + "|file-chunk|" + id + "|" + seq + "|" + ctHex`, appended as 64
  hex chars. Receiver checks length == expected, MAC, then decrypts.
- Meta blob: frame = 2-byte len + UTF-8 filename (≤128 chars → ≤512B, fits),
  MAC ctx `to + "|file-meta|" + id + "|"`. Filename is E2E (server never sees it).
- Secret: the existing DM secret `APP.secrets[peer]`. fileId: 32 random bytes
  hex (fresh per transfer, like getMessageId's IV).

### Server guards (boundary discipline, B-18 family)
- `socketReady` on all three; object guards; `id` = `/^[0-9a-f]{64}$/`;
  `to` non-empty string; `size` integer 0..`MAX_FILE_BYTES` (50·1024·1024);
  blob hex-even ≤ 1092 (`2*(2+4*128)+64`); ct string, hex-even, ≤ 131136.
- Per-socket send state `socket.fileSends: Map(id → {size, seq})`, ≤ 8
  concurrent; **strict in-order seq** (single TCP order per connection), entry
  deleted when the declared chunk count is reached; cleared on disconnect.
- Rate limits (same token buckets): `filebegin` 10 burst / 1-6s,
  `filechunk` 64 burst / 100/s (~6.4MB/s sustained), `fileack` 128 / 150/s.

### Receiver client
- On begin: decrypt filename (MAC-fail → drop), cap ≤ 4 pending, indicator
  next to sender's row (`⬇ 42%`); chunks MAC-verified **before** decrypt,
  stored by seq, acked immediately; `received == size` → Blob built,
  indicator turns mint + clickable → download via object URL (sanitized name,
  re-sanitized receiver-side: basename, control chars stripped, 128 cap).
- MAC failure / seq past declared size → abort transfer + error line.
- Indicator spans re-applied after every `updateUsers` re-render (rebind +
  `socket.off/on` re-registration — the fx.js LESSONS pattern).

### Sender client
- 📎/⬆ icon per non-self registry row (ui.js), `stopPropagation` → hidden
  `<input type=file>` → send. Size cap checked locally; 30s no-progress
  timeout aborts a stalled transfer; progress % on the row; done → status line.

### Bundle order
`client.js + util.js + crypto.js + ui.js + files.js + fx.js` — files.js before
fx.js (DG-6: fx stays last).

## Acceptance criteria

| # | Behavior | Check |
| --- | --- | --- |
| 1 | Icon next to each peer in registry opens a file picker; picking sends | Browser: filechooser flow, F-1 |
| 2 | Receiver sees indicator next to sender's name, progress, then clickable ready state; click downloads **byte-identical** file (spaces+unicode filename) | Browser F-1/F-2: download event → bytes compared |
| 3 | Chunks stream through the block cipher; tampered chunk fails MAC and aborts cleanly | Browser F-3: flipped ct char → auth-fail line; F-4: resend succeeds |
| 4 | >50MB rejected locally (sender) and by server (`size` guard) | Browser F-5 + node test |
| 5 | Server relays begin/chunk/ack with `from` stamping; guards drop malformed packets without crashing | test/file-transfer.test.js (node socket.io-client) |
| 6 | Strict seq, 8-transfer cap, disconnect cleanup, rate limits enforced | node tests |
| 7 | No regressions | `npm test` + `npm run test:browser` fully green |
| 8 | Mobile: icon/indicator don't break the ≤640px list | fontlayout-style probe re-run / inspection |

## Evidence required

| Claim | Evidence required |
| --- | --- |
| E2E byte-identical | browser check log (hash or byte-compare of download) |
| Protocol/guards | `evidence/task21-unit.txt` |
| Browser E2E | `evidence/task21-browser.txt` |

## Boundaries

- Do not touch: crypto.js/curve25519.js/js-sha256.js (files.js builds beside
  them), fx.js, chat message path, receipt path, room flow.
- ui.js: only the registry-row icon addition.
- client.js: only the DOM map entry (`fileInput`).
- Do not persist transfers (memory-only; reload loses pending — stated gap).
- No cancel button, no room file transfer (DMs only), no resume — v1 gaps.

## Done when

node suite + browser check green including the new file sections, byte-identical
download proven, WORKSTATE/DECISIONS/PROJECT updated.