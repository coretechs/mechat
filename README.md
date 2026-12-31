# mechat.io

A simple, self-hosted, end-to-end encrypted chat using socket.io.

mechat.io implements client-side end-to-end encryption for private messages and
file transfers using a SHA-256 counter-mode XOR pad stream with HMAC-SHA256
authentication. Keys are generated from `crypto.getRandomValues`. UTF-8 is
supported. Password-protected room messages are encrypted with a key derived
from the room password, so the server never sees the password or plaintext.
Open rooms (including `#general`) are **public** channels: their key is a
constant shipped in the client bundle, so they must not be treated as
confidential from the server or a network observer. See `SECURITY.md` for the
full threat model and residual risks.

## Features

- **Direct messages** between online users, encrypted end-to-end with a
  key derived from a P-384 elliptic-curve Diffie-Hellman shared secret using
  native WebCrypto.
- **Group chat rooms** (`#room`), optionally password-protected, including a
  permanent open `#general` room that every user joins automatically on login
  (selected by default) and that stays available even when empty. The room key
  and join verifier are derived client-side with PBKDF2-HMAC-SHA256 (600,000
  iterations, native WebCrypto) + HKDF-SHA256 with distinct
  `enc`/`auth` info labels from the password and a per-room salt. The server
  only stores the verifier and salt. Open rooms (empty password) use a fixed
  all-zero salt and are public channels with a known key.
- **End-to-end encrypted file transfers** between online users: up to 128 MiB
  per file, 64 KiB encrypted chunks, 16-chunk send window, encrypted filename
  metadata, per-chunk MACs, receiver authentication before saving,
  sender/receiver cancellation, and automatic reconnect resume from the first
  unacknowledged chunk. The server relays ciphertext only.
- **Delivery receipts** (✓/✗) for direct messages.
- **Identity fingerprints** (first 32 hex chars of SHA-256 of the public key)
  shown in the user list, with a local trust cache that pins each peer's full
  public key, warns when it changes, halts DMs/file transfers to that peer,
  and requires an explicit "Trust" action before messaging resumes.
- **Persistent identity** per browser: P-384 public points and JWK private keys
  are stored in `localStorage` under `mechat.keys.<name>`, with the chosen name
  in a cookie. A logout button clears the name, keys, and fingerprint cache.
- **In-memory history**: recent messages for the server tab and each room
  (default 500 each), retrieved on room join and via HTTP.
- **Rate limiting** and validation of names, room names, public keys, message
  IDs, message sizes, and file transfers.
- **Cyberpunk UI** with tabbed DM/room conversations, user/room registry,
  wide tab-hit areas with close controls only active on the selected/hovered
  tab (to avoid closing a neighbour while switching), mobile layout, unread
  blinking, boot sequence, matrix rain, decrypt animation, and toggleable
  interface sounds.
- Security headers (CSP, `X-Frame-Options`, `nosniff`, referrer policy, HSTS)
  and same-origin socket connection checks.

## Requirements

- Node.js `>=26` (see `package.json`).
- A browser with WebCrypto support and a **secure context**: HTTPS, or HTTP on
  `localhost`/`127.0.0.1`/`[::1]`. Plain HTTP on a LAN hostname/IP may not expose
  `crypto.subtle`, which is required for login, room keys, DMs, and files.

## Running

```sh
npm install
node app/server.js                          # dev, port 6543 (config/default.json)
NODE_CONFIG_ENV=prod node app/server.js     # prod, port 6543 (config/prod.json)
```

The server serves the app from `app/`, bundles client JS on the fly at
`/js/main.js`, and keeps all state in memory. SHA-256, HMAC, HKDF, PBKDF2, and
P-384 ECDH use native WebCrypto; no vendored cryptography library is required.
Rooms
and history are discarded on restart or when a room becomes empty, except
`#general`, which is created at startup and retained permanently.

## Using the app

On first visit, a short loading splash ends at a username prompt. Enter a
unique name (1–20 chars, letters/digits/hyphen/underscore) to enter; keys are
generated on first use and reused on later visits. Logging out returns you to
the splash prompt and clears the name, keys, and fingerprint cache. After
login you are automatically joined to the permanent open `#general` room and
it is selected as the active conversation.

Commands (type in the message input):

| Command | Description |
| --- | --- |
| `/msg <name\|#room> <text>` | Send a direct or room message |
| `/join <room> [password]` | Join or create a room (password optional; open rooms have no password) |
| `/leave <room>` | Leave a room |
| `/me <action>` | Send an emote action to the active DM or room |

Plain text (without a leading `/`) is sent to the active tab. In the contacts
and channels panel, each online user has **Chat** and **⬆ File** actions;
clicking a channel joins it immediately if open, or focuses the channel form
for its password. The **Join or create a channel** form creates/joins a room
by name with an optional password. When a file transfer arrives, a **⬇ DL**
indicator next to the sender downloads it. Tabs are easy to hit and only the
selected/hovered tab exposes an active close button, so switching between
adjacent rooms or DMs does not accidentally close one. On mobile, login opens
directly in the `#general` chat, and a **Contacts / Messages** toggle switches
between full-size views; the layout adapts to the on-screen keyboard so the
header, messages, and compose input stay visible.

## Configuration

Port and environment come from `config/default.json` (`dev`, 6543),
`config/prod.json` (`prod`, 6543), and `config/test.json` (`test`, 6551).
`NODE_CONFIG_ENV` selects the config; `NODE_CONFIG` can supply inline JSON
overrides (used by the tests).

Environment variables:

| Variable | Meaning |
| --- | --- |
| `MECHAT_TRUST_PROXY=1` | Trust the last `X-Forwarded-For` hop for client IPs used in rate limiting (always enabled when `env` is `prod`) |
| `MECHAT_MAX_HISTORY` | Max server-tab history entries (default 500) |
| `MECHAT_MAX_ROOM_HISTORY` | Max room history entries (default 500) |
| `MECHAT_MAX_ROOMS` | Max rooms a single socket can join (default 100) |
| `MECHAT_MAX_GLOBAL_ROOMS` | Max active rooms server-wide (default 1,000) |
| `MECHAT_MAX_HISTORY_BYTES` | Aggregate room-history budget (default 256 MiB) |
| `MECHAT_MAX_SOCKETS` | Max Engine.IO connections (default 2,000) |
| `MECHAT_MAX_SOCKETS_PER_IP` | Max connections per client IP (default 50) |
| `MECHAT_MAX_BUFFERED_BYTES` | Slow-client WebSocket buffer limit (default 16 MiB) |
| `MECHAT_MAX_RATE_BUCKETS` | Hard cap per rate-limit map (default 4,096) |
| `MECHAT_DEBUG_ROOMS` | Enables `GET /_debug/state` |

## Tests

```sh
npm test                  # unit/integration suite (node:test, spawns its own servers)
npm run test:browser      # end-to-end check: two headless chromium clients,
                          # names + E2E keys, default #general selection,
                          # encrypted DM round-trip, receipts, rooms, tab
                          # selection/closing, room-list rendering, resumable
                          # file transfers, fingerprint warnings, mobile layout
```

The browser test needs Playwright's Chromium:

```sh
npx playwright install --with-deps chromium
```

## Message protocol

### Socket events (client → server)

Events with an ack callback return `{ success, message }` (except
`room info`, which returns `{ salt }`, and `join room`, which returns
`{ success, salt, message }`).

| Event | Payload | Notes |
| --- | --- | --- |
| `set name` | `name, ack` | Unique online name |
| `set pubkey` | `pubKey[97], ack` | Valid uncompressed P-384 public key |
| `room info` | `#room, ack` | Returns existing room salt or `null` |
| `join room` | `#room, verifier, salt, ack` | Verifier and salt are 64/32 hex chars; salt optional if server should generate one |
| `leave room` | `#room, ack` | |
| `message` | message object | See below |
| `receipt` | `{ messageid, sender, recipient }` | Relayed back to the sender |
| `file:begin` | `{ to, id, size, blob, start? }` | `id` is 64 hex; `blob` is encrypted filename metadata; `start` is the optional resume offset (default 0) |
| `file:chunk` | `{ to, id, seq, ct }` | Strictly in-order `seq`; `ct` is ciphertext+MAC hex |
| `file:ack` | `{ to, id, seq }` | Relay of chunk acknowledgement |
| `file:cancel` | `{ to, id }` | Relay of transfer cancellation |

### Socket events (server → client)

`init`, `message`, `messages`, `receipt`, `users`, `rooms`, plus relayed
`file:begin`, `file:chunk`, `file:ack`, `file:cancel` (relayed payloads carry
`from` instead of `to`).

- `init`: `{ version, instance }`; the client reloads if the server instance
  changes.
- `users`: `[{ name, pubKey }]`.
- `rooms`: `[{ room, hash, users }]`, where `hash` is a boolean indicating
  whether the room is password-protected (`false` for open rooms).
- `messages`: room history array sent after joining a room.

### Message objects

Message objects carry a `type`, `sender`, `recipient`, `ts`, and `message`.
Encrypted messages also carry `messageid` (64 hex chars). Clients may include
`ts` on outgoing encrypted messages; the server preserves a well-formed
timestamp and stamps `sender` from the socket name. The room verifier is not
included on relayed or stored messages: room membership established by the
join handshake is authoritative.

| Type | Meaning |
| --- | --- |
| 0 | server/system broadcast |
| 1 | private message (E2E, P-384 ECDH + HKDF-SHA256 secret) |
| 2 | room message (encrypted with derived room key) |
| 3 | `/me` action (can be private or room) |
| 4 | error |
| 5 | success |
| 6 | attention (e.g. fingerprint change) |
| 7 | info (connection prompts, local file status) |

Clients may send types 1–3; the server only routes type 1/3 direct messages
and type 2/3 room messages. Room messages require the socket to be a member
of that room (verified at join time).

### Encryption details

- **Domain-separated subkeys**: every base secret is expanded with HKDF-SHA256
  into independent, labelled keys — message encryption (`mechat-msg-enc-v3`),
  message MAC (`mechat-msg-mac-v3`), file meta encryption/MAC
  (`mechat-file-meta-enc-v3` / `mechat-file-meta-mac-v3`), and file chunk
  encryption/MAC (`mechat-file-chunk-enc-v3` / `mechat-file-chunk-mac-v3`).
  Encryption and authentication never share a key.
- **Message cipher**: plaintext is length-framed (2-byte big-endian length +
  UTF-8 bytes), then XORed with a pad stream
  `SHA-256(messageid ‖ counter ‖ msgEncKey)` for incrementing counters.
- **Authentication**: HMAC-SHA256 with `msgMacKey` over
  `mechat-msg-v3|recipient|type|messageid|sender|timestamp|` + ciphertext hex,
  appended to the ciphertext (32 bytes / 64 hex chars). Wrong recipient, type,
  message ID, sender, or timestamp fails the MAC. Clients reject duplicate
  message IDs per conversation to block replay.
- **DM secrets**: native WebCrypto P-384 ECDH validates the 97-byte
  uncompressed public point and derives a 48-byte shared secret. HKDF-SHA256
  with info `mechat-dm-p384-v1` is then hashed to a 64-hex-char secret. The
  server independently validates each public point using OpenSSL ECDH.
- **Room keys**: PBKDF2-HMAC-SHA256 (600,000 iterations, native WebCrypto)
  over the password and per-room 16-byte hex salt, then
  HKDF-SHA256 with info `mechat-room-enc-v1` for the encryption key and
  `mechat-room-auth-v1` for the join verifier. The verifier is never the
  encryption key. Open rooms use a fixed public key (see `SECURITY.md`).
- **File cipher**: same pad stream with per-file ID, tag (`meta`/`chunk`),
  and chunk offset, using the independent file subkeys; HMAC contexts bind
  both endpoints, chunk sequence, and file metadata (`size`/`start`).

## HTTP endpoints

| Endpoint | Description |
| --- | --- |
| `GET /` | App HTML |
| `GET /js/main.js` | Bundled client JavaScript |
| `GET /css/app.css`, `/favicon.ico` | Static assets |
| `GET /messages` | Server-tab history `{ messages }` |
| `GET /messages/:room` | Room history if the room exists and the `X-Mechat-Room-Verifier` header matches; 404 otherwise, 429 when rate-limited. The verifier is not accepted in the query string. |
| `GET /_debug/state` | Debug state when `MECHAT_DEBUG_ROOMS` is set |

## Limits and safeguards

- Names: 1–20 chars, unique online, alphanumeric/hyphen/underscore.
- Rooms: `#` plus up to 20 chars from letters, digits, hyphen, underscore,
  dot, plus, and hash; max 100 joined rooms per socket. `#general` is joined
  automatically on login (and on reconnect) and does not count against the
  100-room cap; leaving it keeps the room itself alive and empty.
- Messages: max 16 KiB UTF-8 plaintext on the client; ciphertext max 32,836
  hex chars on the server.
- Files: max 128 MiB, 64 KiB chunks, 8 concurrent sends per socket, 4 concurrent
  receives and 256 MiB total receive budget per client; 30 s idle-ack timeout
  (reset on progress) and 120 s receive stall timeouts. File signaling is
  paused across socket disconnects, re-authenticated before resuming, and
  resumes at the first unacknowledged chunk; duplicate chunks are re-acked.
  Socket heartbeat tolerates a 60 s mobile stall (20 s ping interval).
- Per-socket token-bucket rate limits for messages, room changes, name/pubkey
  updates, room info, receipts, and file events; failed room joins are rate
  limited per IP and per room; history reads are rate limited per IP with a
  global fallback. Rate-limit maps use bounded LRU eviction and periodic expiry.
- Global/per-IP socket limits, active-room and aggregate history-byte limits,
  a 2 MiB Socket.IO packet limit, and slow-client queue/buffer disconnects.
  Room history is trimmed fairly across active rooms before global oldest-first
  eviction; permanent `#general` is retained even when its history is trimmed.
