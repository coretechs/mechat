# mechat.io
A simple end-to-end encrypted chat using socket.io.

mechat.io implements client-side end-to-end encryption for all private messages using a hash-based block cipher algorithm. It relies on crypto.getRandomValues for seed generation. UTF-8 is supported.

Messages in group chat rooms are encrypted with the room password.

## Running

```
npm install
node app/server.js        # dev, port 6543 (config/default.json)
NODE_CONFIG_ENV=prod node app/server.js
```

## Tests

```
npm test                  # unit suite (node:test, spawns its own server)
npm run test:browser      # end-to-end check: two headless chromium clients,
                          # names + E2E keys, encrypted DM round-trip,
                          # receipts, rooms, room-list rendering
```

## Message protocol

Socket events: `init`, `set name`, `set pubkey`, `room info`, `join room`,
`leave room`, `message`, `messages`, `receipt`, `users`, `rooms`.

Message objects carry a `type`:

| Type | Meaning |
| --- | --- |
| 0 | server/system broadcast |
| 1 | private message (E2E, curve25519 shared secret) |
| 2 | room message (encrypted with the room password) |
| 3 | /me action |
| 4 | error |
| 5 | success |
| 6 | attention |
| 7 | info (connection prompts) |

Encrypted messages carry `messageid` (the pad is a counter stream over
`messageid ‖ counter ‖ secret`), the ciphertext+HMAC in `message`, and for
rooms the room-password `hash`. Room keys are PBKDF2-HMAC-SHA256 over the
password with a per-room salt; DM secrets are HKDF over a curve25519
shared secret.