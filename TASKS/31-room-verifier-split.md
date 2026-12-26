# TASK — Room verifier/encryption-key split + failed-join throttling

> Copy to `TASKS/<n>-<name>.md`. Contract first, code second. Every acceptance
> criterion is a behavior the user receives, with the check that proves it.

- **Task:** Split the room wire `hash` (verifier) from the room encryption key,
  throttle failed joins per-IP and per-room, enable `trust proxy` behind nginx,
  and validate room-hash format on join — so a captured/stored wire value no
  longer decrypts room traffic and password guessing is bounded.
- **Stage:** contract (intake → contract → reproduce → build → verify → review → deliver)
- **Origin:** blah.txt Critical (key == verifier, introduced by Task 25) +
  password-rooms audit findings 1, 3, 5, hygiene. Tier 3 (random room key
  via DM distribution) and Tier 2 (PAKE) explicitly deferred — see DECISIONS.

## Acceptance criteria

| # | Behavior | Check |
| --- | --- | --- |
| 1 | Wire `hash` on join / `/msg` / `/me` is an HKDF verifier (`mechat-room-auth-v1`), never the encryption key (`mechat-room-enc-v1`); a room message captured on the wire does not decrypt under the wire hash, only under the HKDF enc key | browser check: pwroom envelope decrypts under node-derived HKDF enc key, `env.hash` == node verifier and != enc key; unit test: `deriveRoomKeys` matches node HMAC mirror for both labels |
| 2 | Server stores/compares only the verifier; open rooms join with the recomputed `OPENROOMHASH` verifier constant and still report `hash: false`; password rooms report `true` | unit test: `OPENROOMHASH` provenance (server constant == client `deriveRoomKeys("", fixed salt).verifier` == node mirror); socket test: open-flag test green |
| 3 | `join room` rejects non-64-lowercase-hex hashes (incl. `""`, `"deadbeef"`) on creation and on existing-room joins; creating with `OPENROOMHASH` normalizes the stored salt to the fixed open salt | socket test: malformed hashes rejected; open-verifier creation with a random salt stores the fixed salt and an honest joiner gets in |
| 4 | Failed joins are throttled per client IP and per room: fresh sockets from the same IP, and fresh sockets from many IPs against one room, stop getting the `invalid password` oracle after the burst and get a rate-limit message instead | socket test: 15 fresh-socket wrong joins to one room → first 10 oracle, rest rate-limited (per-room bucket binds even though each socket is fresh) |
| 5 | Behind a proxy, `req.ip` (history bucket) and the failed-join IP bucket use the real client IP: `trust proxy` enabled in prod (`MECHAT_TRUST_PROXY=1` also works), off in dev/test | inspection + unit test: `app.set("trust proxy", 1)` gated on env var/prod env; history throttle test still green in test env |
| 6 | Hash comparisons on join, `/messages/:room`, and room-message relay are constant-time | inspection: `hashEquals` via `nodeCrypto.timingSafeEqual` at all three sites |
| 7 | Plaintext room passwords are no longer kept in `APP.roomPasses` (dead storage); failed joins restore the previously-working room keys instead of clobbering them | grep: no `roomPasses` in `app/`; browser gate green |
| 8 | No regression: password-room history decrypts for a fresh joiner; open-room, DM, file and other suites unaffected | `npm test` and `npm run test:browser` green |

## Evidence required

| Claim | Evidence required |
| --- | --- |
| Wire hash != encryption key | browser-check output (N-1 block) + `test/security.test.js` deriveRoomKeys mirror test |
| Failed-join throttling binds fresh sockets | new socket test output in `npm test` |
| trust proxy gated correctly | grep + http throttle test green |
| Full regression | `npm test` and `npm run test:browser` logs saved under `evidence/` |

## Boundaries

- Do not touch: PBKDF2 iteration count (measured 298 ms at 50k in JS/V8;
  600k would block ~3.6 s per join — defer with rationale in DECISIONS),
  DM crypto / curve25519, file transfer, room salt generation, history caps.
- Do not redo: Task 25 HTTP history throttle, field allowlist, CSP, socket
  origin check. Tier 2 (PAKE) and Tier 3 (DM-distributed random room key +
  rekey) are deferred design decisions, not part of this task.
- Breaking change accepted: pre-Task-31 room state dies with the deploy
  restart (rooms are memory-only; wire `hash` format changes from PBKDF2
  output to HKDF verifier). No migration path — same precedent as Task 14.

## Done when

`npm test` and `npm run test:browser` both green, with the new acceptance
tests (1–4) passing and `evidence/task31-*.txt` logs saved.
