# PROJECT.md

> Filled in by the agent during intake (AGENTS.md, Step 0). No placeholders
> may remain before code is written.

## What we're building

mechat.io is an existing end-to-end encrypted chat over socket.io: an Express
server serving a vanilla-JS client, with client-side E2E encryption of private
messages via a hash-based block cipher (curve25519 key exchange, room passwords
for group rooms). The current phase is **refactor and hardening**: improve code
quality, dependencies, and robustness of the existing app **without changing
observable behavior**. "Working" means the server and client run unchanged from
a user's perspective and every refactor is proven by the verification checks
below.

## Stack and environment

- Languages / frameworks: Node.js ≥ 26 (CommonJS), Express 5, socket.io 4,
  vanilla JS client (bundled at request time by `app/server.js`, no build
  step; `app/js/util.js` is shared by both the bundle and the server)
- Package manager: npm
- Install: `npm install`
- Run: `node app/server.js` (port 6543, `env`/`port` from `config/default.json`)

## Verification

- Tests: `npm test` — node:test suites (`test/*.test.js`), each spawning the
  real server on its own port (69 tests as of task 22, cancel/cleanup)
- Browser: `npm run test:browser` — headless chromium, two+ pages, real
  E2E key exchange, wire-format cross-checks against node:crypto
  (48 checks as of task 22, file transfer F-0…F-8)
- CI: `.github/workflows/ci.yml` runs both on push to master
- Other checks:
  1. Server starts: `node app/server.js` boots and logs `Express server started on port 6543`
  2. HTTP surface: `curl -s localhost:6543/` returns the app HTML; `curl -s localhost:6543/messages` returns JSON
  3. Client bundle routes: `curl -s localhost:6543/js/main.js` and `/js/thirdparty.js` return JavaScript
  4. UI-affecting changes additionally require a browser check

## Decision owner

The user (daniel). Ask when a requirement is ambiguous or a refactor choice has
real trade-offs. Do not guess.

## Constraints

- **Crypto is sensitive**: `app/js/crypto.js` (hash-based block cipher),
  `app/js/curve25519.js`, `app/js/js-sha256.js`, and key-exchange flow in
  `app/js/client.js` must be preserved behaviorally; refactors there need the
  extra care (and ideally a behavior-preservation test).
- **Android keyboard workarounds** in the client (see git history:
  "workaround android+chromium keyboard idiocy", "back to function syntax")
  must not be casually removed.
- **No framework migration** (no React/bundler); keep the no-build, server-side
  JS concatenation model unless the user approves otherwise.
- Deployment target: mechat.io — production runs behind **nginx**, which
  terminates TLS (https is live; no native `https.createServer`, `ssl/` is
  legacy). Nginx proxies plain HTTP to the app on port 6543; keep the config
  system working.

## Team tier

T0 — single agent does everything (rules file, tests, exits). No reviewer or
parallel-reader tier yet; escalate only if T0 rules start breaking.