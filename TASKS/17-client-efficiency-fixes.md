# TASK — Client efficiency + correctness fixes (round-3 review A/B/C)

> Contract first, code second. Source: Dec 17 2026 codebase review (efficiency
> + best practices). Client-side items only; server items live in Task 18.

- **Task:** Fix the probe-verified client bugs (quadratic padXor, NaN length
  error, /msg body slicing), the receipt-persistence bug, and the client
  hygiene items — no wire-format change, byte-identical cipher output.
- **Stage:** delivered (2026-12-17) — 58/58 unit, 37/37 browser

## Probe corrections (the review's claims, tested)

- **B-1 claim "stores under the wrong key + double-appends": half-died on
  the red run.** `receipt.recipient` IS the right tab key, and the normal
  flow never double-appends (sent DMs ride in on the receipt path alone).
  The real defects: append-only cache writes (a repeated receipt duplicates
  the entry), inactive-tab receipts dropped entirely, and own-DM cache
  insertion depending solely on a receipt that can be lost.
- **The replacement fix then broke on the green run**: caching under
  `receipt.sender` is wrong because the server relays receipts to
  `receipt.sender` — the processing client is always the ORIGINAL sender,
  whose tab is `receipt.recipient`. Final: key `receipt.recipient`,
  replace-by-id.

## Findings (review IDs)

- **A-1:** `padXor` re-parses the whole pad every block — O(n²). Measured
  119ms for a 16KiB message; parse-only-the-new-block is 3.1ms, byte-identical.
- **A-2:** `/join` and `/leave` over-length error: `"…" + APP.maxRoomLength - 1
  + " characters"` — precedence yields "NaN characters". Probe-verified.
- **A-3:** `/msg` slices the body via `message.indexOf(parsed[1])` from 0 —
  a recipient that is a substring of `/msg` corrupts the body
  (`/msg ms hi` → "g ms hi"). Probe-verified. (`/me` is already safe: the
  switch matches `parsed[0]` exactly.)
- **B-1:** `processReceipt` stores under `receipt.recipient` (= own name, not
  the tab key) and double-appends; sent DMs are never cached at all (the
  append condition excludes own DMs), so a sent DM vanishes from the pane on
  tab switch and the receipt checkmark never persists.
- **C-1:** string-eval `setTimeout("document.title = …")`.
- **C-2:** deprecated `unescape`/`escape` → `TextEncoder`/`TextDecoder`;
  `substr` → `slice`; `location.reload(true)` → `location.reload()`.
- **C-3:** dead code: `escapeHtml`, `validateUrl` (no call sites).
- **C-4:** `util.js` becomes the shared module (guarded `module.exports`) so
  the server can require it — the server-side half lands in Task 18.
- **C-5:** decrypt-failure `throw new Error(ex)` → `return`.
- **C-6:** `APP.messages` cache unbounded → per-tab array of `{id, html}`,
  capped at 500 (server-history parity).

## Acceptance criteria

| # | Behavior | Check |
| --- | --- | --- |
| 1 | Cipher output byte-identical after the padXor rewrite; pad stream = H(id‖counter‖secret) blocks; 16KiB message round-trips | new unit test in test/security.test.js (vm-loaded real client scripts) |
| 2 | Over-length `/join`/`/leave` error reads "longer than 20 characters", never NaN | browser check |
| 3 | `/msg ms hello-substring` delivers exactly "hello-substring" to a user named "ms" | browser check (exact-text, red shows "g ms …") |
| 4 | Sent DM persists across tab switch with its receipt checkmark; receipt replaces (never duplicates) the cached entry; cap 500 holds | browser check + code inspection |
| 5 | No string-arg setTimeout, no escape/unescape, no substr, no reload(true), no dead escapeHtml/validateUrl | grep |
| 6 | Decrypt failure returns after reporting instead of throwing | code inspection |
| 7 | Full gates: unit suite + browser check green | npm test, npm run test:browser |

## Evidence required

| Claim | Evidence required |
| --- | --- |
| red proven | browser run + unit run before the fix (evidence/task17-red.txt) |
| cipher unchanged | padXor stream test + B-8 round-trip browser check still green |
| receipt persists | browser check green after tab round-trip |

## Boundaries

- Do not touch: wire format, MAC/pad construction (padXor rewrite must be
  output-identical), curve25519.js, js-sha256.js, server.js (Task 18),
  computeSecrets caching (B-2, explicitly deferred by decision owner).
- Do not redo: Tasks 11–16 hardening.

## Done when

`npm test` and `npm run test:browser` both fully green with the new checks
present, and evidence/task17-red.txt shows the pre-fix failures.