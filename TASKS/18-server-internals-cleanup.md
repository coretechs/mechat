# TASK — Server internals cleanup + shared util (round-3 review)

> Client-side sibling of Task 17. Server items from the same review.

- **Task:** Server hygiene and boundary work: __dirname-safe startup, O(1)
  name→socket map, pure getRooms with explicit pruning, type/messageid
  boundary guards, fallthrough cleanup, dead-code removal, and requiring the
  shared util.js instead of duplicated hex/timestamp helpers.
- **Stage:** delivered (2026-12-17) — 58/58 unit, 37/37 browser

## Red/green notes

- **Red carried by B-3** (ENOENT spawning from app/) and **B-6** (type-9
  room message delivered). B-4 and B-5 are invariant tests — green before
  the fix too (the old O(n) scan and the getRooms side-effect sweep were
  already behaviorally correct); the tests pin the invariants the refactor
  must not break.
- **Harness bug found during the red run:** the first B-5 test's spawn-wait
  promise had no resolve path — it failed at its 10s timeout AND leaked the
  mini-server, which held the test runner open for minutes (the "suite
  hang"). Fixed with a resolve-on-startup-line + exit-early guard; lesson
  committed to LESSONS.md.

## Findings (review IDs)

- **B-3:** `VERSION = JSON.parse(fs.readFileSync("package.json"))` is
  CWD-relative — the server dies when started from outside the repo root.
  The js reads next to it already use `__dirname`.
- **B-4:** `getSocketByName` is an O(n) scan per receipt/DM/name-check →
  maintain a `socketsByName` Map at set-name/disconnect.
- **B-5:** `getRooms()` mutates `roomHashes`/`roomSalts` as a broadcast
  side effect; `getUsersInRoom` returns `0` or an array. → explicit prune on
  leave/disconnect, pure getter, `[]` return.
- **B-6:** message handler validates recipient/hash/length but not `type`
  (raw client injects render classes 0–7) or `messageid` (arbitrary DOM id).
  Rules: `type` present ⇒ integer 1–3, room branch ⇒ {2,3}, DM branch ⇒ {1,3};
  `messageid` present ⇒ string ≤ 64 chars. Absent stays tolerated
  (direct-emit clients; the suite emits message-less type-1 packets).
- **B-7:** `/messages/:room` calls `next()` after `res.json` on the success
  path — `next()` belongs in the else branch only.
- **C-2/C-3:** dead `ENV` const, dead `https` import, `substr` → `slice`
  (via the shared util).
- **C-4:** server requires `app/js/util.js` (Task 17 adds the guarded
  exports) for byteArrToHex/hexToByteArr/pad/getFormattedUTCTimestamp and
  drops its local copies. The V-13 "identical validation" drift test becomes
  a single-source test.

## Acceptance criteria

| # | Behavior | Check |
| --- | --- | --- |
| 1 | Server boots when spawned with cwd=app/ (NODE_CONFIG_DIR set) | new boundary test (red pre-fix: ENOENT) |
| 2 | Rename moves the DM route: old name dead, new name live | new boundary test |
| 3 | Everyone leaves/disconnects → messages, roomHashes AND roomSalts pruned; getRooms is pure | extended B-19 debug-endpoint assertions + new leave-sweep test |
| 4 | type 9 / object messageid / 65-char messageid / cross-branch type dropped; valid 1–3 delivered | new boundary test matrix |
| 5 | /messages/:room: hash match → JSON; else → 404 (B-17 regression) | existing tests green |
| 6 | No ENV/https/dead helpers in server.js; server.js requires js/util.js and defines no duplicate | grep + rewritten V-13 unit test |
| 7 | Full gates green | npm test, npm run test:browser |

## Evidence required

| Claim | Evidence required |
| --- | --- |
| red proven | boundary suite run before the fix (evidence/task18-red.txt) |
| single source | rewritten C-4 unit test + grep output |

## Boundaries

- Do not touch: wire format, rate-limit constants, coalescer timings,
  client.js/crypto.js/ui.js (Task 17), config system.
- Do not redo: Tasks 11–16 guards (B-6 adds to them, does not replace).

## Done when

`npm test` fully green including the new boundary tests and the rewritten
C-4 test, and evidence/task18-red.txt shows the pre-fix failures.