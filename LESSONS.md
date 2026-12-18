# LESSONS.md

> Every repeated failure becomes the last of its kind. When something breaks
> twice: name the missing piece, turn it into a rule, test, or hook here (or in
> the checks), and commit it. Read this file before starting any task.
>
> Format: `- [layer] symptom → rule that prevents it`
> Layers: harness / loop / graph / state / verification

- [template] fresh clone → run intake and fill PROJECT.md before writing code.
- [harness] `pkill -f 'node app/server.js'` kills its own shell → use the
  bracket trick: `pkill -f '[n]ode app/server.js'`.
- [loop] predicate/regex mysteriously false while the value "looks right" →
  dump the char codes / JSON.stringify the actual string before theorizing;
  the prompt was "please enter a name", not "choose a name".
- [verification] suite-green isn't proof the browser path works → the
  cookie-name reconnect crash hid behind socket.io 2's slow handshake and
  only a real-browser check caught it; keep `npm run test:browser` in the
  gate for any client-side change.
- [loop] library major upgrade → read the migration notes for collection
  type changes (v2 object hashes → v4 Maps) and dead callbacks (join/leave
  acks); grep every usage of the changed API before running anything.
- [harness] no gh CLI/token but SSH works → close stale Dependabot PRs by
  deleting their head branches over SSH; GitHub auto-closes orphaned PRs.
- [verification] node fetch "bad port" with a healthy server → undici
  enforces the WHATWG bad-port list (6000, 6665–6669, 10080…); pick test
  ports outside it (6551–6553) or use http.get.
- [loop] "leak" found by reading code → probe it before fixing; the room
  orphan turned out memory-only (join path resets history anyway). The fix
  was still right, but the test had to assert what's observable.
- [verification] payload truncated by a space split → when probing
  injection paths, check EVERY layer's parsing (client /join splits on
  spaces; raw socket bypasses that); probe the path an attacker actually
  controls, not the friendly one.
- [harness] external audit arrives → verify every new claim with a probe
  before adopting; og's report was mostly right but its deps section was
  stale (pre-Task-2/3 tree) and one rating (nonce chain) disagreed —
  cross-check section in the audit keeps both positions visible.
- [loop] "fixed" ≠ "fixes" → probe the FIX, not just the bug: task 8's
  disconnect prune passed its test (rejoin-fresh) yet was dead code —
  socket.io 4 empties socket.rooms before the disconnect handler; only
  instrumenting inside the handler exposed it.
- [verification] patched-server probes need __dirname-safe placement →
  server.js reads js/ files relative to __dirname; a patched copy in
  test/ or /tmp dies on startup. Put probe copies next to the original
  (app/) or patch a path constant.
- [verification] wait for propagation, not presence → the re-login DM
  raced the 100ms-coalesced users broadcast and the receiver MAC-failed
  against its stale secret; the check must wait for the new key to appear
  in the receiver's users list before sending (task 13).
- [verification] observation wrappers forward every argument → a
  `(ev, data)`-shaped emit wrapper truncated join room's `(room, hash, cb)`
  and the server's hash guard silently rejected the join — the probe broke
  the thing it was measuring (task 14).
- [verification] post-delivery audit → probe every new finding before
  adopting; Dec 17, 2026 audit found 5 defensive hardening items (V-1, V-3,
  V-6, V-12, V-13) that are **intent gaps** not bugs — document as Task 16
  backlog, not critical fixes. Design gaps (replay protection, forward
  secrecy) go to DESIGN-NOTES.md, not BACKLOG.md.
- [verification] a code review's findings are claims too → probe them before
  contracting. The round-3 review's "receipt stores under the wrong key and
  double-appends" died on its own red run (receipt.recipient IS the right
  tab key); the replacement fix then broke on the green run for the mirrored
  reason (receipts keep the ORIGINAL sender/recipient pair, the server
  relays to receipt.sender, so the processor's tab is receipt.recipient —
  not receipt.sender). Two probe corrections, one final design.
- [harness] bracket-trick pkill only hides the pattern itself → a command
  line containing the pattern ANYWHERE (e.g. `pkill -f '[n]ode --test';
  node --test test/x.js`) still matches its own shell. Split the kill and
  the run into separate invocations. Also: a spawn-wait promise with no
  resolve path fails at the timeout AND leaks the child — the leaked server
  held the test runner open for minutes (looked like a suite hang).
- [verification] rebinding a global does not rebind a registered listener →
  client.js registered APP.socket.on("message", processMessage) with the
  ORIGINAL reference before fx.js rebinding took effect, so socket-delivered
  messages bypassed every fx wrapper (receive blips never fired; only
  call-site-resolved names like sendTo were hooked). Re-register wrappers
  via socket.off/on. The fxBlip spy probe localized it in one run: ctx +
  send path healthy, receive path silent.
- [verification] a pre-login `hidden` element measures 0×0 → geometry
  probes must gate box checks on visibility (or assert only when the
  element is shown); the task-20 probe "failed" the hidden #chatInputArea
  pre-login and passed it post-login — the app was fine, the probe was
  wrong. Same family as the fxBlip spy lesson: suspect the probe first.
- [verification] a MAC context keyed on ONE side's variable silently fails
  on the other → both endpoints in the ctx. Task 21's first cut used
  `to` (recipient) in the file MAC ctx: the sender computes it, the
  receiver only has `from` — every begin/chunk failed MAC and vanished
  with no error anywhere. Rule: a ctx string must be computable
  identically from both ends' knowns (sender APP.name+peer, receiver
  from+APP.name).
- [loop] stream ciphers chunked by offset → the pad slice comes from the
  OFFSET, not from 0. Task 21's first fileEncrypt padded every chunk from
  block 0: one pad reused across the whole file (XOR-reuse leak) and the
  browser gate's byte-compare would have caught it — the protocol tests
  wouldn't (they never decrypt). Also: pad generation must be push-based;
  `out = out.concat(block)` in a loop is the task-17 A-1 O(n²) trap again
  (it hung the first suite run at 64KiB chunks).
- [verification] test ports drift into stray listeners → park new suite
  ports OUTSIDE the established cluster (6551-6553/6581/6771-6787), not
  adjacent to it. Task 21 picked 6552; a leaked listener from an earlier
  run made `npm test` fail 10/10 of its tests with EADDRINUSE while the
  file passed standalone. 6593 + two consecutive green runs is the proof.
- [verification] measuring broadcast amplification → read the TRIGGER map
  first (which events call broadcastUsers/broadcastRooms): set name triggers
  NEITHER (only set pubkey + disconnect for users, join/leave/pubkey/
  disconnect for rooms) — the round-5 first probe captured 0-byte payloads
  and "passed" without measuring anything; the corrected probe (set pubkey,
  dedicated capture socket) measured 120 KB × N. A probe that reports zero
  is a probe bug until proven otherwise.
