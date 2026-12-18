# TASK — 22 · File transfer: cancel + indicator cleanup

- **Task:** Add cancel for file transfers (both sides: click the live
  indicator mid-transfer) and clean indicators/state up when transfers
  finish, are cancelled, or the peer's row disappears.
- **Stage:** delivered. 69/69 unit (11 file tests), 48/48 browser (F-6/7/8).

## Result

- `file:cancel` relay + `filecancel` bucket (10/6s); the canceler's
  server-side `fileSends` entry is deleted on cancel → the 8-cap releases.
- Client: `filesOnCancel` checks tx and rx by id (one side owns each);
  generic `filesTxCleanup`/`filesRxCleanup(id, why, notify)`; live
  indicators are click-to-cancel (title set, CSS cursor).
- Cleanup: download click drops the rx entry + indicator; `filesRenderAll`
  silently drops transfers whose peer row is gone.
- **Probe-caught test bugs (app was fine):** F-6 first failed on a 4MB
  file that fit the 64-chunk burst and finished before the click; then on
  F-4's completed tx lingering in its 5s "sent ✓" window — the wait must
  be name-keyed, not length-keyed. Isolated in 90s with
  evidence/cancel-probe.js instead of 60s full-suite cycles.

## Design

**Cancel** — clicking a live (non-ready) indicator cancels that transfer:
- New relayed event `file:cancel` `{ to, id }` → server stamps `from`,
  relays, rate bucket `filecancel` (10 burst / 1-6s), and deletes the
  canceler's own `socket.fileSends` entry (frees the 8-slot cap).
- Client: one `filesOnCancel` handler checks both maps by id — a transfer
  id is owned by exactly one side as tx and the other as rx:
  - tx hit → cleanup (timer, state, indicator) + status line.
  - rx hit → cleanup + status line.
- Local cancel: `filesTxCleanup(id, why, notify)` / `filesRxCleanup(id,
  why, notify)` — `notify` emits `file:cancel` to the peer; the peer-side
  abort is silent (the status line already names the peer).
- Ordering is safe: the begin (alice→bob) is emitted before bob's cancel
  can reach the server, and server→bob emits preserve order, so bob always
  sees begin-then-cancel (net zero rx entries).

**Indicator cleanup**
- Receiver **download** click: download, then delete the rx entry and the
  indicator (Blob released, no stale ⬇ forever).
- `filesRenderAll` (every users re-render): a transfer whose peer row is
  gone is dropped silently — the row *is* the indicator's home; no orphans.
- Sender paths already cleaned up (done-after-5s, abort) — kept.

## Acceptance criteria

| # | Behavior | Check |
| --- | --- | --- |
| 1 | Sender cancel: click live ⬆ indicator → tx gone locally, `file:cancel` relayed, receiver's rx entry dropped, no ready indicator appears | Browser F-6 |
| 2 | Receiver cancel: click live ⬇ indicator → rx gone locally, sender's tx aborts via relay | Browser F-7 |
| 3 | Download click removes indicator + rx entry (nothing stale after save) | Browser F-8 |
| 4 | Server: cancel relays with `from`, guards drop garbage, cancel frees a send slot | test/file-transfer.test.js (+2) |
| 5 | No regressions | full `npm test` + `npm run test:browser` green |

## Boundaries

- crypto.js / server cipher surface untouched; no wire change beyond
  `file:cancel`. css: cursor/hover on live indicators only.

## Done when

69/69 unit, 48/48 browser, state files + PROJECT counts updated, committed.