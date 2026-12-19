# TASK — 30 · registry back button is mobile-only

- **Task:** the `‹ registry` back button (`#backToList`) must only appear in
  mobile mode (≤640px, chat view); desktop must never show it.
- **Stage:** delivered. D-1 (desktop hides button) red-checked: without
  the base rule the gate fails `inline-block`; with it, 60/60 browser,
  M-1..M-9 intact, unit suite green.

## Root cause

`#backToList { display: none; }` lives inside the `@media (max-width: 640px)`
query (app.css:707). Outside the query the button has no rule, so desktop
renders it as a default-styled button in the chat panelHead.

## Acceptance criteria

| # | Behavior | Check |
| --- | --- | --- |
| 1 | desktop: `#backToList` computed display is `none` | new browser gate check D-1 |
| 2 | mobile list view: button hidden | M-4 path (unchanged) |
| 3 | mobile chat view: button visible + wired to list view | M-6/M-7 (unchanged) |
| 4 | everything else green | `npm test` + `npm run test:browser` |

## Evidence required

| Claim | Evidence required |
| --- | --- |
| desktop hides button | D-1 PASS in browser gate log |
| mobile flows intact | M-4..M-9 PASS in same log |
| unit suite green | `npm test` log |

## Boundaries

- Do not touch: index.html markup, client.js wiring, media-query chat-view
  styling, crypto, server.
- Do not redo: task 29 two-view behavior.

## Done when

Browser gate green with D-1 + M-1..M-9, unit suite green, docs updated.