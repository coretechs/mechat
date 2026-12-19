# Task 29 — mobile two-view refactor: registry-first, tap-to-chat

- **Stage:** delivered + fixed. 78/78 unit, 59/59 browser (M-1..M-9).
  Fix: setView moved from createTab to user-action sites (processMessage
  auto-opens the server tab); M-8 covers re-tap re-entry; M-9 covers
  1rem/~42px mobile row tap targets.

## Goal

On mobile (≤640px) a freshly connected user lands on the full operator/
channel list instead of a 13vh strip, taps a name to open the chat, and
returns via a back button. Desktop unchanged.

## Changes

1. `index.html`: `<body data-view="list">`; `#backToList` button in the
   chat panelHead.
2. `app.css` (≤640px query): `data-view="list"` hides #chatText +
   #chatInputArea and gives #chatList 62dvh; `data-view="chat"` hides
   #chatList and shows #backToList; row spans get tap padding.
3. `ui.js`: `setView(v)`; `createTab` switches to chat view;
   `DOM.backToList` wired in client.js back to list view.
4. `browser-check.js`: M-4 reworked (after naming still list view),
   M-6 tap-user-row → chat view + DM tab + chatInput ≥16px, M-7 back
   button → list view.

## Acceptance criteria

| # | Criterion | Check |
|---|---|---|
| 1 | mobile lands on list view, chat hidden | M-4 |
| 2 | tapping a user row opens chat view + DM tab | M-6 |
| 3 | back button returns to list view | M-7 |
| 4 | desktop flows unchanged | full browser gate |
| 5 | unit suite green | `npm test` |

## Boundaries

- Desktop layout, crypto, server untouched.
- data-view attribute is inert outside the media query.

## Done when

gates green with M-1..M-7, docs updated, committed.