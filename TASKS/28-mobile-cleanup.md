# Task 28 — mobile/keyboard one-off cleanup + sentinel/timer/gate fixes

- **Stage:** delivered. 78/78 unit, 55/55 browser (incl. new M-1..M-5
  mobile gate at 390×844). Stash dropped.

## Goal

Standardize or remove the surviving one-off Android/mobile fixes and the
other oddities found in the 2026-12-19 audit, without changing behavior
anywhere else.

## Changes

1. **viewport zoom lock** — index.html: drop `maximum-scale=1,
   user-scalable=0` (old a93fab6 "prevent mobile zoom"). Mobile input
   fonts go ≥16px (0.7rem → 0.85rem at the 120% root = 16.3px) so iOS
   focus-zoom is no longer needed.
2. **keyboard workaround** — client.js: remove the undocumented
   `e.preventDefault()` from `nameInput.onkeyup` (dd4e394 "android+chromium
   keyboard idiocy"; keyup is non-cancelable for text insertion and
   chatInput never had it). The max-length slice stays.
3. **focus scatter** — init() no longer focuses nameInput (fx.js boot
   finish owns startup focus); fx.js drops its dead `if(DOM.nameInput)`
   guard. toggleName keeps ownership of identity-focus.
4. **mobile vh → dvh** — app.css mobile query: 13vh/25vh get dvh
   fallbacks (vh line kept for old engines).
5. **#chatInput mobile height** — `height: 0.7rem` (== font-size) →
   `1.6rem` with the new 0.85rem font.
6. **sentinels** — util.js getCookie returns `""` not `0`; client.js
   getUser/getRoom return `null` not `false`; dead `getPubKey` deleted
   (zero callers).
7. **blink timer null guard** — client.js main timer: `if(t)` before
   touching a closed tab's firstElementChild.
8. **mobile gate** — test/browser-check.js gains a 390×844 section:
   viewport-meta check, no horizontal overflow, input fonts ≥16px,
   chatInput visible after naming. Mobile layout now gated by
   `npm run test:browser` instead of ad-hoc evidence scripts.
9. **git hygiene** — drop stash@{0} (stale task-8 disconnect prune,
   superseded by task 11 / B-19 in-tree; 47 pre-squash commits become
   unreachable).

## Acceptance criteria

| # | Criterion | Check |
|---|---|---|
| 1 | viewport meta has no user-scalable/maximum-scale | M-1 in browser gate |
| 2 | no horizontal overflow at 390×844 | M-2 in browser gate |
| 3 | mobile input fonts ≥16px, chatInput visible after naming | M-3/M-4 in browser gate |
| 4 | name-set / DM / room flows unchanged | full browser gate green |
| 5 | unit suite green | `npm test` |
| 6 | no getPubKey / `return false` / `return 0` sentinels remain | grep |
| 7 | stash dropped | `git stash list` empty |

## Boundaries

- Crypto files, wire format, server logic untouched.
- Desktop CSS untouched (mobile media query only).
- fx.js boot sequence otherwise untouched.

## Done when

`npm test` + `npm run test:browser` green with the new M-1..M-4 checks,
greps clean, stash dropped, docs updated.