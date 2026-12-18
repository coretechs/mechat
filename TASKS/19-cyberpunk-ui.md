# TASK — 19: Cyberpunk UI overhaul

- **Task:** Full visual overhaul of the client — cyberpunk/hacker terminal
  aesthetic (neon, scanlines, matrix rain, boot sequence, decrypt-scramble
  messages, synth blips) with zero changes to observable chat behavior.
- **Stage:** deliver ✅

## Acceptance criteria

| # | Behavior | Check |
| --- | --- | --- |
| 1 | Page loads as a dark neon terminal: matrix rain background, scanlines, glowing panels, styled header/tabs/lists/input | browser screenshot |
| 2 | A boot sequence types system diagnostics on load, fades, is skippable by key/click | browser screenshot + inspection |
| 3 | New received/sent messages render with a brief decrypt-scramble that always converges to the exact text | browser check (live DM shows exact text) |
| 4 | Subtle WebAudio blips on send/receive with a sound toggle; failures are silent (no pageerror) | inspection + no page errors in browser gate |
| 5 | All existing behavior intact: names, tabs, DMs, rooms, /me, receipts, TOFU, XSS-as-text, logout | `npm test` 58/58 + `npm run test:browser` all green |
| 6 | `/js/main.js` bundle includes fx.js; no server logic changes | curl the bundle, diff is one concat line |
| 7 | Mobile layout still stacks (chatList/chatText/input order preserved) | CSS media query inspection |

## Evidence required

| Claim | Evidence required |
| --- | --- |
| UI overhaul looks right | screenshots in evidence/ (boot, chat with DM + rooms) |
| tests pass | task19-unit.txt, task19-browser.txt logs |
| no behavior change | green unit + browser gates (unchanged pass counts) |

## Boundaries

- Do not touch: server socket logic, crypto, wire format, message flow.
- Server edit limited to: adding `fx.js` to the client bundle concat.
- Do not change: DOM ids, `#<name>_tab` structure (firstElementChild = label),
  `.fingerprint`/`[data-room]`/`data-name` selectors the browser check uses,
  message span structure, `document.title` blink strings.
- Keep native JS, no new dependencies, no build step.

## Done when

`npm test` and `npm run test:browser` are fully green after the overhaul and
screenshots show the cyberpunk UI.

## Result (delivered)

- **Files:** `app/index.html` (rewrite, ids kept), `app/css/app.css`
  (rewrite), `app/js/fx.js` (new — boot, matrix rain, decrypt scramble,
  WebAudio blips, clock; hooks displayMessage/processMessage/processMessages/
  selectTab/sendTo by rebinding so client.js/ui.js are untouched),
  `app/server.js` (+1 concat line: fx.js into the bundle).
- **Gates:** 58/58 unit (evidence/task19-unit.txt), 37/37 browser
  (evidence/task19-browser.txt), 13/13 programmatic UI probe + mobile probe
  (evidence/task19-uicheck.txt), zero uncaught page errors.
- **Shots:** task19-boot.png, task19-alice.png, task19-bob-dm.png,
  task19-mobile.png.
- **Known gaps, stated:** three early probe reds were probe bugs, not app
  bugs (see uicheck note — self-/msg has always errored: computeSecrets
  skips self); boot overlay is visual-only (fill/press pass through,
  pointer-events: none); Google Fonts link degrades to monospace offline.