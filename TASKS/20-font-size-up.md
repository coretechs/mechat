# TASK — 20 · UI font size +20%

- **Task:** Increase the default font size across the whole UI by 20%, and
  confirm the mobile layout (≤640px media query) still looks right.
- **Stage:** delivered (contract → build → verify → deliver all green).

## Result

- Two-line change in `app/css/app.css`: `html { font-size: 120%; }` root
  switch + `body { font-size: 18px }` (was 15px, the only px font-size).
- **Font probe** (evidence/fontcheck.js): 16 font-styled elements at
  1440×900 and 390×844, before vs after — all ratios exactly 1.2000
  (evidence/task20-fonts.txt).
- **Layout probe** (evidence/fontlayout.js): 32/32 — no horizontal overflow
  either viewport, no panelHead clipping, header/panels inside viewport,
  chat input 42.2px/19.2px tall vs 20.16/13.44px fonts post-login, login
  path works, zero page errors (evidence/task20-layout.txt). One probe
  bug found and fixed (pre-login `hidden` #chatInputArea measures 0×0 —
  lesson committed).
- **Gates:** 58/58 unit, 37/37 browser (evidence/task20-tests.txt).
- Screenshots: evidence/task20-{desktop,mobile}-{before,after}.png.

## Approach

All font sizes in `app/css/app.css` are `rem` (root-relative), `em` (parent-
relative), or one stray `px` (`body: 15px`). So the whole UI scales by exactly
×1.2 with two edits:

- `html { font-size: 120%; }` — every `rem` (and therefore every `em`) rule
  scales 1.2×; `html` has no other font-size declaration so this is the single
  root switch, desktop and mobile together.
- `body { font-size: 15px }` → `18px` — the only px font-size; px ignores the
  root switch, so it is bumped by hand (15 × 1.2 = 18).

## Acceptance criteria

| # | Behavior | Check |
| --- | --- | --- |
| 1 | Every text element renders at exactly 1.2× its previous computed size (desktop) | Playwright probe: computed font-size of every font-styled element, before vs after, ratio = 1.2 |
| 2 | Same on mobile (≤640px) | Same probe at 390×844 viewport |
| 3 | Mobile looks ok: no horizontal overflow, panels/input/tabs not clipped | Probe: `scrollWidth <= innerWidth`; screenshots `evidence/task20-{desktop,mobile}.png` visually inspected |
| 4 | No regressions in app behavior | `npm test` (58) + `npm run test:browser` (37) green after the CSS change |

## Evidence required

| Claim | Evidence required |
| --- | --- |
| fonts scaled ×1.2 | `evidence/task20-fonts.txt` (before/after table with ratios) |
| mobile ok | probe overflow line + `evidence/task20-mobile.png` |
| tests green | `evidence/task20-tests.txt` |

## Boundaries

- Do not touch: `app/js/*` (fx.js rebinding order, crypto), `app/server.js`,
  `app/index.html`, panel vh heights, scrollbars, colors — CSS font sizes only.
- Do not redo: task 19 layout; the mobile media query stays, only its values
  scale via the root switch.
- `#chatInput` mobile `height: 0.7rem` is font-relative and scales with it —
  intentional, same proportion as before.

## Done when

Probe ratios are all 1.2 on both viewports, overflow check passes on mobile,
both test suites green, screenshots inspected, WORKSTATE updated.