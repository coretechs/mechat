# TASK — 23 · File icons → small labeled buttons

- **Task:** The ⬆/⬇ glyphs are too small. Turn the send icon and the
  transfer indicators into little buttons: arrow as icon, UL/DL labels.
- **Stage:** delivered. 32/32 layout + 5/5 mobile probes, 69/69 unit,
  48/48 browser.

## Result

- ui.js: registry icon text `⬆ UL`; files.js: indicator chips `⬆ UL 42%`
  / `⬆ UL ✓` / `⬇ DL 42%` / `⬇ DL 200.0 KB` (ready).
- CSS: bordered chips — 1px border + tinted bg per state (cyan send,
  amber receive, mint done/ready), hover glow, `user-select: none`,
  0.78–0.8rem. Same click targets, same titles; no behavior change.
- Mobile: the ready chip measures 130px at 390px viewport, rows don't
  overflow (fontlayout + file-mobile probes re-run).

## Design

- Registry send icon: `[⬆ UL]` — bordered chip, dim until hover (neon
  cyan glow), `user-select: none`, ~0.8rem (up from 0.85em of 15px body).
- Indicators become the same chip family, slightly smaller:
  - sending: `[⬆ UL 42%]` cyan · done: `[⬆ UL ✓]` mint, non-clickable
  - receiving: `[⬇ DL 42%]` amber · ready: `[⬇ DL 200.0 KB]` mint,
    bold + pulse, click-to-save (title keeps the filename)
- 1px borders + tinted backgrounds in each state's color; hover glow.
- Text changes: ui.js (icon label) + files.js renderTx/renderRx. No
  behavior change — same click targets, same titles.

## Acceptance criteria

| # | Behavior | Check |
| --- | --- | --- |
| 1 | Buttons render with labels on desktop + mobile, no overflow/wrap breakage | fontlayout probe + file-mobile probe re-run |
| 2 | All file flows still work (clicks, cancel, download) | 48/48 browser + 69/69 unit |

## Done when

probes + gates green, committed.