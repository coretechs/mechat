# TASK — 24 · Server tab left spacing

- **Task:** The "server" tab text touches the panel's left border; give
  it a little breathing room.
- **Stage:** contract

## Cause

`.activeTab, .inactiveTab { padding: 0.25em 0.6em; }` but
`#serverTab { padding-left: 0; }` zeroes the left side — the text node
starts flush against the panel border.

## Fix

`#serverTab { padding-left: 0.55em; }` — 9.9px desktop / 6.3px mobile
(em-scaled with the tab font; still tighter than a middle tab's 0.6em).

## Acceptance

| # | Behavior | Check |
| --- | --- | --- |
| 1 | Server tab text starts ≥ 6px right of the panel's inner edge | probe: text-node range vs panel box |
| 2 | Tabs still fit/scroll, no regressions | 48/48 browser (tab flow exercised heavily) |

## Done when

probe green + browser gate green, committed.

## Result

- 0.45em first pass measured 5.2px on mobile (em-scaled down) — bumped
  to 0.55em: 9.9px desktop / 6.3px mobile, 2/2 probe, 48/48 browser.
- Probe note: the first probe measured the element box (padding lives
  INSIDE it, gap read 0 even after the fix) — switched to a text-node
  Range for the real glyph box.