# Run screen: notebook cells, status strip, failure rail

Date: 2026-11-12. Visual reference: option "A2. Chosen" in the throwaway mockup
(`tui-options-a.html`, scratchpad; not committed).

## Why

The live run screen (`tui/screens/run.py`) is hard to read: in the default "all" tab every
event is one truncated line, so you cannot see where an operation starts and ends, what it
returned, or which call failed. Navigation is keyboard-digits only; mouse does nothing and
the feed can never be navigated because `on_descendant_focus` sends focus back to the input.

The user loop: an analyst watches a run for 3-15 minutes (roughly 20-200 feed events,
`FEED_CAP` 500), steers it with typed messages, and needs to answer at a glance "what is it
doing now, what did each call return, did anything fail, what has it found".

## Goals

1. Every tool call is a bordered cell (Jupyter-style) that pairs the call with its result:
   clear start and end, status, duration, output preview, expandable.
2. The pipeline sidebar is removed; phase statuses live in a clickable strip at the top of
   the activity panel.
3. Findings panel stays on the right, always visible.
4. Fully drivable by mouse and by keyboard arrows.
5. Failures are findable instantly in a long run (rail + jump key).

## Non-goals

- No change to `RunModel`'s event production, the session, the prompt bridge, the case
  screen, or the home screen.
- No "open raw tool log" key: per-call logs live on the VM and nothing on the host maps a
  call to its log file.
- No "new activity" pill; following keeps today's rule (follow only while scrolled to end).
- No paging beyond `FEED_CAP` (existing shortcut stays).

## Anti-goals

- Typing a steering message must stay instant: no "press i first". The input keeps focus.
- `escape` keeps meaning stop. No new single-letter shortcuts that would eat typed text.
- Safety: all state/tool text stays rendered as inert `Content`/`Text` (no markup parsing),
  and `clean()` control-char stripping is preserved. Same as today.

## Layout (top to bottom)

```
topbar      case 0007 · 3f9a1c0b7e2d · RUNNING · step 5/7 · now: find_blob_candidates 0:12   elapsed 3:03
┌ Activity ───────────────────────────────── 12 calls ┐┌ Findings ─────────┐
│ 0 all  1 init ✓  2 triage ✓  3 indicators ✓ ✗1  ... ││ Verdict: pending  │
│ ── ✓ triage 0:15 · PE32+, packed .rsrc ──────────  ▕││ Alerts (2) ...    │
│  [3] ┌ triage sha256=3f9a1c0b7e2d ── 0:04 · 6.2s ✓┐▕││ Hypotheses ...    │
│      │ PE32+ executable ...                        │▕││ IOCs ...          │
│      │ ▸ 3 more lines                              │▕││ Children ...      │
│      └─────────────────────────────────────────────┘▕│└───────────────────┘
│  ▎ agent text, unboxed                              ▕│
└─────────────────────────────────────────────────────┘
prompt banner (unchanged)
› input (unchanged, keeps focus)
footer
```

- Removed: `#pipeline`, `#tabs`, `#phase-head`.
- `#findings` unchanged in content plus a new "Children" section listing
  `model.children` (sha12 + phase), which today lives in the pipeline. Widths and the
  `-narrow/-mid/-wide` breakpoints stay.

## Status strip (`#strip`)

- Segments: `0 all`, then one per phase in `PHASES` (7: init ... report), numbered 1-7.
- Each shows its status mark (○ ● ✓ ✗ from `StepState.status`) and, if any call in that
  phase failed, a red `✗N`.
- The selected segment is highlighted (today's selected-tab style). Narrow width: names are
  dropped except the selected one (today's tab rule).
- This replaces `TABS` (5 groupings) with the 7 real phases, so filter and status match
  1:1. The filter is a single phase or all.

## Cells

A "cell" is built from one `tool` FeedEvent plus the `result` FeedEvent with the same
`tool_use_id` (paired in the view; a result whose call is not in view renders as its own
cell). Kinds:

| Event | Rendering |
|---|---|
| tool (+ result) | Bordered box. Left gutter `[n]` (call number, `[*]` while running). Border title: agent tag if not main, case tag if a child sample, tool name bold, args muted. Border subtitle: start `m:ss`, duration (result.at - tool.at), ✓ / ✗ / ●. |
| text | Unboxed, left bar `▎`, agent tag if not main. |
| you | Unboxed, yellow left bar, `you ›`. |
| orphan result | Same box as a call, titled with its line. |

Cell body:
- Running: `⠋ running m:ss` (spinner frame advances on the existing render tick).
- Done: first 4 lines of the result detail, then `▸ N more lines` if longer.
- Expanded: full result detail (already capped at `PREVIEW_CHARS`), preceded by the args
  JSON only when the one-line args were cut (today's `LINE_CHARS` rule).
- Failed: red border; result body shown in error color.
- Selected: accent border + left accent edge (red edge when failed).

Phase divider (all-filter only, at each phase change): `── <mark> <phase> <took> · <summary> ──`
using `StepState.summary`, which today shows in the pipeline.

The time ruler from today (time only when it changes) is replaced by the per-cell start time
in the subtitle.

## Failure rail (`#rail`)

1 column right of the feed. Marks at positions proportional to cell index:
red = failed cell, yellow = you, accent = running, bright = selected. Clicking a mark selects
that cell and scrolls to it. Cells without a mark leave the rail blank.

## Keys and mouse

The input keeps focus (today's `on_descendant_focus` stays). Screen bindings act on the feed:

| Key | Action | Notes |
|---|---|---|
| ↑ / ↓ | select previous / next cell, scroll it into view | Input does not use up/down |
| enter on empty input | expand/collapse selected cell | non-empty input still sends; prompts still answered as today |
| ctrl+e | expand/collapse all | existing binding, now works in every filter |
| ctrl+n | select next failed cell (wraps) | |
| ctrl+y | copy selected cell's output to clipboard (`App.copy_to_clipboard`) | |
| 0-7, [ / ] | change filter | only while input is empty (today's digit rule) and no question prompt pending |
| pgup / pgdn / ctrl+home / ctrl+end | scroll | unchanged |
| escape, ctrl+b, ctrl+r, ctrl+q | unchanged | |

Mouse: click a cell selects it; click its title row or `▸ more` toggles it; click a strip
segment filters; click a rail mark jumps; wheel scrolls. Clicks must not leave focus off the
input (existing behavior covers this).

Selection: starts on the newest cell. While the selection is on the last cell and the feed is
at the end, new cells move the selection to the newest (follow). Changing filter selects the
newest cell in that filter.

## Constraints

- Textual 8.2.8 (installed). Cells as widgets mounted into `#feed`; `FEED_CAP` trimming and
  incremental mounting stay. Expanding a cell updates only that cell.
- A result arriving for an already-mounted call updates that cell in place (not a new
  widget).
- Tests in `tests/test_tui_app.py` that target removed widgets (`#pipeline`, `#tabs`,
  `#phase-head`, tab-number semantics, the time-ruler test) are rewritten for the new
  widgets; behavior tests (prompts, steering, stop, quit, report, findings, focus) keep
  passing unchanged except for selectors.
- No em-dashes in files (user hook).

## Left to the builder

- Widget structure for cells (one custom `Widget` vs `Static` with borders), as long as the
  border title/subtitle show as specified.
- Spinner glyph set and exact colors (use existing theme tokens: `$accent`, `$error`,
  `$warning`, `$success`, `MUTED`).
- Whether the rail is a custom render widget or a column of `Static`s.

## Calls made by the assistant (not discussed with the user)

1. Input keeps focus; shortcuts use ctrl or apply only on empty input (anti-goals above).
2. `o` raw-log key dropped (no host mapping). `y` became `ctrl+y`; `n`/`N` became `ctrl+n`
   (wraps; no previous-failure key because `ctrl+p` is the command palette).
3. Strip uses 7 phases instead of 5 tab groups.
4. Children move into the Findings panel; phase summaries move into phase dividers.
5. Output preview is 4 lines.

## Settled during builder review (assistant's calls)

1. Dividers are live: one per main-sample phase, kept in a phase -> widget map and
   refreshed on each dirty render (mark, took, summary). Only a main-sample phase change
   emits a divider; child-sample events (`e.case` set) never do, they show under the current
   main divider with their case tag. This fixes today's divider flip-flop on interleaving.
2. With a prompt pending, enter on empty input keeps today's behavior (permission: hint;
   question: nothing). ↑ / ↓, ctrl+n, ctrl+y stay active during prompts.
3. `[n]` is a global call number: the call's position among all tool events of the run,
   assigned once per `tool_use_id`, stable across filters and trimming. The "N calls" border
   subtitle counts calls in the current filter.
4. Every cell kind (call, text, you, orphan result) is selectable; text and you cells show
   selection as an accent left bar on a tinted background. ctrl+y copies: call -> result
   detail, or the args JSON if no result yet; text/you -> full text. Follow targets the
   newest cell of any kind.
5. `FEED_CAP` counts widgets (cells + dividers), as today. ctrl+e sets a screen-wide expand
   default that applies to newly mounted cells and resets every mounted cell to it; a
   per-cell toggle overrides only that cell until the next ctrl+e.
6. The running spinner and its m:ss counter update from the existing unconditional 1 s
   clock interval, touching only running cells.
7. ctrl+n searches within the current filter.
