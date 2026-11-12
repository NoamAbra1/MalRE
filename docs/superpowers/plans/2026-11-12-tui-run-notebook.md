# Run Screen Notebook Cells Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace the run screen's one-line feed, pipeline sidebar and tabs with notebook cells, a phase status strip, and a failure rail, fully drivable by mouse and arrow keys.

**Architecture:** New widgets live in `tui/screens/feed.py` (`Cell`, `Divider`, `Rail`); `tui/screens/run.py` keeps owning layout, state, bindings and the render tick, and pairs each tool event with its result by `tool_use_id` into one `Cell`. `RunModel` is unchanged except that `TABS` goes away and `events_for` filters by a single phase.

**Tech Stack:** Python 3.11+, Textual 8.2.8, pytest + anyio (Textual `run_test` pilot), uv.

**Spec:** `docs/superpowers/specs/2026-11-12-tui-run-notebook-design.md`

## Owner decisions

None open. The spec (approved 2026-11-12) settled every user-facing choice; plan-level calls are listed at the end.

## Global Constraints

- Textual 8.2.8 (`textual>=8.2.8` in pyproject). No new dependencies.
- All event/state text renders through `Content` / `Text` (never markup strings) and keeps `clean()`; no `\x1b` or `\x07` may reach a widget.
- The `#say` input keeps focus at all times; `on_descendant_focus` stays. Cells are not focusable.
- `escape` = stop, `ctrl+b` home, `ctrl+r` report, `ctrl+q`/`ctrl+c` quit: unchanged.
- No new single-letter shortcuts. Digits and `[` `]` act only while `#say` is empty and no question prompt is pending.
- `FEED_CAP = 500` counts widgets in `#feed` (cells + dividers).
- No em-dashes in any file; comments only for non-obvious constraints (project CLAUDE.md).
- Run tests with `uv run pytest ...`; conventional commits, no `Co-Authored-By` trailer.

## Review Focus

1. A result whose call cell was trimmed by `FEED_CAP` (or is outside the current filter) must render as its own orphan cell, never crash or attach to the wrong cell. Test in Task 2.
2. Tool args, results and agent text containing Textual markup (`[red]x[/red]`) or terminal escapes (`\x1b]0;PWN\x07`) must render literally / stripped. Test in Task 2.
3. Interleaved child-sample and subagent calls must not create extra phase dividers; they sit under the current main divider with their case / agent tag. Test in Task 2.
4. An empty filter (phase not started) must leave selection empty, and arrows, enter, `ctrl+n`, `ctrl+y` must do nothing rather than crash. Test in Task 3.
5. A run that stops or errors while a call is pending must stop that cell's spinner and show `no result`. Test in Task 2.

## File Structure

| File | Responsibility |
|---|---|
| `tui/model.py` | remove `TABS`; `events_for(phase: str \| None)` |
| `tui/screens/feed.py` (new) | `Cell`, `Divider`, `Rail` widgets and their messages; formatting helpers |
| `tui/screens/run.py` | layout, strip, feed building/pairing, selection, bindings, findings |
| `tui/app.tcss` | styles for strip, cells, dividers, rail; drop pipeline/tabs/phase-head/Collapsible rules |
| `tests/test_tui_app.py` | run-screen tests rewritten for strip/cells/selection/rail |
| `tests/test_tui_model.py` | `events_for` test updated |
| `tui/README.md` | layout picture, feed description, keys table |

All tasks touch `run.py` and `test_tui_app.py`, so they run sequentially (no parallel waves).

---

### Task 1: Status strip replaces pipeline and tabs

**Files:**
- Modify: `tui/model.py` (`TABS`, `events_for`)
- Modify: `tui/screens/run.py` (compose, `_render_clock`, `_render_tabs`, `_render_phase_head`, `_render_findings`, `BINDINGS`, `check_action`, `action_tab`)
- Modify: `tui/app.tcss`
- Test: `tests/test_tui_app.py`, `tests/test_tui_model.py`

**Interfaces:**
- Produces: `RunModel.events_for(phase: str | None) -> list[FeedEvent]` (None = all).
- Produces: `RunScreen.phase: str | None` (replaces `RunScreen.tab`); `RunScreen.action_filter(index: int)` where 0 = all and 1-7 = `PHASES[index - 1]`; `RunScreen.action_filter_step(delta: int)` for `[` (-1) / `]` (+1), clamped to 0..7.
- Produces: `#strip` is a `Horizontal` of 8 `Static` segments with ids `seg-0`..`seg-7` and class `seg`; the selected one has class `-on`. Clicking a segment calls `action_filter(i)`.
- Produces: `RunScreen._phase_fails(phase: str) -> int` (count of `result` events with `is_error` in that phase), reused by Task 2 dividers.

- [ ] **Step 1: Update model test** `test_events_for_tab_filters_by_phase_set` -> `test_events_for_filters_by_phase`: same four `_call`s as today; `len(m.events_for(None)) == len(m.events) == 8`, `{e.phase for e in m.events_for("report")} == {"report"}`, `len(m.events_for("report")) == 2`, `len(m.events_for("verdict")) == 2`, `len(m.events_for("triage")) == 4` (`rank_signals_tool` has no phase, so it stays in triage).

- [ ] **Step 2: Rewrite strip/filter tests in `test_tui_app.py`**

Replace `test_pipeline_marks_running_and_done_steps`, `test_tab_5_shows_only_report_phase_events`, `test_phase_tab_header_shows_start_duration_and_tool_calls`, `test_narrow_tabs_drop_names_except_the_selected_one`, `test_pipeline_init_shows_case_name_and_summaries_stay_one_line`, and update every `screen.tab` assertion to `screen.phase`. New/changed tests:

```python
async def test_strip_marks_running_done_and_pending_phases(tmp_cases):
    # after init_case + triage: seg-1 contains "init ✓", seg-2 "triage ●", seg-7 "report ○"
async def test_strip_counts_failed_calls_per_phase(tmp_cases):
    # pe_info is_error=True -> _text(seg-3) contains "✗1"; seg-2 has no "✗"
async def test_digit_filters_to_one_phase(tmp_cases):
    # triage + write_report + done; press "7" -> screen.phase == "report",
    # no feed widget text contains "triage"; press "0" -> screen.phase is None
async def test_brackets_step_the_filter_and_clamp(tmp_cases):
    # "]" x2 -> phase == "triage"; "[" x5 -> phase is None
async def test_clicking_a_segment_filters(tmp_cases):
    # await pilot.click("#seg-4") -> screen.phase == "decompile"; _say(screen).has_focus
@pytest.mark.parametrize("width,names", [(80, False), (160, True)])
async def test_narrow_strip_drops_names_except_selected(tmp_cases, width, names):
    # ("decompile" in _text(seg-4)) is names; "all" in _text(seg-0) always
async def test_findings_list_child_samples(tmp_cases):
    # _tool("9", "triage", sha="cd"*32) -> findings text has "Children (1)" and "cdcdcdcdcdcd"
async def test_no_pipeline_or_tabs_widgets(tmp_cases):
    # not screen.query("#pipeline") and not screen.query("#tabs") and not screen.query("#phase-head")
```

Digit tests that used old tab numbers move to the new mapping: `3`->`indicators`, `4`->`decompile` (`test_tab_keys_work_while_permission_prompt_pending`, `test_digit_switches_tab_only_while_say_is_empty`; rename both s/tab/filter/).

- [ ] **Step 3: Run, expect failures**

Run: `uv run pytest tests/test_tui_app.py tests/test_tui_model.py -q`
Expected: the new/renamed tests FAIL (no `#strip`, no `phase` attribute).

- [ ] **Step 4: Implement**

- `model.py`: delete `TABS`; `events_for(phase)` filters `e.phase == phase`.
- `run.py`: compose drops `#pipeline` and `#tabs`/`#phase-head`; `#middle` holds `#strip` then `#feed`; bindings `0`-`7` -> `filter(i)` (footer shows one entry `0-7 Phase`), `[` / `]` -> `filter_step(-1/1)`, all `priority=True`; `check_action` gates `filter` and `filter_step` exactly as `tab` was gated. Segment text: `f" {i} {name} {mark}"` plus `f" ✗{n}"` in `$error` when `_phase_fails > 0`; narrow drops `name` except on the selected segment (today's rule). Mark per phase = `_STEP_MARK[step.status]`; segment 0 uses `_mark(all steps)`.
- `_render_findings` appends `Children (N)` with one line `sha12 phase` per `model.children` entry (omit the section when empty).
- `_render_clock` keeps top bar + clock; pipeline rendering is deleted. `StepState.summary` is no longer shown here (Task 2 dividers show it).
- `app.tcss`: delete `#pipeline`, `#tabs`, `#phase-head` rules and narrow overrides for `#pipeline`; add `#strip { height: 1; margin-bottom: 1; }` and `.seg { width: auto; }`, `.seg.-on { background: $accent; color: $text; text-style: bold; }`.

- [ ] **Step 5: Run, expect pass**

Run: `uv run pytest tests/test_tui_app.py tests/test_tui_model.py -q`
Expected: all PASS except feed-shape tests owned by Task 2 (they still pass against the old feed if untouched; if any break only because tabs are gone, update their selectors now).

- [ ] **Step 6: Commit** `feat: replace run pipeline and tabs with a clickable phase status strip`

**Done when:** `uv run pytest tests/test_tui_app.py tests/test_tui_model.py -q` exits 0.

---

### Task 2: Notebook cells and live phase dividers

**Files:**
- Create: `tui/screens/feed.py`
- Modify: `tui/screens/run.py` (`_render_feed`, `_event_widget` deleted, `_render_clock`, `action_toggle_results`, `check_action`)
- Modify: `tui/app.tcss`
- Test: `tests/test_tui_app.py`

**Interfaces:**
- Consumes: `RunScreen.phase`, `RunScreen._phase_fails` (Task 1).
- Produces in `tui/screens/feed.py`:
  - `PREVIEW_LINES = 4`, `SPINNER = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"`
  - `def duration(seconds: float) -> str`: `"6.2s"` under 60 s, else `m:ss`.
  - `class Cell(Static)`: `__init__(self, first: FeedEvent, number: int | None, t0: float, expanded: bool)`. `first` is a `tool`, `text`, `you`, or orphan `result` event. Attributes `first`, `result: FeedEvent | None`, `number`, `expanded`. Properties `failed -> bool` (result is error, or first is an error result), `running -> bool` (first is a tool and result is None). Methods `attach_result(result: FeedEvent) -> None`, `set_expanded(on: bool) -> None`, `tick(now: float, ended: bool) -> None`, `copy_text() -> str` (result detail, or the call's args JSON if no result; text/you: full text). CSS classes: `cell` plus one of `-call`, `-note`, `-you`; state classes `-failed`, `-running`, `-selected` (Task 3 sets `-selected`).
  - `class Divider(Static)`: `__init__(self, phase: str)`; `show(step: StepState, took: str, fails: int) -> None` renders `── <mark> <phase> <took> · <summary> ✗N ──` (omit empty parts).
- Produces in `RunScreen`: `_cells: dict[str, Cell]` (tool_use_id -> cell), `_numbers: dict[str, int]` (tool_use_id -> global call number), `_dividers: dict[str, Divider]`, `_expanded: bool` (expand-all default), `_feed_cells() -> list[Cell]` (children of `#feed` that are `Cell`, in order).

Cell rendering (a call):
- `border_title`: `[n] ` + agent tag (if not main, italic `$text-secondary`) + case tag (if set, bold `$warning`) + tool name bold + args muted. Running: `[*]`.
- `border_subtitle`: `m:ss` start (relative to `t0`) + ` · ` + `duration` + ` ✓` / ` ✗` / ` ●`.
- body: running -> `⠋ running m:ss`; ended with no result -> `no result` muted; done -> first `PREVIEW_LINES` lines of `result.detail or result.text`, then `▸ N more lines` muted if longer; expanded -> args JSON (`first.detail`) only when `len(first.text) >= LINE_CHARS`, then the full detail; failed body in `$error`.
- Notes (`text`): full `detail` wrapped, agent tag prefix; `you`: `you › ` bold `$warning` + text.

- [ ] **Step 1: Replace the feed helpers and feed-shape tests**

`_feed_lines` becomes `_cells(screen) -> list[Cell]` and `_cell_text(c: Cell) -> str` = `str(c.border_title or "") + " | " + str(c.border_subtitle or "") + " | " + _text(c)`. Delete/replace: `test_tab_0_shows_one_line_per_event`, `test_feed_marks_each_phase_start_with_a_divider_in_all_tab_only`, `test_phase_tab_shows_tool_args_json_only_when_line_was_cut`, `test_feed_marks_failed_result_with_cross`, `test_feed_shows_time_only_on_calls_when_it_changes`, `test_all_view_long_line_is_one_trimmed_line`, `test_phase_tab_shows_agent_text_once`, `test_ctrl_e_expands_and_collapses_all_results_in_phase_tab`, `test_state_result_shows_summary_line_in_feed`; update `test_steering_message_appears_in_feed`, `test_event_burst_renders_far_fewer_times_than_events` (cap: `len(screen.query_one("#feed").children) <= 500`), `test_feed_stays_at_bottom_when_prompt_banner_opens`, `test_page_keys_scroll_feed_while_say_keeps_focus` to use `_cells`.

```python
async def test_call_and_result_share_one_cell(tmp_cases):
    # _tool("1","triage","line1\nline2") -> exactly 1 Cell; title has "[1] triage sha256=";
    # body has "line1" and "line2"; subtitle ends with "✓"
async def test_call_numbers_are_global_across_filters(tmp_cases):
    # triage, extract_strings, pe_info -> press "3": cells titled "[2] extract_strings", "[3] pe_info"
async def test_failed_call_cell_has_cross_and_failed_class(tmp_cases):
    # pe_info "boom" is_error=True -> cell.has_class("-failed"), subtitle ends "✗", body "boom"
async def test_running_call_shows_spinner_then_result(tmp_cases):
    # feed only the AssistantMessage of _tool("1","triage") -> "-running", title "[*]", body "running";
    # then feed the UserMessage -> same Cell object, not running, title "[1]"
async def test_stopped_run_freezes_pending_call(tmp_cases):          # Review Focus 5
    # pending call then press escape -> cell body "no result", not "-running" after a tick
async def test_long_result_previews_four_lines_and_expands(tmp_cases):
    # result "\n".join(f"r{i}" for i in range(10)) -> body has r0..r3, "▸ 6 more lines", no r4;
    # ctrl+e -> body has r9; ctrl+e -> r9 gone
async def test_args_json_shows_only_when_line_was_cut(tmp_cases):  # parametrize ({},False),({"note":"z"*200},True)
    # ctrl+e then ('"sha256"' in _text(cell)) == shows_json
async def test_expand_all_applies_to_cells_arriving_later(tmp_cases):
    # ctrl+e, then feed a 10-line result -> new cell body has r9
async def test_agent_text_is_a_note_with_full_text(tmp_cases):
    # TextBlock("word " * 40 + "\nsecond line") -> one Cell with "-note"; _text has "second line" and no "…"
async def test_steering_message_is_a_you_note(tmp_cases):
    # type "check overlay" + enter -> last cell has "-you" and text "you › check overlay"
async def test_state_result_body_shows_summary_line(tmp_cases):
    # _rich_state() -> cell body contains "state saved: 2 alerts, 3 IOCs, 1 open hypotheses"
async def test_dividers_once_per_main_phase_and_update_live(tmp_cases):   # Review Focus 3
    # init_case(NEW), triage, child triage (sha="cd"*32), extract_strings, child extract_strings
    # -> Divider phases == ["init", "triage", "indicators"]; triage divider text contains "✓" and
    # its summary; child cells' titles contain "cdcdcdcdcdcd"
async def test_dividers_hidden_in_phase_filter(tmp_cases):
    # press "2" -> no Divider in #feed
async def test_orphan_result_gets_its_own_cell(tmp_cases):                # Review Focus 1
    # feed UserMessage([ToolResultBlock("zz", "late", None)]) alone -> one Cell, body "late", no crash
@pytest.mark.parametrize("evil", ["[red]x[/red]", "x\x1b]0;PWN\x07y"])
async def test_cell_text_is_literal_and_stripped(tmp_cases, evil):        # Review Focus 2
    # _tool("1","triage", evil, note=evil) -> "\x1b" and "\x07" not in _cell_text; "[red]x[/red]" kept literally
```

- [ ] **Step 2: Run, expect failures**

Run: `uv run pytest tests/test_tui_app.py -q`
Expected: new cell tests FAIL (`tui.screens.feed` missing).

- [ ] **Step 3: Implement `tui/screens/feed.py`** per Interfaces. `Cell` re-renders title, subtitle and body in one private `_paint()` called from `__init__` (via `on_mount`), `attach_result`, `set_expanded`, `tick`. `tick` advances `SPINNER[int(now) % len(SPINNER)]`; with `ended=True` and no result it paints `no result` and drops `-running`.

- [ ] **Step 4: Rewire `RunScreen._render_feed`**

Algorithm (the part signatures do not determine):

```text
on reset (filter change): remove all children; clear _cells, _dividers; _shown = 0
for e in model.events[_shown:]:
    if e.kind == "tool" and e.tool_use_id not in _numbers: _numbers[id] = len(_numbers) + 1
    if phase filter set and e.phase != phase: continue
    if e.kind == "result" and e.tool_use_id in _cells: _cells[id].attach_result(e); continue
    if phase is None and e.case is None and e.phase not in _dividers: new Divider -> batch, _dividers[e.phase]
    cell = Cell(e, _numbers.get(e.tool_use_id) if e.kind == "tool" else None, _t0, _expanded)
    if e.kind == "tool": _cells[id] = cell
    batch.append(cell)
mount batch[-FEED_CAP:]; trim children beyond FEED_CAP and drop trimmed ones from _cells/_dividers
follow: if feed was at scroll end, scroll_end
```

Divider refresh: in `_render_dirty` and `_render_clock`, for each `_dividers` item call `show(step, took, self._phase_fails(phase))` with `took = _mmss((step.ended or now) - step.started)` when started. Running cells: `_render_clock` calls `cell.tick(now, model.status in _ENDED)` for every `cell.running` in `_cells`. `action_toggle_results`: flip `_expanded`, `set_expanded` on every `_feed_cells()`. `check_action("toggle_results")` returns True always. Delete `_feed_phase`, `_feed_time`, `_event_widget`, the `Collapsible` import.

- [ ] **Step 5: CSS** `.cell.-call { border: round $panel-lighten-2; border-title-color: $text-primary; border-subtitle-color: $foreground-muted; padding: 0 1; margin: 1 0 0 0; height: auto; }`, `.-failed { border: round $error; }`, `.-running { border: dashed $accent; }`, `.-note { border-left: outer $panel-lighten-2; padding: 0 1; margin-top: 1; height: auto; }`, `.-you { border-left: outer $warning; }`, `Divider { margin-top: 1; color: $text-secondary; text-style: bold; text-wrap: nowrap; text-overflow: clip; }`. Delete `#feed Collapsible`, `#feed CollapsibleTitle`, `#feed > .line`, `#feed > .phase-rule` rules.

- [ ] **Step 6: Run, expect pass**

Run: `uv run pytest tests/test_tui_app.py tests/test_tui_model.py -q`
Expected: PASS.

- [ ] **Step 7: Commit** `feat: show run activity as notebook cells with live phase dividers`

**Done when:** `uv run pytest tests/test_tui_app.py tests/test_tui_model.py -q` exits 0.

---

### Task 3: Selection, arrows, mouse, next failure, copy

**Files:**
- Modify: `tui/screens/feed.py` (`Cell.Clicked` message, `on_click`)
- Modify: `tui/screens/run.py`
- Test: `tests/test_tui_app.py`

**Interfaces:**
- Consumes: `Cell`, `_feed_cells()`, `_cells` (Task 2).
- Produces: `Cell.Clicked(Message)` with fields `cell: Cell`, `toggle: bool` (True when the click is on the border-title row, `event.y == 0`, or on the `▸ N more lines` row, the last content row).
- Produces: `RunScreen.selected: Cell | None`; `RunScreen.select(cell: Cell | None, scroll: bool = True) -> None` (moves `-selected`, scrolls it into view with `scroll_to_widget(animate=False)`); actions `action_move(delta: int)`, `action_next_failure()`, `action_copy()`. Task 4 consumes `select` and `selected`.

Bindings (all `priority=True`): `up` -> `move(-1)`, `down` -> `move(1)` (footer `↑↓ Cell`), `ctrl+n` -> `next_failure` (footer `Next failure`), `ctrl+y` -> `copy` (footer `Copy`), `ctrl+e` footer `Expand all`.

Behavior:
- Selection starts on the newest cell. After mounting new cells, if `selected` was the last cell (or None) and the feed was at scroll end, select the newest. Filter change selects the newest cell in the filter (None if empty).
- `on_input_submitted`: keep the permission branch first; then `if not text: if pending is None and self.selected: self.selected.set_expanded(not self.selected.expanded); return`.
- `action_next_failure`: first `-failed` cell after `selected` in `_feed_cells()`, wrapping; no-op if none.
- `action_copy`: `self.app.copy_to_clipboard(cell.copy_text())`, then `notify(f"copied {n} characters")`; no-op without selection.
- `on_cell_clicked`: `select(cell)`; toggle when `message.toggle`. Focus stays on `#say`.
- Trimming a selected cell sets `selected` to the first remaining cell.

- [ ] **Step 1: Write failing tests**

```python
async def test_selection_starts_on_newest_and_arrows_move_it(tmp_cases):
    # 3 calls -> selected is cells[-1]; "up" -> cells[-2] has "-selected", cells[-1] not; "down" back
async def test_arrows_clamp_at_ends(tmp_cases):
    # "up" x5 on 3 cells -> cells[0]; "down" x5 -> cells[-1]
async def test_enter_on_empty_input_toggles_selected_cell(tmp_cases):
    # 10-line result; "enter" -> expanded; "enter" -> collapsed; sessions[0].calls == []
async def test_enter_with_question_pending_does_not_toggle(tmp_cases):
    # question prompt pending, "enter" on empty -> selected.expanded is False, prompt still shown
async def test_ctrl_n_jumps_to_next_failure_and_wraps(tmp_cases):
    # calls ok, fail(A), ok, fail(B); selected = cells[-1] (B); ctrl+n -> A; ctrl+n -> B
async def test_new_cells_follow_only_when_on_last(tmp_cases):
    # gate script: 2 calls, "up", then release 1 more call -> selected still cells[0]-ish (unchanged);
    # "down" x5 then another call -> selected is the newest
async def test_click_selects_and_title_click_toggles(tmp_cases):
    # 10-line result in cells[0], 1 call after; pilot.click(cells[0], offset=(4, 2)) -> selected, not expanded;
    # pilot.click(cells[0], offset=(4, 0)) -> expanded; _say(screen).has_focus
async def test_ctrl_y_copies_selected_output(tmp_cases, monkeypatch):
    # monkeypatch AnalyzerApp.copy_to_clipboard to record; ctrl+y -> recorded == ["line1\nline2"]
async def test_empty_filter_keys_are_noops(tmp_cases):                    # Review Focus 4
    # triage only; press "6" (verdict, empty) -> selected is None; up, down, enter, ctrl+n, ctrl+y raise nothing
```

- [ ] **Step 2: Run, expect failures** `uv run pytest tests/test_tui_app.py -q`: new tests FAIL.
- [ ] **Step 3: Implement** per Interfaces and Behavior; CSS `.cell.-selected.-call { border: round $accent; }`, `.cell.-selected.-failed { border: heavy $error; }`, `.cell.-selected.-note, .cell.-selected.-you { background: $boost; border-left: outer $accent; }`.
- [ ] **Step 4: Run, expect pass** `uv run pytest tests/test_tui_app.py tests/test_tui_model.py -q`.
- [ ] **Step 5: Commit** `feat: navigate run cells with arrows, mouse, next-failure and copy`

**Done when:** `uv run pytest tests/test_tui_app.py tests/test_tui_model.py -q` exits 0.

---

### Task 4: Failure rail

**Files:**
- Modify: `tui/screens/feed.py` (`Rail`)
- Modify: `tui/screens/run.py` (compose: `Horizontal(#feed, Rail(id="rail"))` inside `#middle`)
- Modify: `tui/app.tcss`
- Test: `tests/test_tui_app.py`

**Interfaces:**
- Consumes: `RunScreen.select`, `RunScreen.selected`, `_feed_cells()` (Task 3).
- Produces: `class Rail(Widget)`, width 1. `set_marks(marks: list[str | None]) -> None` where each entry is one of `"failed"`, `"you"`, `"running"`, `"selected"`, or None, one per cell in feed order. `Rail.Jump(Message)` with `index: int`.
- Row for cell `i` of `n`: `row = round(i * (height - 1) / max(n - 1, 1))`. On collisions, priority `selected` > `failed` > `running` > `you`. Glyph `▐`; colors `$text` (selected), `$error`, `$accent`, `$warning`.
- Click at `y`: post `Jump` for the highest-priority marked index on that row; nothing if the row is blank.
- `RunScreen` recomputes marks in `_render_dirty` and after `select`; `on_rail_jump` -> `select(_feed_cells()[index])`.

- [ ] **Step 1: Write failing tests**

```python
async def test_rail_marks_failed_you_and_selected_rows(tmp_cases):
    # calls ok, fail, ok; steer "hi" -> screen.query_one(Rail)._marks == [None, "failed", None, "selected"]
async def test_rail_row_mapping():
    # pure: Rail.row_for(i=0, n=5, height=9) == 0; (4,5,9) == 8; (2,5,9) == 4; (0,1,9) == 0
async def test_clicking_rail_mark_selects_that_cell(tmp_cases):
    # 1 fail among 20 ok cells; click rail at its row -> selected is the failed cell; _say has focus
```

(`Rail.row_for(i: int, n: int, height: int) -> int` is a `staticmethod` holding the mapping above; `_marks` is the last list passed to `set_marks`.)

- [ ] **Step 2: Run, expect failures.**
- [ ] **Step 3: Implement**; CSS `#rail { width: 1; height: 1fr; }`, feed row container `height: 1fr`.
- [ ] **Step 4: Run, expect pass** `uv run pytest tests/test_tui_app.py tests/test_tui_model.py -q`.
- [ ] **Step 5: Commit** `feat: add a clickable failure rail beside the run feed`

**Done when:** `uv run pytest tests/test_tui_app.py tests/test_tui_model.py -q` exits 0.

---

### Task 5: Footer keys, README, full suite

**Files:**
- Modify: `tests/test_tui_app.py` (`test_footer_shows_feed_keys`)
- Modify: `tui/README.md` (layout block at line ~47, the Pipeline/Feed bullets ~60-79, the input/prompt paragraphs that mention tabs ~84-89, Keys table ~102-115)

- [ ] **Step 1: Update footer test**: shown bindings include `{"0", "up", "ctrl+n", "ctrl+e", "pageup"}` and exclude `{"1", "pagedown", "down", "]"}`.
- [ ] **Step 2: Run** `uv run pytest tests/test_tui_app.py::test_footer_shows_feed_keys -q`; fix binding `show` flags until it passes.
- [ ] **Step 3: Update `tui/README.md`** to the spec's layout drawing and keys table (strip with `0-7` / `[` `]` / click; cells; `↑↓`, enter on empty input, click title, `ctrl+e`, `ctrl+n`, `ctrl+y`; rail). Remove every mention of the pipeline panel and tabs. No em-dashes.
- [ ] **Step 4: Full suite** `uv run pytest -q` exits 0.
- [ ] **Step 5: Manual smoke** `uv run python -m tui` against an existing case is not possible offline for a live run; instead run the pilot-based tests above and take one screenshot with `app.save_screenshot()` from a scripted `run_test` (scratch script, not committed) to eyeball the layout.
- [ ] **Step 6: Commit** `docs: describe the notebook run screen and its keys in the TUI README`

**Done when:** `uv run pytest -q` exits 0 and `git status --short` is empty.

---

## Plan-level calls (assistant's, within the approved spec)

1. The call number `[n]` sits at the start of the cell's border title instead of a separate left gutter column: same information, one widget per cell instead of two.
2. Widgets go in a new `tui/screens/feed.py` so `run.py` (430 lines) does not grow further.
3. Click toggling is decided by row (title row or the `▸ more` row), so clicking inside the output to select text never collapses the cell.
