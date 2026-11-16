import asyncio
import json
import textwrap
import time

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.content import Content
from textual.events import DescendantFocus
from textual.screen import ModalScreen, Screen
from textual.widget import Widget
from textual.widgets import Footer, Input, Static

from tui.model import (
    PHASES, RunModel, StepState, clean, short_tool_name,
)
from tui.screens.case import CaseScreen
from tui.screens.feed import STEP_MARK as _STEP_MARK, Cell, Divider, Rail, mmss as _mmss
from tui.session import Prompt, PromptBridge
from tui.styles import MUTED, VERDICT_TOKEN, verdict_style
from tui.cases import CaseNotFound, resolve_case

STEER = "› steer the run, enter to send"
FINISHED = "run {} - ctrl+r report, ctrl+b home, or type to continue"
QUESTION = "The agent asked a question, type your answer and press enter"
PERMISSION_HINT = "Answer the permission prompt with y or n (v to view it all), then press enter"
ALLOW = "allow? y or n, then enter"
ALLOW_CLIPPED = "allow? y or n, v to view all, then enter"
VIEW_ALL = "v"
PROMPT_HEAD_ROWS = 2
PROMPT_TAIL_ROWS = 3
ANSWER = "option number or your answer, then enter"
IOC_SHOWN = 8
_ALLOW = {"y": True, "yes": True, "n": False, "no": False}
CLOSE_TIMEOUT = 5
RENDER_EVERY = 0.15
# shortcut: older events dropped from view, add paging if analysts need them
FEED_CAP = 500
_ENDED = ("idle", "stopped", "error")
_STATUS_LABEL = {"idle": "done", "error": "failed"}
_STATUS_COLOR = {"running": "$accent", "waiting for you": "$warning", "done": "$success",
                 "stopped": "$warning", "failed": "$error"}
_MARK_STYLE = {"●": "$accent", "✗": "$error", "✓": "$success", "○": MUTED}


def _mark(steps: list[StepState]) -> str:
    statuses = {s.status for s in steps}
    if "running" in statuses:
        return "●"
    if "failed" in statuses:
        return _STEP_MARK["failed"]
    return "✓" if statuses == {"done"} else "○"


def clip_preview(text: str, width: int) -> tuple[str, int]:
    """*text* cut to fit the banner as head, marker, tail; and how many chars were hidden.

    The tail is kept because a payload hidden behind padding sits at the end."""
    head, tail = PROMPT_HEAD_ROWS * width, PROMPT_TAIL_ROWS * width
    if len(text) <= head + tail:
        return text, 0
    hidden = len(text) - head - tail
    return f"{text[:head]}\n… {hidden} chars hidden …\n{text[-tail:]}", hidden


def _tool_title(prompt: Prompt) -> tuple[str, str]:
    return clean(short_tool_name(prompt.tool_name)), "bold $text-primary"


def _prompt_content(prompt: Prompt, width: int) -> tuple[Content, int]:
    if prompt.kind == "permission":
        # One line, not indented: the banner is a few rows high and indentation spends them.
        shown, hidden = clip_preview(json.dumps(prompt.input, default=str), width)
        return Content.assemble(_tool_title(prompt), "\n", (clean(shown), MUTED)), hidden
    questions = prompt.input.get("questions")
    ok = isinstance(questions, list) and prompt.index < len(questions)
    question = questions[prompt.index] if ok else None
    if not isinstance(question, dict):
        return Content(QUESTION), 0
    options = question.get("options") if isinstance(question.get("options"), list) else []
    labels = [clean(str(o.get("label", "") if isinstance(o, dict) else o)) for o in options]
    return Content("\n").join([Content.styled(clean(str(question.get("question", ""))), "bold"),
                               *[Content.assemble((f"  {i}) ", "$text-accent"), label)
                                 for i, label in enumerate(labels, 1)]]), 0


class PromptView(ModalScreen):
    """The whole input of a pending permission prompt, scrollable; the prompt stays pending."""

    BINDINGS = [Binding("escape", "close", "Back"), Binding("q", "close", "Back", show=False)]

    def __init__(self, prompt: Prompt):
        super().__init__()
        self.prompt = prompt

    def compose(self) -> ComposeResult:
        full = json.dumps(self.prompt.input, indent=2, default=str)
        with VerticalScroll(id="prompt-view"):
            yield Static(Content.assemble(_tool_title(self.prompt), "\n", clean(full)))
        yield Footer()

    def on_mount(self) -> None:
        view = self.query_one("#prompt-view", VerticalScroll)
        view.border_title = "Full input · esc to go back and answer"
        view.focus()

    def action_close(self) -> None:
        self.dismiss()


def _bullets(items: list[str], style: str, width: int) -> list[Content]:
    lines = []
    for item in items:
        wrapped = textwrap.wrap(item, width - 3) if width > 13 else [item]
        lines += [Content.assemble((" • " if i == 0 else "   ", style), part)
                  for i, part in enumerate(wrapped or [""])]
    return lines


class _SayInput(Input):
    def check_consume_key(self, key: str, character: str | None) -> bool:
        # Textual hides bindings for keys the focused Input consumes; RunScreen.check_action
        # hands a digit back to the input when it is being typed rather than used as a filter key.
        return super().check_consume_key(key, character) and not (
            (character or "").isdigit() or character in ("[", "]"))


class RunScreen(Screen):
    AUTO_FOCUS = "#say"
    HORIZONTAL_BREAKPOINTS = [(0, "-narrow"), (110, "-mid"), (140, "-wide")]
    BINDINGS = [
        *[Binding(str(i), f"filter({i})", "Phase", priority=True, show=i == 0,
                  key_display="0-7" if i == 0 else None)
          for i in range(len(PHASES) + 1)],
        Binding("left_square_bracket", "filter_step(-1)", "Phase", priority=True, show=False),
        Binding("right_square_bracket", "filter_step(1)", "Phase", priority=True, show=False),
        Binding("escape", "stop", "Stop"),
        Binding("pageup", "scroll_feed('page_up')", "Scroll", key_display="pgup/pgdn", priority=True),
        Binding("pagedown", "scroll_feed('page_down')", "Scroll", priority=True, show=False),
        Binding("ctrl+home", "scroll_feed('home')", "Top", priority=True, show=False),
        Binding("ctrl+end", "scroll_feed('end')", "Bottom", priority=True, show=False),
        Binding("up", "move(-1)", "Cell", key_display="↑↓", priority=True),
        Binding("down", "move(1)", "Cell", priority=True, show=False),
        Binding("ctrl+e", "toggle_results", "Expand all", priority=True),
        Binding("ctrl+n", "next_failure", "Next failure", priority=True),
        Binding("ctrl+y", "copy", "Copy", priority=True),
        Binding("ctrl+b", "home", "Home", priority=True),
        Binding("ctrl+r", "report", "Report", priority=True),
        Binding("ctrl+q", "app.quit", "Quit", priority=True),
        Binding("ctrl+c", "app.quit", "Quit", priority=True, show=False),
    ]

    def __init__(self, sha256: str):
        super().__init__()
        self.sha256 = sha256
        self.phase: str | None = None
        self._t0 = time.monotonic()
        self._active_since: float | None = self._t0
        self._active_total = 0.0
        self._dirty = True
        self._reset_feed = False
        self._shown = 0
        self._prompting = False
        self._draft = ""
        self._expanded = False
        self._cells: dict[str, Cell] = {}
        self._numbers: dict[str, int] = {}
        self._dividers: dict[str, Divider] = {}
        self.selected: Cell | None = None
        self._tool_name = ""
        self._tool_since = self._t0
        self._say = _SayInput(id="say", placeholder=STEER)
        self._banner = Static(id="prompt")
        self.model = RunModel(sha256)
        self.bridge = PromptBridge(on_change=self._prompt_changed)

    def compose(self) -> ComposeResult:
        with Horizontal(id="topbar"):
            yield Static(id="top")
            yield Static(id="clock")
        with Horizontal(id="body"):
            with Vertical(id="middle"):
                with Horizontal(id="strip"):
                    for i in range(len(PHASES) + 1):
                        yield Static(id=f"seg-{i}", classes="seg")
                with Horizontal(id="feed-row"):
                    yield VerticalScroll(id="feed")
                    yield Rail(id="rail")
            yield Static(id="findings")
        yield self._banner
        yield self._say
        yield Footer()

    def on_mount(self) -> None:
        self.session = self.app.session_factory(self.sha256, self.model, self.bridge,
                                                on_update=self._mark_dirty)
        for panel, title in (("#middle", "Activity"), ("#findings", "Findings")):
            self.query_one(panel).border_title = title
        self.run_worker(self.session.run())
        self.set_interval(RENDER_EVERY, self._tick)
        self.set_interval(1, self._render_clock)

    def on_descendant_focus(self, event: DescendantFocus) -> None:
        if event.widget is not self._say:
            self._say.focus()

    def _mark_dirty(self) -> None:
        self._dirty = True

    def on_resize(self) -> None:
        self._dirty = True
        self._render_banner()

    def _render_banner(self) -> None:
        pending = self.bridge.pending
        if pending is None:
            self._say.placeholder = STEER
            return
        banner = self._banner
        permission = pending.kind == "permission"
        # Inner width: screen minus the banner's border and padding.
        content, hidden = _prompt_content(pending, max(20, self.size.width - 4))
        banner.border_title = "Permission needed" if permission else "Question"
        banner.border_subtitle = f"{hidden} chars hidden · v then enter shows all" if hidden else ""
        banner.update(content)
        self._say.placeholder = (ALLOW_CLIPPED if hidden else ALLOW) if permission else ANSWER

    def _prompt_changed(self) -> None:
        self._dirty = True
        pending = self.bridge.pending
        banner = self._banner
        feed = self.query("#feed")
        if feed and feed.first().is_vertical_scroll_end and banner.display != (pending is not None):
            self.call_after_refresh(feed.first().scroll_end, animate=False)
        banner.display = pending is not None
        self._render_banner()
        if pending is None and isinstance(self.app.screen, PromptView):
            self.app.pop_screen()
        if (pending is not None) != self._prompting:
            self._prompting = pending is not None
            if self._prompting:
                self._draft, self._say.value = self._say.value, ""
            else:
                self._say.value, self._draft = self._draft, ""
            self._say.set_class(self._prompting, "pending")

    async def _tick(self) -> None:
        if self._dirty:
            self._dirty = False
            await self._render_dirty()

    async def _render_dirty(self) -> None:
        if self.bridge.pending is None:
            ended = self.model.status in _ENDED
            self._say.placeholder = FINISHED.format(self._status()) if ended else STEER
        self._render_clock()
        self._render_strip()
        self._render_findings()
        await self._render_feed()
        self._render_rail()
        self.refresh_bindings()

    def _elapsed(self, now: float) -> float:
        ended = self.model.status in _ENDED
        if ended and self._active_since is not None:
            self._active_total += now - self._active_since
            self._active_since = None
        elif not ended and self._active_since is None:
            self._active_since = now
        return self._active_total + (0.0 if self._active_since is None else now - self._active_since)

    def _status(self) -> str:
        return "waiting for you" if self.bridge.pending else _STATUS_LABEL.get(self.model.status,
                                                                                 self.model.status)

    def _render_clock(self) -> None:
        m = self.model
        now = time.monotonic()
        status = self._status()
        case = f"case {m.case_name.split('-', 1)[0]}" if m.case_name else ""
        statuses = [s.status for s in m.steps.values()]
        step = statuses.index("running") + 1 if "running" in statuses else statuses.count("done")
        if m.active_tool != self._tool_name:
            self._tool_name, self._tool_since = m.active_tool, now
        doing = ""
        if m.status not in _ENDED and not self.bridge.pending:
            doing = (f"now: {m.active_tool} {_mmss(now - self._tool_since)}" if m.active_tool
                     else "now: thinking")
        parts = [Content.styled(case, "bold"), Content.styled(self.sha256[:12], MUTED),
                 Content.styled(f" {status.upper()} ", f"bold $text on {_STATUS_COLOR.get(status, '$panel')}"),
                 Content(f"step {step}/{len(statuses)}"), Content.styled(doing, "$accent")]
        self.query_one("#top", Static).update(
            Content.styled(" · ", MUTED).join(p for p in parts if p.plain))
        self.query_one("#clock", Static).update(Content.styled(f"elapsed {_mmss(self._elapsed(now))}", MUTED))
        ended = m.status in _ENDED
        for cell in self._cells.values():
            if cell.first.kind == "tool" and cell.result is None:
                cell.tick(now, ended)
        self._refresh_dividers(now)

    def _phase_fails(self, phase: str) -> int:
        return sum(e.kind == "result" and e.is_error and e.phase == phase for e in self.model.events)

    def _render_strip(self) -> None:
        calls = sum(e.kind == "tool" and self.phase in (None, e.phase) for e in self.model.events)
        self.query_one("#middle").border_subtitle = f"{calls} call{'' if calls == 1 else 's'}"
        narrow = self.has_class("-narrow")
        steps = self.model.steps
        for i, name in enumerate(["all", *PHASES]):
            mark = _mark(list(steps.values())) if i == 0 else _STEP_MARK[steps[name].status]
            on = name == (self.phase or "all")
            fails = self._phase_fails(name) if i else 0
            seg = self.query_one(f"#seg-{i}", Static)
            seg.set_class(on, "-on")
            seg.update(Content.assemble(
                (f" {i}", "" if on else MUTED), "" if narrow and not on else f" {name}",
                (f" {mark}", "" if on else _MARK_STYLE[mark]),
                (f" ✗{fails}", "$error") if fails else "", " "))

    def _render_findings(self) -> None:
        m = self.model
        f = m.findings()
        label = f.label or "pending"
        self.query_one("#findings").set_classes(f"-{f.label.lower()}" if f.label in VERDICT_TOKEN else "")
        lines = [Content.assemble(("Verdict: ", "bold"), (label, verdict_style(label)),
                                  (f"  {f.confidence}" if f.confidence else "", "bold"))]
        if m.status == "idle":
            lines += [Content.styled(f"  anchor: {a}", MUTED) for a in f.anchors]
        width = self.query_one("#findings").content_size.width
        iocs = [Content.assemble((" • ", MUTED), i) for i in f.iocs[:IOC_SHOWN]]
        if len(f.iocs) > IOC_SHOWN:
            iocs.append(Content.styled(f"   +{len(f.iocs) - IOC_SHOWN} more in report", MUTED))
        # alerts and hypotheses wrap so the most important lines are never cut; IOCs stay one line
        for title, count, items in (("Alerts", len(f.alerts), _bullets(f.alerts, "$error", width)),
                                    ("Hypotheses", f"{len(f.open_hypotheses)} open",
                                     _bullets(f.open_hypotheses, "$warning", width)),
                                    ("IOCs", len(f.iocs), iocs)):
            lines += [Content(""), Content.assemble((title, "bold"), (f" ({count})", MUTED)), *items]
        if m.children:
            lines += [Content(""), Content.assemble(("Children", "bold"), (f" ({len(m.children)})", MUTED)),
                      *[Content.assemble((" • ", MUTED), (f"{sha[:12]} ", "bold"), (phase, MUTED))
                        for sha, phase in m.children.items()]]
        if m.status == "error":
            lines = [Content.styled(f"Error: {m.error}", "bold $error"), Content(""), *lines]
        self.query_one("#findings", Static).update(Content("\n").join(lines))

    async def _render_feed(self) -> None:
        feed = self.query_one("#feed", VerticalScroll)
        if self._reset_feed:
            self._reset_feed = False
            self._shown = 0
            self._cells.clear()
            self._dividers.clear()
            self.selected = None
            await feed.remove_children()
        new = self.model.events[self._shown:]
        self._shown = len(self.model.events)
        batch: list[Widget] = []
        for e in new:
            if e.kind == "tool" and e.tool_use_id not in self._numbers:
                self._numbers[e.tool_use_id] = len(self._numbers) + 1
            if self.phase not in (None, e.phase):
                continue
            if e.kind == "result" and e.tool_use_id in self._cells:
                self._cells[e.tool_use_id].attach_result(e)
                continue
            # child-sample events sit under the current main phase, so only main events open one
            if self.phase is None and e.case is None and e.phase not in self._dividers:
                self._dividers[e.phase] = Divider(e.phase)
                batch.append(self._dividers[e.phase])
            cell = Cell(e, self._numbers.get(e.tool_use_id) if e.kind == "tool" else None,
                        self._t0, self._expanded)
            if e.kind == "tool":
                self._cells[e.tool_use_id] = cell
            batch.append(cell)
        self._refresh_dividers(time.monotonic())
        if not batch:
            return
        follow = feed.is_vertical_scroll_end
        cells = self._feed_cells()
        on_last = self.selected is None or (bool(cells) and self.selected is cells[-1])
        self._forget(batch[:-FEED_CAP])
        await feed.mount_all(batch[-FEED_CAP:])
        if excess := feed.children[:-FEED_CAP]:
            self._forget(excess)
            await feed.remove_children(excess)
            if self.selected in excess:
                self.select(next(iter(self._feed_cells()), None), scroll=False)
        if on_last and follow and (cells := self._feed_cells()):
            self.select(cells[-1], scroll=False)
        if follow:
            feed.scroll_end(animate=False)

    def select(self, cell: Cell | None, scroll: bool = True) -> None:
        if self.selected is not None:
            self.selected.remove_class("-selected")
        self.selected = cell
        if cell is not None:
            cell.add_class("-selected")
            if scroll:
                self.query_one("#feed", VerticalScroll).scroll_to_widget(cell, animate=False)
        self._render_rail()

    def _render_rail(self) -> None:
        self.query_one(Rail).set_marks([
            "selected" if c is self.selected else "failed" if c.failed else "running" if c.running
            else "you" if c.has_class("-you") else None for c in self._feed_cells()])

    def on_rail_jump(self, message: Rail.Jump) -> None:
        cells = self._feed_cells()
        if message.index < len(cells):
            self.select(cells[message.index])

    def action_move(self, delta: int) -> None:
        cells = self._feed_cells()
        if not cells:
            return
        at = cells.index(self.selected) if self.selected in cells else len(cells) - 1
        self.select(cells[max(0, min(len(cells) - 1, at + delta))])

    def action_next_failure(self) -> None:
        cells = self._feed_cells()
        at = cells.index(self.selected) if self.selected in cells else -1
        for step in range(1, len(cells) + 1):
            cell = cells[(at + step) % len(cells)]
            if cell.failed:
                self.select(cell)
                return

    def action_copy(self) -> None:
        if self.selected is None:
            return
        text = self.selected.copy_text()
        self.app.copy_to_clipboard(text)
        self.notify(f"copied {len(text)} characters")

    def on_cell_clicked(self, message: Cell.Clicked) -> None:
        self.select(message.cell, scroll=False)
        if message.toggle:
            message.cell.set_expanded(not message.cell.expanded)

    def _forget(self, widgets) -> None:
        gone = {id(w) for w in widgets}
        self._cells = {k: c for k, c in self._cells.items() if id(c) not in gone}
        self._dividers = {k: d for k, d in self._dividers.items() if id(d) not in gone}

    def _refresh_dividers(self, now: float) -> None:
        for phase, divider in self._dividers.items():
            step = self.model.steps[phase]
            took = "" if step.started is None else _mmss((step.ended or now) - step.started)
            divider.show(step, took, self._phase_fails(phase))

    def _feed_cells(self) -> list[Cell]:
        return [w for w in self.query_one("#feed").children if isinstance(w, Cell)]

    def check_action(self, action: str, parameters: tuple) -> bool | None:
        if action in ("filter", "filter_step"):
            pending = self.bridge.pending
            return not (self._say.value or (pending and pending.kind == "question"))
        if action in ("home", "report"):
            return self.model.status in _ENDED
        if action == "stop":
            return self.model.status not in _ENDED
        return True

    def action_scroll_feed(self, where: str) -> None:
        getattr(self.query_one("#feed", VerticalScroll), f"scroll_{where}")(animate=False)

    def action_toggle_results(self) -> None:
        self._expanded = not self._expanded
        for cell in self._feed_cells():
            cell.set_expanded(self._expanded)

    def action_filter(self, index: int) -> None:
        self.phase = PHASES[index - 1] if index else None
        self._reset_feed = self._dirty = True

    def action_filter_step(self, delta: int) -> None:
        current = PHASES.index(self.phase) + 1 if self.phase else 0
        self.action_filter(max(0, min(len(PHASES), current + delta)))

    def on_click(self, event) -> None:
        widget = event.widget
        if widget is not None and widget.has_class("seg"):
            self.action_filter(int(widget.id.removeprefix("seg-")))

    async def on_input_submitted(self, event: Input.Submitted) -> None:
        text = event.value.strip()
        event.input.value = ""
        pending = self.bridge.pending
        if pending and pending.kind == "permission":
            if text.lower() == VIEW_ALL:
                self.app.push_screen(PromptView(pending))
            elif text.lower() in _ALLOW:
                self.bridge.answer_permission(_ALLOW[text.lower()])
            else:
                self.notify(PERMISSION_HINT, severity="warning")
            return
        if not text:
            if pending is None and self.selected is not None:
                self.selected.set_expanded(not self.selected.expanded)
            return
        if pending:
            self.bridge.answer_question(text)
            return
        try:
            await self.session.send(text)
        except Exception as exc:
            self.notify(f"send failed: {exc}", severity="error", markup=False)

    async def action_stop(self) -> None:
        try:
            await self.session.stop()
        except Exception as exc:
            self.notify(f"stop failed: {exc}", severity="error", markup=False)

    async def close_session(self) -> None:
        try:
            await asyncio.wait_for(self.session.close(), CLOSE_TIMEOUT)
        except Exception as exc:
            self.notify(f"close failed: {str(exc) or 'timed out'}", severity="error", markup=False)

    async def action_home(self) -> None:
        await self.close_session()
        self.app.pop_screen()

    def action_report(self) -> None:
        try:
            case_dir = resolve_case(self.app.cases_root, self.model.case_name or "")
        except CaseNotFound as exc:
            self.notify(str(exc), severity="error", markup=False)
            return
        self.app.push_screen(CaseScreen(case_dir))
