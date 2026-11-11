import asyncio
import json
import textwrap
import time

from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.content import Content
from textual.events import DescendantFocus
from textual.screen import Screen
from textual.widget import Widget
from textual.widgets import Collapsible, Footer, Input, Static

from tui.model import (
    LINE_CHARS, PREVIEW_CHARS, TABS, FeedEvent, RunModel, StepState, clean, short_tool_name,
)
from tui.screens.case import CaseScreen
from tui.session import Prompt, PromptBridge
from tui.styles import MUTED, VERDICT_TOKEN, verdict_style
from tui.cases import CaseNotFound, resolve_case

STEER = "› steer the run, enter to send"
FINISHED = "run {} - ctrl+r report, ctrl+b home, or type to continue"
QUESTION = "The agent asked a question, type your answer and press enter"
PERMISSION_HINT = "Answer the permission prompt with y or n, then press enter"
ALLOW = "allow? y or n, then enter"
ANSWER = "option number or your answer, then enter"
IOC_SHOWN = 8
_ALLOW = {"y": True, "yes": True, "n": False, "no": False}
CLOSE_TIMEOUT = 5
RENDER_EVERY = 0.15
# shortcut: older events dropped from view, add paging if analysts need them
FEED_CAP = 500
_ENDED = ("idle", "stopped", "error")
_STEP_MARK = {"pending": "○", "running": "●", "done": "✓", "failed": "✗"}
_STATUS_LABEL = {"idle": "done", "error": "failed"}
_STEP_STYLE = {"pending": MUTED, "running": "bold $accent", "done": "$success", "failed": "bold $error"}
_STATUS_COLOR = {"running": "$accent", "waiting for you": "$warning", "done": "$success",
                 "stopped": "$warning", "failed": "$error"}
_MARK_STYLE = {"●": "$accent", "✗": "$error", "✓": "$success", "○": MUTED}


def _mmss(seconds: float) -> str:
    seconds = int(max(seconds, 0))
    return f"{seconds // 60}:{seconds % 60:02d}"


def _mark(steps: list[StepState]) -> str:
    statuses = {s.status for s in steps}
    if "running" in statuses:
        return "●"
    if "failed" in statuses:
        return _STEP_MARK["failed"]
    return "✓" if statuses == {"done"} else "○"


def _prompt_content(prompt: Prompt) -> Content:
    if prompt.kind == "permission":
        full = json.dumps(prompt.input, indent=2, default=str)[:PREVIEW_CHARS]
        return Content.assemble((clean(short_tool_name(prompt.tool_name)), "bold $text-primary"), "\n",
                                (clean(full), MUTED))
    questions = prompt.input.get("questions")
    ok = isinstance(questions, list) and prompt.index < len(questions)
    question = questions[prompt.index] if ok else None
    if not isinstance(question, dict):
        return Content(QUESTION)
    options = question.get("options") if isinstance(question.get("options"), list) else []
    labels = [clean(str(o.get("label", "") if isinstance(o, dict) else o)) for o in options]
    return Content("\n").join([Content.styled(clean(str(question.get("question", ""))), "bold"),
                               *[Content.assemble((f"  {i}) ", "$text-accent"), label)
                                 for i, label in enumerate(labels, 1)]])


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
        # hands a digit back to the input when it is being typed rather than used as a tab key.
        return super().check_consume_key(key, character) and not (character or "").isdigit()


class RunScreen(Screen):
    AUTO_FOCUS = "#say"
    HORIZONTAL_BREAKPOINTS = [(0, "-narrow"), (110, "-mid"), (140, "-wide")]
    BINDINGS = [
        *[Binding(str(i), f"tab({i})", "Tabs" if i == 0 else name, priority=True, show=i == 0,
                  key_display="0-5" if i == 0 else None)
          for i, (name, _) in enumerate(TABS)],
        Binding("escape", "stop", "Stop"),
        Binding("pageup", "scroll_feed('page_up')", "Scroll", key_display="pgup/pgdn", priority=True),
        Binding("pagedown", "scroll_feed('page_down')", "Scroll", priority=True, show=False),
        Binding("ctrl+home", "scroll_feed('home')", "Top", priority=True, show=False),
        Binding("ctrl+end", "scroll_feed('end')", "Bottom", priority=True, show=False),
        Binding("ctrl+e", "toggle_results", "Expand/collapse", priority=True),
        Binding("ctrl+b", "home", "Home", priority=True),
        Binding("ctrl+r", "report", "Report", priority=True),
        Binding("ctrl+q", "app.quit", "Quit", priority=True),
        Binding("ctrl+c", "app.quit", "Quit", priority=True, show=False),
    ]

    def __init__(self, sha256: str):
        super().__init__()
        self.sha256 = sha256
        self.tab = "all"
        self._t0 = time.monotonic()
        self._active_since: float | None = self._t0
        self._active_total = 0.0
        self._dirty = True
        self._reset_feed = False
        self._shown = 0
        self._prompting = False
        self._draft = ""
        self._expanded = False
        self._feed_phase: str | None = None
        self._feed_time = ""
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
            yield Static(id="pipeline")
            with Vertical(id="middle"):
                yield Static(id="tabs")
                yield Static(id="phase-head")
                yield VerticalScroll(id="feed")
            yield Static(id="findings")
        yield self._banner
        yield self._say
        yield Footer()

    def on_mount(self) -> None:
        self.session = self.app.session_factory(self.sha256, self.model, self.bridge,
                                                on_update=self._mark_dirty)
        for panel, title in (("#pipeline", "Pipeline"), ("#middle", "Activity"), ("#findings", "Findings")):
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

    def _prompt_changed(self) -> None:
        self._dirty = True
        pending = self.bridge.pending
        banner = self._banner
        feed = self.query("#feed")
        if feed and feed.first().is_vertical_scroll_end and banner.display != (pending is not None):
            self.call_after_refresh(feed.first().scroll_end, animate=False)
        banner.display = pending is not None
        if pending is None:
            self._say.placeholder = STEER
        else:
            permission = pending.kind == "permission"
            banner.border_title = "Permission needed" if permission else "Question"
            banner.update(_prompt_content(pending))
            self._say.placeholder = ALLOW if permission else ANSWER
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
        self._render_tabs()
        self._render_findings()
        await self._render_feed()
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
        lines = []
        for phase, step in m.steps.items():
            took = "" if step.started is None else _mmss((step.ended or now) - step.started)
            style = _STEP_STYLE[step.status]
            lines.append(Content.assemble((f"{_STEP_MARK[step.status]} ", style),
                                          (f"{phase:<10} ", "" if step.status == "done" else style),
                                          (took, MUTED)))
            if step.status == "done" and step.summary:
                lines.append(Content.styled(f"    {step.summary}", MUTED))
        lines += [Content.assemble(("child ", "$warning"), (f"{sha[:12]} ", "bold"), (phase, MUTED))
                  for sha, phase in m.children.items()]
        self.query_one("#pipeline", Static).update(Content("\n").join(lines))
        self._render_phase_head(now)

    def _render_phase_head(self, now: float) -> None:
        head = self.query_one("#phase-head", Static)
        head.display = self.tab != "all"
        if self.tab == "all":
            return
        steps = [self.model.steps[p] for p in dict(TABS)[self.tab]]
        starts = [s.started for s in steps if s.started is not None]
        if not starts:
            head.update(Content.assemble((self.tab, "bold"), (" · not started", MUTED)))
            return
        running = any(s.status == "running" for s in steps)
        end = now if running else max(s.ended or now for s in steps if s.started is not None)
        calls = sum(e.kind == "tool" for e in self.model.events_for(self.tab))
        head.update(Content.assemble((self.tab, "bold"), (
            f" · started {_mmss(min(starts) - self._t0)} · took {_mmss(end - min(starts))} · "
            f"{calls} tool calls", MUTED)))

    def _render_tabs(self) -> None:
        tabs = []
        narrow = self.has_class("-narrow")
        for i, (name, phases) in enumerate(TABS):
            steps = [s for p, s in self.model.steps.items() if phases is None or p in phases]
            mark = _mark(steps)
            if name == self.tab:
                tabs.append(Content.styled(f" {i} {name} {mark} ", "bold $text on $accent"))
            else:
                tabs.append(Content.assemble((f" {i}", MUTED), "" if narrow else f" {name}",
                                             (f" {mark} ", _MARK_STYLE[mark])))
        self.query_one("#tabs", Static).update(Content("").join(tabs))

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
        if m.status == "error":
            lines = [Content.styled(f"Error: {m.error}", "bold $error"), Content(""), *lines]
        self.query_one("#findings", Static).update(Content("\n").join(lines))

    async def _render_feed(self) -> None:
        feed = self.query_one("#feed", VerticalScroll)
        if self._reset_feed:
            self._reset_feed = False
            self._shown = 0
            self._feed_phase = None
            self._feed_time = ""
            await feed.remove_children()
        phases = dict(TABS)[self.tab]
        new = [e for e in self.model.events[self._shown:] if phases is None or e.phase in phases]
        self._shown = len(self.model.events)
        if not new:
            return
        follow = feed.is_vertical_scroll_end
        widgets = []
        for e in new[-FEED_CAP:]:
            if self.tab == "all" and e.phase != self._feed_phase:
                widgets.append(Static(Content.assemble((e.phase, "bold $text-secondary"),
                                                       (" " + "─" * 300, MUTED)), classes="phase-rule"))
            self._feed_phase = e.phase
            widgets.append(self._event_widget(e))
        await feed.mount_all(widgets)
        if excess := feed.children[:-FEED_CAP]:
            await feed.remove_children(excess)
        if follow:
            feed.scroll_end(animate=False)

    def _event_widget(self, e: FeedEvent) -> Widget:
        full_text = e.kind == "text" and self.tab != "all"
        body = e.detail if full_text else e.text
        agent = (f"{e.agent} ", "italic $text-secondary") if e.agent not in ("main", "you") else ""
        if e.agent == "you":
            body = Content.assemble(("you: ", "bold $primary"), body)
        elif e.kind == "text":
            body = Content.assemble(("│ ", MUTED), agent, body)
        elif e.kind == "tool":
            name, _, args = body.partition(" ")
            body = Content.assemble(agent, (name, "bold $text-primary"),
                                    (f" {args}" if args else "", MUTED))
        elif e.is_error:
            body = Content.assemble(("  ✗ ", "$error"), (body.removeprefix("→ "), "$error"))
        else:
            body = Content.assemble(("  → ", "$success"), body.removeprefix("→ "))
        # the time only shows on calls and steering when it changes, so it reads as a ruler
        at = _mmss(e.at - self._t0) if e.kind == "tool" or e.agent == "you" else ""
        at, self._feed_time = ("" if at == self._feed_time else at), at or self._feed_time
        head = Content.assemble(
            (f"{at:>5} ", MUTED),
            (f"{e.case} ", "bold $warning") if e.case else "",
            body,
        )
        if self.tab == "all":
            return Static(head, classes="line")
        if e.kind == "result":
            return Collapsible(Static(Text(e.detail)), title=head, collapsed=not self._expanded)
        # a tool line under LINE_CHARS already shows every arg, so its JSON would only repeat it
        if full_text or not e.detail or (e.kind == "tool" and len(e.text) < LINE_CHARS):
            return Static(head)
        return Static(Content.assemble(head, "\n", (e.detail, MUTED)))

    def check_action(self, action: str, parameters: tuple) -> bool | None:
        if action == "tab":
            pending = self.bridge.pending
            return not (self._say.value or (pending and pending.kind == "question"))
        if action in ("home", "report"):
            return self.model.status in _ENDED
        if action == "stop":
            return self.model.status not in _ENDED
        if action == "toggle_results":
            return self.tab != "all"
        return True

    def action_scroll_feed(self, where: str) -> None:
        getattr(self.query_one("#feed", VerticalScroll), f"scroll_{where}")(animate=False)

    def action_toggle_results(self) -> None:
        self._expanded = not self._expanded
        for box in self.query_one("#feed").query(Collapsible):
            box.collapsed = not self._expanded

    def action_tab(self, index: int) -> None:
        self.tab = TABS[index][0]
        self._reset_feed = self._dirty = True

    async def on_input_submitted(self, event: Input.Submitted) -> None:
        text = event.value.strip()
        event.input.value = ""
        pending = self.bridge.pending
        if pending and pending.kind == "permission":
            if text.lower() in _ALLOW:
                self.bridge.answer_permission(_ALLOW[text.lower()])
            else:
                self.notify(PERMISSION_HINT, severity="warning")
            return
        if not text:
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
