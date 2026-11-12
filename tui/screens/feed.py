from textual.content import Content
from textual.events import Click
from textual.message import Message
from textual.widget import Widget
from textual.widgets import Static

from tui.model import LINE_CHARS, FeedEvent, StepState
from tui.styles import MUTED

PREVIEW_LINES = 4
SPINNER = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
STEP_MARK = {"pending": "○", "running": "●", "done": "✓", "failed": "✗"}


def mmss(seconds: float) -> str:
    seconds = int(max(seconds, 0))
    return f"{seconds // 60}:{seconds % 60:02d}"


def duration(seconds: float) -> str:
    return f"{max(seconds, 0):.1f}s" if seconds < 60 else mmss(seconds)


class Cell(Static):
    class Clicked(Message):
        def __init__(self, cell: "Cell", toggle: bool):
            super().__init__()
            self.cell = cell
            self.toggle = toggle

    def __init__(self, first: FeedEvent, number: int | None, t0: float, expanded: bool):
        kind = "-call" if first.kind != "text" else "-you" if first.agent == "you" else "-note"
        super().__init__(classes=f"cell {kind}")
        self.first = first
        self.result: FeedEvent | None = None
        self.number = number
        self.expanded = expanded
        self._t0 = t0
        self._now = first.at
        self._ended = False
        self._paint()

    @property
    def _output(self) -> FeedEvent | None:
        return self.first if self.first.kind == "result" else self.result

    @property
    def failed(self) -> bool:
        return bool(self._output and self._output.is_error)

    @property
    def running(self) -> bool:
        return self.first.kind == "tool" and self.result is None and not self._ended

    def on_click(self, event: Click) -> None:
        out = self._output
        has_more = bool(out) and len((out.detail or out.text).splitlines()) > PREVIEW_LINES
        # the title row and the "more lines" row toggle; a click inside the output only selects
        toggle = event.y == 0 or (has_more and event.y == self.outer_size.height - 2)
        self.post_message(self.Clicked(self, toggle))

    def attach_result(self, result: FeedEvent) -> None:
        self.result = result
        self._paint()

    def set_expanded(self, on: bool) -> None:
        self.expanded = on
        self._paint()

    def tick(self, now: float, ended: bool) -> None:
        if self.first.kind == "tool" and self.result is None:
            # a call that outlived its run never resolves, even if the conversation continues
            self._now, self._ended = now, self._ended or ended
            self._paint()

    def copy_text(self) -> str:
        out = self._output
        if out is not None:
            return out.detail or out.text
        return self.first.detail or self.first.text

    def _tags(self) -> list:
        e = self.first
        return [(f"{e.agent} ", "italic $text-secondary") if e.agent not in ("main", "you") else "",
                (f"{e.case} ", "bold $warning") if e.case else ""]

    def _paint(self) -> None:
        e = self.first
        self.set_class(self.failed, "-failed")
        self.set_class(self.running, "-running")
        if e.kind == "text":
            if e.agent == "you":
                self.update(Content.assemble(("you › ", "bold $warning"), e.detail or e.text))
            else:
                self.update(Content.assemble(*self._tags(), e.detail or e.text))
            return
        self.border_title = self._title()
        self.border_subtitle = self._subtitle()
        self.update(self._body())

    def _title(self) -> Content:
        e = self.first
        if e.kind == "result":
            return Content.assemble(*self._tags(), (e.text.removeprefix("→ "), "bold"))
        name, _, args = e.text.partition(" ")
        number = "[*]" if self.running else f"[{self.number}]" if self.number else ""
        return Content.assemble((f"{number} ", MUTED) if number else "", *self._tags(),
                                (name, "bold"), (f" {args}", MUTED) if args else "")

    def _subtitle(self) -> Content:
        e, out = self.first, self._output
        parts = [(mmss(e.at - self._t0), MUTED)]
        if out is not None and self.result is not None:
            parts.append((f" · {duration(out.at - e.at)}", MUTED))
        if out is not None:
            parts.append((" ✗", "$error") if out.is_error else (" ✓", "$success"))
        elif self.running:
            parts.append((" ●", "$accent"))
        return Content.assemble(*parts)

    def _body(self) -> Content:
        e, out = self.first, self._output
        if out is None:
            if self._ended:
                return Content.styled("no result", MUTED)
            spin = SPINNER[int(self._now) % len(SPINNER)]
            return Content.styled(f"{spin} running {mmss(self._now - e.at)}", "$accent")
        lines = []
        if self.expanded and e.kind == "tool" and len(e.text) >= LINE_CHARS and e.detail:
            lines.append(Content.styled(e.detail, MUTED))
        summary = out.text.removeprefix("→ ")
        detail = out.detail or summary
        # a summarized result (state saves, parsed tool JSON) leads with its summary line
        if e.kind == "tool" and not " ".join(detail.split()).startswith(summary):
            lines.append(Content.styled(summary, "bold"))
        rows = detail.splitlines() or [""]
        shown = rows if self.expanded else rows[:PREVIEW_LINES]
        lines.append(Content.styled("\n".join(shown), "$error" if out.is_error else ""))
        if len(rows) > PREVIEW_LINES:
            more = "▾ collapse" if self.expanded else f"▸ {len(rows) - PREVIEW_LINES} more lines"
            lines.append(Content.styled(more, MUTED))
        return Content("\n").join(lines)


class Divider(Static):
    def __init__(self, phase: str):
        super().__init__(classes="divider")
        self.phase = phase

    def show(self, step: StepState, took: str, fails: int) -> None:
        self.update(Content.assemble(
            ("── ", MUTED), (f"{STEP_MARK[step.status]} {self.phase}", "bold $text-secondary"),
            (f" {took}" if took else "", MUTED), (f" · {step.summary}" if step.summary else "", MUTED),
            (f" ✗{fails}", "$error") if fails else "", (" " + "─" * 300, MUTED)))


class Rail(Widget):
    _PRIORITY = {"you": 1, "running": 2, "failed": 3, "selected": 4}
    _STYLE = {"you": "$warning", "running": "$accent", "failed": "$error", "selected": "$text"}

    class Jump(Message):
        def __init__(self, index: int):
            super().__init__()
            self.index = index

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self._marks: list[str | None] = []

    @staticmethod
    def row_for(i: int, n: int, height: int) -> int:
        return round(i * (height - 1) / max(n - 1, 1))

    def set_marks(self, marks: list[str | None]) -> None:
        if marks != self._marks:
            self._marks = list(marks)
            self.refresh()

    def _rows(self) -> dict[int, int]:
        rows: dict[int, int] = {}
        height, n = self.size.height, len(self._marks)
        for i, mark in enumerate(self._marks):
            if mark is None:
                continue
            row = self.row_for(i, n, height)
            if row not in rows or self._PRIORITY[mark] > self._PRIORITY[self._marks[rows[row]]]:
                rows[row] = i
        return rows

    def render(self) -> Content:
        rows = self._rows()
        return Content("\n").join(
            Content.styled("▐", self._STYLE[self._marks[rows[y]]]) if y in rows else Content(" ")
            for y in range(self.size.height))

    def on_click(self, event: Click) -> None:
        index = self._rows().get(event.y)
        if index is not None:
            self.post_message(self.Jump(index))
