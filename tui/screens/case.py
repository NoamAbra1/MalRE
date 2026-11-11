import subprocess
from pathlib import Path

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import VerticalScroll
from textual.content import Content
from textual.screen import Screen
from textual.widgets import Footer, Header, Markdown, Static

from tui.model import clean
from tui.styles import MUTED, verdict_style
from tui.cases import read_report, read_state

_IOC_KINDS = ("urls", "ips", "domains", "mutexes")
_IOC_CAP = 20
NO_REPORT = "No REPORT.md in this case"


def _verdict_text(state: dict) -> Content:
    verdict = state.get("verdict", {})
    label = clean(str(verdict.get("label") or "none"))
    lines = [Content.assemble(("Verdict: ", "bold"), (label, verdict_style(label)),
                              ("  confidence: ", MUTED), clean(str(verdict.get("confidence") or "none")))]
    lines += [Content.styled(f"  anchor: {clean(str(a))}", MUTED) for a in verdict.get("anchors", [])]
    strings = state.get("indicators", {}).get("extracted_strings", {})
    for kind in _IOC_KINDS:
        values = strings.get(kind, [])
        if values:
            lines += [Content(""), Content.styled(kind, "bold"),
                      *[Content.assemble((" • ", MUTED), clean(str(v))) for v in values[:_IOC_CAP]]]
    return Content("\n").join(lines)


class CaseScreen(Screen):
    BINDINGS = [
        Binding("o", "open_in_zed", "Open in Zed"),
        Binding("escape", "app.pop_screen", "Back"),
    ]

    def __init__(self, case_dir: Path):
        super().__init__()
        self.case_dir = case_dir

    def compose(self) -> ComposeResult:
        read = read_state(self.case_dir)
        summary = (_verdict_text(read["state"]) if read["state_status"] == "valid"
                   else Content.styled(f"State: {clean(read['state_status'])}", "$warning"))
        yield Header()
        with VerticalScroll():
            verdict = Static(summary, id="verdict")
            verdict.border_title = Content(self.case_dir.name)
            yield verdict
            report = read_report(self.case_dir)
            body = (Static(NO_REPORT, id="no-report") if report is None
                    else Markdown(clean(report), open_links=False))
            body.border_title = "Report"
            yield body
        yield Footer()

    def action_open_in_zed(self) -> None:
        report = self.case_dir / "REPORT.md"
        if not report.is_file():
            self.notify(NO_REPORT, severity="warning")
            return
        try:
            subprocess.Popen(["zed", str(report)])
        except FileNotFoundError:
            self.notify("zed not found", severity="error")
