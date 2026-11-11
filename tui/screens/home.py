import re

from rich.text import Text
from textual.app import ComposeResult
from textual.containers import Vertical
from textual.content import Content
from textual.screen import Screen
from textual.widgets import DataTable, Footer, Header, Input, Static

from tui.model import clean
from tui.screens.case import CaseScreen
from tui.screens.run import RunScreen
from tui.styles import MUTED, VERDICT_TOKEN
from tui.cases import CaseNotFound, list_cases, resolve_case

_SHA256 = re.compile(r"[0-9a-f]{64}")


def normalize_hash(text: str) -> str | None:
    h = text.strip().lower()
    return h if _SHA256.fullmatch(h) else None


class HomeScreen(Screen):
    def compose(self) -> ComposeResult:
        yield Header()
        with Vertical(id="new"):
            yield Input(id="hash", placeholder="sha256 of the sample to analyze, then Enter")
            yield Static("", id="hash-error")
        yield DataTable(id="cases", cursor_type="row")
        yield Static("No cases yet - paste a sha256 above", id="empty")
        yield Footer()

    def on_mount(self) -> None:
        self.query_one("#new").border_title = "Analyze a sample"
        table = self.query_one("#cases", DataTable)
        table.add_columns("case", "sha12", "verdict", "confidence", "stage", "updated", "parent")
        self.query_one("#hash", Input).focus()

    def on_screen_resume(self) -> None:
        table = self.query_one("#cases", DataTable)
        table.clear()
        root = self.app.cases_root
        for row in list_cases(root) if root.is_dir() else []:
            v = row["verdict"]
            cells = (row["case"], row["sha12"], v["label"], v["confidence"], row["stage"],
                     str(row["updated"])[:16].replace("T", " "), row["parent"])
            # DataTable parses str cells as markup; Text keeps state-derived strings inert
            texts = [Text(clean(str(c))) for c in cells]
            if token := VERDICT_TOKEN.get(v["label"]):
                texts[2].stylize(f"bold {self.app.theme_variables[token]}")
            table.add_row(*texts, key=row["case"])
        table.border_title = f"Cases ({table.row_count})"
        table.display = table.row_count > 0
        self.query_one("#empty").display = table.row_count == 0

    def on_input_changed(self, event: Input.Changed) -> None:
        text = event.value.strip()
        ok = normalize_hash(text) is not None
        hint = Content.styled(f"{len(text)}/64 hex characters", "$success" if ok else MUTED)
        self.query_one("#hash-error", Static).update(hint if text else "")

    def on_input_submitted(self, event: Input.Submitted) -> None:
        sha = normalize_hash(event.value)
        if sha is None:
            self.query_one("#hash-error", Static).update("Enter a 64-character hex sha256")
            return
        self.app.push_screen(RunScreen(sha))

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        try:
            case_dir = resolve_case(self.app.cases_root, event.row_key.value)
        except CaseNotFound as exc:
            self.notify(str(exc), severity="error")
            return
        self.app.push_screen(CaseScreen(case_dir))
