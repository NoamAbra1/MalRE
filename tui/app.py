from pathlib import Path

from textual.app import App

from tui.screens.case import NO_REPORT, CaseScreen
from tui.screens.home import HomeScreen, normalize_hash
from tui.screens.run import RunScreen
from tui.session import REPO, Session

__all__ = ["NO_REPORT", "AnalyzerApp", "CaseScreen", "HomeScreen", "RunScreen", "normalize_hash"]


class AnalyzerApp(App):
    CSS_PATH = "app.tcss"
    TITLE = "Static malware analyzer"

    def __init__(self, cases_root: Path = REPO / "cases", session_factory=Session):
        super().__init__()
        self.cases_root = Path(cases_root)
        self.session_factory = session_factory

    def on_mount(self) -> None:
        self.push_screen(HomeScreen())

    async def action_quit(self) -> None:
        for screen in self.screen_stack:
            if isinstance(screen, RunScreen):
                await screen.close_session()
        self.exit()
