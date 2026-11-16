import asyncio
import json
import shutil
import subprocess

import pytest
from claude_agent_sdk import (
    AssistantMessage,
    PermissionResultAllow,
    PermissionResultDeny,
    ResultMessage,
    TextBlock,
    ToolResultBlock,
    ToolUseBlock,
    UserMessage,
)
from textual.content import Content
from textual.widgets import DataTable, Input, Markdown, Static

from core.runner.state import AnalysisState
from tui.screens import run as run_module
from tui.screens.feed import Cell, Divider, Rail
from tui.app import AnalyzerApp, CaseScreen, HomeScreen, RunScreen, normalize_hash

pytestmark = pytest.mark.anyio

H = "ab" * 32
OLD = "011-" + "a" * 12
NEW = "012-" + "e" * 12
REPORT = "# Final Report\n\nSomething happened.\n"


@pytest.fixture(params=["asyncio"])
def anyio_backend(request):
    return request.param


def _state(**over) -> str:
    return AnalysisState.model_validate(over).model_dump_json()


@pytest.fixture
def tmp_cases(tmp_path):
    root = tmp_path / "cases"
    for name, over in {
        OLD: {"current_stage": "TRIAGE"},
        NEW: {
            "current_stage": "COMPLETE",
            "verdict": {"label": "MALICIOUS", "confidence": "high",
                        "anchors": ["injects into svchost", "decodes C2 config"]},
            "indicators": {"extracted_strings": {"urls": ["http://c2.example/x"]}},
        },
    }.items():
        (root / name / "tool-logs").mkdir(parents=True)
        (root / name / "CURRENT_STATE.json").write_text(_state(**over), encoding="utf-8")
    (root / NEW / "REPORT.md").write_text(REPORT, encoding="utf-8")
    return root


class FakeSession:
    def __init__(self, sha256, model, bridge, on_update, script=None):
        self.sha256, self.model, self.bridge, self.on_update = sha256, model, bridge, on_update
        self.script = script
        self.calls = []
        self.result = None
        self.send_error = None
        self.broken = None

    async def run(self):
        if self.script:
            await self.script(self)

    def feed(self, *msgs):
        for msg in msgs:
            self.model.feed(msg)
            self.on_update()

    async def send(self, text):
        if self.send_error:
            raise self.send_error
        self.calls.append(("send", text))
        self.model.steer(text)
        self.on_update()

    async def stop(self):
        self.calls.append("stop")
        if self.broken == "stop":
            raise RuntimeError("CLI gone")
        self.model.mark_stopped()
        self.on_update()

    async def close(self):
        self.calls.append("close")
        if self.broken == "close":
            raise RuntimeError("CLI gone")
        if self.broken == "hang":
            await asyncio.Event().wait()


def _app(root, script=None, sessions=None):
    def factory(sha256, model, bridge, on_update):
        session = FakeSession(sha256, model, bridge, on_update, script)
        if sessions is not None:
            sessions.append(session)
        return session

    return AnalyzerApp(cases_root=root, session_factory=factory)


def _record_notify(monkeypatch):
    notes = []
    monkeypatch.setattr(AnalyzerApp, "notify", lambda self, message, **k: notes.append((message, k)))
    return notes


def _text(widget: Static) -> str:
    return str(widget.render())


@pytest.mark.parametrize("raw,out", [
    (" " + H.upper() + "\n", H), (H, H), ("abc", None), (H + "0", None), ("g" * 64, None), ("", None),
])
def test_normalize_hash(raw, out):
    assert normalize_hash(raw) == out


async def test_case_list_shows_newest_first_with_verdict(tmp_cases):
    async with _app(tmp_cases).run_test() as pilot:
        table = pilot.app.screen.query_one("#cases", DataTable)
        assert table.row_count == 2
        first = [str(c) for c in table.get_row_at(0)]
        assert first[0] == NEW and "MALICIOUS" in first and "high" in first and "COMPLETE" in first


@pytest.mark.parametrize("evil", ["[red]x[/red]\x1b]0;PWNED\x07", "[link=http://evil.example]y[/link]"])
async def test_case_list_shows_state_text_literally_without_control_characters(tmp_cases, evil):
    lineage = {"parent": {"case": evil, "sha256": "a" * 64, "method": "decode"}}
    (tmp_cases / NEW / "CURRENT_STATE.json").write_text(_state(lineage=lineage), encoding="utf-8")
    async with _app(tmp_cases).run_test(size=(200, 30)) as pilot:
        table = pilot.app.screen.query_one("#cases", DataTable)
        await pilot.pause()
        assert all("\x1b" not in str(c) and "\x07" not in str(c) for c in table.get_row_at(0))
        assert any(evil.split("]")[0] + "]" in line for line in _visual_lines(table))


async def test_home_shows_empty_state_without_cases(tmp_path):
    async with _app(tmp_path / "none").run_test() as pilot:
        assert not pilot.app.screen.query_one("#cases", DataTable).display
        assert pilot.app.screen.query_one("#empty").display


async def test_hash_input_counts_hex_characters(tmp_cases):
    async with _app(tmp_cases).run_test() as pilot:
        pilot.app.screen.query_one("#hash", Input).value = "ab" * 10
        await pilot.pause()
        assert _text(pilot.app.screen.query_one("#hash-error", Static)) == "20/64 hex characters"


async def test_invalid_hash_shows_inline_error_and_stays_home(tmp_cases):
    async with _app(tmp_cases).run_test() as pilot:
        pilot.app.screen.query_one("#hash", Input).focus()
        await pilot.press(*"abc", "enter")
        assert isinstance(pilot.app.screen, HomeScreen)
        assert _text(pilot.app.screen.query_one("#hash-error", Static)).strip() != ""


async def test_valid_hash_opens_run_screen(tmp_cases):
    async with _app(tmp_cases).run_test() as pilot:
        pilot.app.screen.query_one("#hash", Input).value = " " + H.upper() + " "
        pilot.app.screen.query_one("#hash", Input).focus()
        await pilot.press("enter")
        assert isinstance(pilot.app.screen, RunScreen) and pilot.app.screen.sha256 == H


async def _open_case(pilot, row):
    table = pilot.app.screen.query_one("#cases", DataTable)
    table.focus()
    table.move_cursor(row=row)
    await pilot.press("enter")
    await pilot.pause()
    assert isinstance(pilot.app.screen, CaseScreen)
    return pilot.app.screen


async def test_case_screen_renders_report_markdown(tmp_cases):
    async with _app(tmp_cases).run_test() as pilot:
        screen = await _open_case(pilot, 0)
        assert "# Final Report" in screen.query_one(Markdown).source
        body = _text(screen.query_one("#verdict", Static))
        assert "MALICIOUS" in body and "high" in body and "injects into svchost" in body
        assert "http://c2.example/x" in body


async def test_case_without_report_says_so(tmp_cases):
    async with _app(tmp_cases).run_test() as pilot:
        screen = await _open_case(pilot, 1)
        assert not screen.query(Markdown)
        assert "No REPORT.md in this case" in _text(screen.query_one("#no-report", Static))


async def test_escape_returns_to_home(tmp_cases):
    async with _app(tmp_cases).run_test() as pilot:
        await _open_case(pilot, 0)
        await pilot.press("escape")
        assert isinstance(pilot.app.screen, HomeScreen)


async def test_open_in_zed_calls_zed_with_report_path(tmp_cases, monkeypatch):
    calls = []
    monkeypatch.setattr(subprocess, "Popen", lambda argv, **k: calls.append(argv))
    async with _app(tmp_cases).run_test() as pilot:
        await _open_case(pilot, 0)
        await pilot.press("o")
        assert calls == [["zed", str(tmp_cases / NEW / "REPORT.md")]]


async def test_missing_zed_notifies_not_crashes(tmp_cases, monkeypatch):
    notes = _record_notify(monkeypatch)
    def boom(*a, **k):
        raise FileNotFoundError("zed")

    monkeypatch.setattr(subprocess, "Popen", boom)
    async with _app(tmp_cases).run_test() as pilot:
        await _open_case(pilot, 0)
        await pilot.press("o")
        assert [m for m, _ in notes] == ["zed not found"]
        assert isinstance(pilot.app.screen, CaseScreen)


async def test_empty_cases_dir_shows_empty_table(tmp_path):
    async with _app(tmp_path / "cases").run_test() as pilot:
        assert pilot.app.screen.query_one("#cases", DataTable).row_count == 0


async def test_clicking_a_report_link_never_opens_the_browser(tmp_cases, monkeypatch):
    (tmp_cases / NEW / "REPORT.md").write_text("[x](http://evil.example)\n", encoding="utf-8")
    opened = []
    monkeypatch.setattr(AnalyzerApp, "open_url", lambda self, url, **k: opened.append(url))
    async with _app(tmp_cases).run_test() as pilot:
        screen = await _open_case(pilot, 0)
        md = screen.query_one(Markdown)
        md.post_message(Markdown.LinkClicked(md, "http://evil.example"))
        await pilot.pause()
        assert opened == []


async def test_case_vanishing_before_selection_notifies_not_crashes(tmp_cases, monkeypatch):
    notes = _record_notify(monkeypatch)
    async with _app(tmp_cases).run_test() as pilot:
        shutil.rmtree(tmp_cases / NEW)
        table = pilot.app.screen.query_one("#cases", DataTable)
        table.focus()
        table.move_cursor(row=0)
        await pilot.press("enter")
        await pilot.pause()
        assert isinstance(pilot.app.screen, HomeScreen)
        assert len(notes) == 1 and notes[0][1].get("severity") == "error"


MCP = "mcp__plugin_static-malware-analyzer_static-malware-analyzer__"
PERMISSION = run_module.ALLOW


def _tool(uid, tool, content="ok", is_error=None, sha=H, **args):
    return (AssistantMessage([ToolUseBlock(uid, MCP + tool, {"sha256": sha, **args})], "m"),
            UserMessage([ToolResultBlock(uid, content, is_error)]))


def _done():
    return ResultMessage(subtype="success", duration_ms=1, duration_api_ms=1, is_error=False,
                         num_turns=1, session_id="s")


def _state_msg(uid="st"):
    state = AnalysisState.model_validate({"verdict": {
        "label": "MALICIOUS", "confidence": "high", "anchors": ["injects into svchost", "C2 config"],
    }}).model_dump()
    return _tool(uid, "read_state", json.dumps(state))


def _init_case(name):
    return _tool("0", "init_case", json.dumps({"case_root": f"C:\\cases\\{name}"}))


def _start(tmp_cases, script=None):
    sessions = []
    app = _app(tmp_cases, script, sessions)
    return app, sessions


async def _until(pilot, cond, timeout=5.0):
    deadline = asyncio.get_running_loop().time() + timeout
    while not cond():
        assert asyncio.get_running_loop().time() < deadline, "condition not met in time"
        await pilot.pause(0.02)


def _top(screen):
    top = screen.query("#top")
    return _text(top.first(Static)) if top else ""


def _say(screen):
    return screen.query_one("#say", Input)


async def _open_run(pilot, ready=lambda screen: True):
    pilot.app.push_screen(RunScreen(H))
    await _until(pilot, lambda: isinstance(pilot.app.screen, RunScreen))
    screen = pilot.app.screen
    await _until(pilot, lambda: _top(screen) and not screen._dirty and ready(screen))
    await _settle(pilot)
    return screen


async def _settle(pilot):
    # _dirty clears when a render starts; its mount, follow and scroll land a frame or two later
    await pilot.pause()
    await pilot.pause()


def _cells(screen):
    return list(screen.query_one("#feed").query(Cell))


def _plain(markup):
    return Content.from_markup(markup or "").plain


def _title(cell):
    return _plain(cell.border_title)


def _cell_text(cell):
    return f"{_title(cell)} | {_plain(cell.border_subtitle)} | {_text(cell)}"


def _feed_lines(screen):
    return [_cell_text(c) for c in _cells(screen)]


def _scripted(*msgs):
    async def script(s):
        s.feed(*msgs)
    return script


def _ask_permission():
    async def script(s):
        s.result = await s.bridge.can_use_tool(MCP + "extract_child", {"sha256": H}, None)
    return script


def _prompt_then(*msgs):
    async def script(s):
        await _ask_permission()(s)
        s.feed(*msgs)
    return script


def _seg(screen, i):
    return _text(screen.query_one(f"#seg-{i}", Static))


async def test_strip_marks_running_done_and_pending_phases(tmp_cases):
    app, _ = _start(tmp_cases, _scripted(*_tool("1", "init_case"), *_tool("2", "triage")))
    async with app.run_test(size=(160, 40)) as pilot:
        screen = await _open_run(pilot, lambda s: s.model.steps["triage"].status == "running")
        assert "init ✓" in _seg(screen, 1) and "triage ●" in _seg(screen, 2)
        assert "report ○" in _seg(screen, 7)


async def test_strip_counts_failed_calls_per_phase(tmp_cases):
    app, _ = _start(tmp_cases, _scripted(*_tool("1", "triage"),
                                         *_tool("2", "pe_info", "boom", is_error=True)))
    async with app.run_test(size=(160, 40)) as pilot:
        screen = await _open_run(pilot, lambda s: "✗1" in _seg(s, 3))
        assert "✗" not in _seg(screen, 2)


async def test_digit_filters_to_one_phase(tmp_cases):
    app, _ = _start(tmp_cases, _scripted(
        *_tool("1", "triage"), *_tool("2", "write_report", "[/x] report written"), _done()))
    async with app.run_test() as pilot:
        screen = await _open_run(pilot, lambda s: s.model.status == "idle")
        await pilot.press("7")
        assert screen.phase == "report"
        await _until(pilot, lambda: len(_cells(screen)) == 1)
        assert _title(_cells(screen)[0]).startswith("[2] write_report")
        assert not screen.query_one("#feed").query(Divider)
        await pilot.press("0")
        assert screen.phase is None


async def test_brackets_step_the_filter_and_clamp(tmp_cases):
    app, _ = _start(tmp_cases)
    async with app.run_test() as pilot:
        screen = await _open_run(pilot)
        await pilot.press("]", "]")
        assert screen.phase == "triage"
        await pilot.press(*"[[[[[")
        assert screen.phase is None and _say(screen).value == ""


async def test_clicking_a_segment_filters(tmp_cases):
    app, _ = _start(tmp_cases)
    async with app.run_test(size=(160, 40)) as pilot:
        screen = await _open_run(pilot)
        await pilot.click("#seg-4")
        assert screen.phase == "decompile"
        await _until(pilot, lambda: _say(screen).has_focus)


@pytest.mark.parametrize("width,names", [(80, False), (160, True)])
async def test_narrow_strip_drops_names_except_selected(tmp_cases, width, names):
    app, _ = _start(tmp_cases)
    async with app.run_test(size=(width, 30)) as pilot:
        screen = await _open_run(pilot)
        await _until(pilot, lambda: ("decompile" in _seg(screen, 4)) is names)
        assert "all" in _seg(screen, 0)


async def test_findings_list_child_samples(tmp_cases):
    app, _ = _start(tmp_cases, _scripted(*_tool("9", "triage", sha="cd" * 32)))
    async with app.run_test() as pilot:
        screen = await _open_run(pilot, lambda s: s.model.children)
        body = _text(screen.query_one("#findings", Static))
        assert "Children (1)" in body and "cd" * 6 in body


async def test_no_pipeline_tabs_or_phase_head(tmp_cases):
    app, _ = _start(tmp_cases)
    async with app.run_test() as pilot:
        screen = await _open_run(pilot)
        assert not screen.query("#pipeline") and not screen.query("#tabs")
        assert not screen.query("#phase-head")


async def test_finished_run_says_done_and_points_to_report(tmp_cases):
    app, _ = _start(tmp_cases, _scripted(_done()))
    async with app.run_test() as pilot:
        screen = await _open_run(pilot, lambda s: s.model.status == "idle")
        assert "DONE" in _top(screen) and "now:" not in _top(screen)
        assert _say(screen).placeholder == run_module.FINISHED.format("done")


@pytest.mark.parametrize("label,cls", [("MALICIOUS", "-malicious"), ("evil class", None)])
async def test_findings_border_follows_known_verdicts_only(tmp_cases, label, cls):
    state = json.dumps({"verdict": {"label": label}})
    app, _ = _start(tmp_cases, _scripted(*_tool("st", "update_state", state)))
    async with app.run_test() as pilot:
        screen = await _open_run(pilot, lambda s: s.model.state)
        assert set(screen.query_one("#findings").classes) == ({cls} if cls else set())


async def test_top_bar_shows_case_number_and_sha12(tmp_cases):
    app, _ = _start(tmp_cases, _scripted(*_init_case(NEW), *_tool("1", "triage")[:1]))
    async with app.run_test() as pilot:
        screen = await _open_run(pilot, lambda s: "case" in _top(s))
        assert _top(screen).startswith(f"case 012 · {H[:12]} ·  RUNNING  · step 2/7 · now: triage 0:0")


@pytest.mark.parametrize("answer,kind", [("y", PermissionResultAllow), ("YES", PermissionResultAllow),
                                         ("n", PermissionResultDeny), ("No", PermissionResultDeny)])
async def test_permission_prompt_answers_on_enter(tmp_cases, answer, kind):
    app, sessions = _start(tmp_cases, _ask_permission())
    async with app.run_test() as pilot:
        screen = await _open_run(pilot, lambda s: _say(s).placeholder == PERMISSION)
        assert _say(screen).has_focus
        await pilot.press(*answer)
        assert sessions[0].result is None and _say(screen).value == answer
        await pilot.press("enter")
        await _until(pilot, lambda: sessions[0].result is not None)
        assert isinstance(sessions[0].result, kind) and sessions[0].calls == []


@pytest.mark.parametrize("typed", ["yara", "x", "nope", "y y"])
async def test_other_input_keeps_permission_prompt_and_hints(tmp_cases, monkeypatch, typed):
    notes = _record_notify(monkeypatch)
    app, sessions = _start(tmp_cases, _ask_permission())
    async with app.run_test() as pilot:
        screen = await _open_run(pilot, lambda s: _say(s).placeholder == PERMISSION)
        await pilot.press(*typed, "enter")
        await _until(pilot, lambda: run_module.PERMISSION_HINT in [m for m, _ in notes])
        assert sessions[0].result is None and screen.bridge.pending is not None
        assert _say(screen).value == "" and _say(screen).placeholder == PERMISSION
        await pilot.press("y", "enter")
        await _until(pilot, lambda: sessions[0].result is not None)
        assert isinstance(sessions[0].result, PermissionResultAllow)


async def test_permission_prompt_shows_short_input_whole(tmp_cases, monkeypatch):
    notes = _record_notify(monkeypatch)
    tool_input = {"sha256": H, "format": "pe", "length": 4096, "note": "x\x1b]0;PWNED\x07"}

    async def script(s):
        s.result = await s.bridge.can_use_tool(MCP + "extract_child", tool_input, None)

    app, _ = _start(tmp_cases, script)
    async with app.run_test() as pilot:
        screen = await _open_run(pilot, lambda s: s.bridge.pending is not None)
        banner = screen.query_one("#prompt", Static)
        body = _text(banner)
        assert banner.display and str(banner.border_title) == "Permission needed"
        assert body.startswith("extract_child\n") and '"length": 4096' in body and H in body
        assert "\x1b" not in body and "\x07" not in body and "hidden" not in body
        assert str(banner.border_subtitle) == ""
        assert _say(screen).placeholder == run_module.ALLOW and notes == []


def _padded_bash(pad=" "):
    tail = "; ssh analyst@vm run-the-sample"
    return {"command": "echo ok " + pad * 3000 + tail, "description": "list files"}, tail


async def _ask_bash(s, pad=" "):
    s.result = await s.bridge.can_use_tool("Bash", _padded_bash(pad)[0], None)


@pytest.mark.parametrize("pad", [" ", "A", "A "])
@pytest.mark.parametrize("size", [(60, 24), (80, 24), (200, 50)])
async def test_long_permission_input_keeps_its_tail_visible_and_says_what_is_hidden(tmp_cases, size, pad):
    app, _ = _start(tmp_cases, lambda s: _ask_bash(s, pad))
    async with app.run_test(size=size) as pilot:
        screen = await _open_run(pilot, lambda s: s.bridge.pending is not None)
        await pilot.pause()
        banner = screen.query_one("#prompt", Static)
        body = _text(banner)
        assert body.startswith("Bash\n") and '"command": "echo ok' in body
        assert body.rstrip().endswith('run-the-sample", "description": "list files"}')
        assert "chars hidden" in body and "chars hidden" in str(banner.border_subtitle)
        assert _say(screen).placeholder == run_module.ALLOW_CLIPPED
        # Nothing clipped by the banner's max-height: every wrapped row is on screen.
        inner = banner.content_region
        assert banner.get_content_height(inner.size, app.size, inner.width) <= inner.height


async def test_v_opens_the_full_input_and_the_prompt_stays_answerable(tmp_cases):
    _, tail = _padded_bash()
    app, sessions = _start(tmp_cases, _ask_bash)
    async with app.run_test() as pilot:
        screen = await _open_run(pilot, lambda s: s.bridge.pending is not None)
        await pilot.press("v", "enter")
        await _until(pilot, lambda: isinstance(app.screen, run_module.PromptView))
        full = _text(app.screen.query_one("#prompt-view Static", Static))
        assert " " * 3000 + tail in full
        assert sessions[0].result is None and screen.bridge.pending is not None
        await pilot.press("escape")
        await _until(pilot, lambda: app.screen is screen)
        assert screen.bridge.pending is not None and sessions[0].result is None
        await pilot.press("y", "enter")
        await _until(pilot, lambda: sessions[0].result is not None)
        assert isinstance(sessions[0].result, PermissionResultAllow)


async def test_full_view_closes_when_the_prompt_goes_away(tmp_cases):
    app, sessions = _start(tmp_cases, _ask_bash)
    async with app.run_test() as pilot:
        screen = await _open_run(pilot, lambda s: s.bridge.pending is not None)
        await pilot.press("v", "enter")
        await _until(pilot, lambda: isinstance(app.screen, run_module.PromptView))
        screen.bridge.cancel()
        await _until(pilot, lambda: app.screen is screen and sessions[0].result is not None)
        assert isinstance(sessions[0].result, PermissionResultDeny)


@pytest.mark.parametrize("text,width,hidden", [
    ("x" * 100, 20, 0), ("x" * 101, 20, 1), ("", 20, 0),
])
def test_clip_preview_hides_only_the_middle(text, width, hidden):
    shown, got = run_module.clip_preview(text, width)
    assert got == hidden
    if hidden:
        assert shown.startswith("x" * 40) and shown.endswith("x" * 60) and f"{hidden} chars hidden" in shown
    else:
        assert shown == text


async def test_feed_stays_at_bottom_when_prompt_banner_opens(tmp_cases):
    gate = asyncio.Event()

    async def script(s):
        s.feed(*[AssistantMessage([TextBlock(f"event {i}")], "m") for i in range(100)])
        await gate.wait()
        await _ask_permission()(s)

    app, _ = _start(tmp_cases, script)
    async with app.run_test() as pilot:
        screen = await _open_run(pilot, lambda s: len(_feed_lines(s)) == 100)
        feed = screen.query_one("#feed")
        await _until(pilot, lambda: feed.scroll_y == feed.max_scroll_y > 0)
        gate.set()
        await _until(pilot, lambda: screen.query_one("#prompt").display)
        await _until(pilot, lambda: feed.scroll_y == feed.max_scroll_y)


async def test_filter_keys_work_while_permission_prompt_pending(tmp_cases):
    app, sessions = _start(tmp_cases, _ask_permission())
    async with app.run_test() as pilot:
        screen = await _open_run(pilot, lambda s: _say(s).placeholder == PERMISSION)
        await pilot.press("4")
        assert screen.phase == "decompile" and _say(screen).value == ""
        await pilot.press("0")
        assert screen.phase is None and screen.bridge.pending is not None


async def test_prompt_stashes_draft_and_restores_it_after_answer(tmp_cases):
    gate = asyncio.Event()

    async def script(s):
        await gate.wait()
        await _ask_permission()(s)

    app, sessions = _start(tmp_cases, script)
    async with app.run_test() as pilot:
        screen = await _open_run(pilot)
        await pilot.press(*"abc")
        gate.set()
        await _until(pilot, lambda: "WAITING" in _top(screen))
        say = _say(screen)
        assert say.value == "" and say.placeholder == PERMISSION and say.has_class("pending")
        await pilot.press("y", "enter")
        await _until(pilot, lambda: sessions[0].result is not None)
        assert isinstance(sessions[0].result, PermissionResultAllow)
        assert say.value == "abc" and not say.has_class("pending")
        assert not screen.query_one("#prompt").display


async def test_question_prompt_number_answers(tmp_cases):
    question = {"question": "Which path?", "options": [{"label": "alpha"}, {"label": "beta"}]}

    async def script(s):
        s.result = await s.bridge.can_use_tool("AskUserQuestion", {"questions": [question]}, None)

    app, sessions = _start(tmp_cases, script)
    async with app.run_test() as pilot:
        screen = await _open_run(pilot, lambda s: "Which path?" in _text(s.query_one("#prompt")))
        assert _text(screen.query_one("#prompt")).splitlines() == ["Which path?", "  1) alpha",
                                                                  "  2) beta"]
        assert _say(screen).placeholder == run_module.ANSWER
        await pilot.press("2", "enter")
        await _until(pilot, lambda: sessions[0].result is not None)
        assert sessions[0].result.updated_input["answers"] == {"Which path?": "beta"}
        assert screen.phase is None


@pytest.mark.parametrize("questions", [["not a dict"], [{"question": "Q", "options": ["x", 3]}],
                                       [{"question": "Q", "options": "x"}]])
async def test_malformed_question_still_shows_a_prompt(tmp_cases, questions):
    async def script(s):
        s.result = await s.bridge.can_use_tool("AskUserQuestion", {"questions": questions}, None)

    app, _ = _start(tmp_cases, script)
    async with app.run_test() as pilot:
        screen = await _open_run(pilot, lambda s: s.bridge.pending is not None)
        assert _say(screen).placeholder == run_module.ANSWER
        assert screen.query_one("#prompt").display and _text(screen.query_one("#prompt")).strip()
        assert "WAITING FOR YOU" in _top(screen)


@pytest.mark.parametrize("message", ["query 1 host", "hello", "run again", "quit now"])
async def test_typing_sends_steering_message_without_focusing(tmp_cases, message):
    app, sessions = _start(tmp_cases)
    async with app.run_test() as pilot:
        screen = await _open_run(pilot)
        await pilot.press(*message, "enter")
        await _until(pilot, lambda: sessions[0].calls)
        assert sessions[0].calls == [("send", message)]
        assert pilot.app.screen is screen and screen.phase is None and pilot.app.return_code is None
        assert _say(screen).value == ""


async def test_focus_returns_to_say_after_moving_away(tmp_cases):
    app, _ = _start(tmp_cases, _scripted(*_tool("1", "triage")))
    async with app.run_test() as pilot:
        screen = await _open_run(pilot)
        screen.query_one("#feed").focus()
        await _until(pilot, lambda: _say(screen).has_focus)


@pytest.mark.parametrize("error", [RuntimeError("session not running"), ConnectionError("pipe")])
async def test_send_failure_notifies(tmp_cases, monkeypatch, error):
    notes = _record_notify(monkeypatch)
    app, sessions = _start(tmp_cases)
    async with app.run_test() as pilot:
        await _open_run(pilot)
        sessions[0].send_error = error
        await pilot.press("x", "enter")
        await _until(pilot, lambda: notes)
        assert [(m, k["severity"], k["markup"]) for m, k in notes] == [
            (f"send failed: {error}", "error", False)]


async def test_escape_stops_session(tmp_cases):
    app, sessions = _start(tmp_cases)
    async with app.run_test() as pilot:
        screen = await _open_run(pilot)
        await pilot.press("escape")
        await _until(pilot, lambda: "STOPPED" in _top(screen))
        assert sessions[0].calls == ["stop"] and pilot.app.screen is screen


def _record_exit(monkeypatch, order):
    monkeypatch.setattr(AnalyzerApp, "exit", lambda self, *a, **k: order.append("exit"))


@pytest.mark.parametrize("key", ["ctrl+q", "ctrl+c"])
async def test_quit_mid_run_stops_session_before_exit(tmp_cases, monkeypatch, key):
    order = []
    _record_exit(monkeypatch, order)
    app, sessions = _start(tmp_cases, _scripted(*_tool("1", "triage")[:1]))
    async with app.run_test() as pilot:
        await _open_run(pilot)
        sessions[0].calls = order
        await pilot.press(key)
        await _until(pilot, lambda: "exit" in order)
        assert order == ["close", "exit"]


@pytest.mark.parametrize("broken,message", [("close", "close failed: CLI gone"),
                                            ("hang", "close failed: timed out")])
async def test_quit_exits_cleanly_when_close_fails_or_hangs(tmp_cases, monkeypatch, broken,
                                                            message):
    monkeypatch.setattr(run_module, "CLOSE_TIMEOUT", 0.1)
    notes = _record_notify(monkeypatch)
    order = []
    _record_exit(monkeypatch, order)
    app, sessions = _start(tmp_cases, _scripted(*_tool("1", "triage")[:1]))
    async with app.run_test() as pilot:
        await _open_run(pilot)
        sessions[0].broken = broken
        await pilot.press("ctrl+q")
        await _until(pilot, lambda: order)
        assert order == ["exit"] and [m for m, _ in notes] == [message]


async def test_error_status_shows_message(tmp_cases):
    async def script(s):
        s.model.fail("MCP server is failed; check the VM connection")
        s.on_update()

    app, _ = _start(tmp_cases, script)
    async with app.run_test() as pilot:
        screen = await _open_run(pilot, lambda s: s.model.status == "error")
        body = _text(screen.query_one("#findings", Static))
        assert "MCP server is failed; check the VM connection" in body


async def test_findings_show_verdict_at_idle(tmp_cases):
    app, _ = _start(tmp_cases, _scripted(*_state_msg(), _done()))
    async with app.run_test() as pilot:
        screen = await _open_run(pilot, lambda s: s.model.status == "idle")
        body = _text(screen.query_one("#findings", Static))
        for needle in ("MALICIOUS", "high", "injects into svchost", "C2 config"):
            assert needle in body


async def test_digit_switches_filter_only_while_say_is_empty(tmp_cases):
    app, _ = _start(tmp_cases)
    async with app.run_test() as pilot:
        screen = await _open_run(pilot)
        await pilot.press("a", "1")
        assert _say(screen).value == "a1" and screen.phase is None
        _say(screen).value = ""
        await pilot.press("4")
        assert _say(screen).value == "" and screen.phase == "decompile"


async def test_footer_shows_new_keys_after_run(tmp_cases):
    app, _ = _start(tmp_cases, _scripted(_done()))
    async with app.run_test() as pilot:
        screen = await _open_run(pilot, lambda s: s.model.status == "idle")
        shown = {k: b.binding.description for k, b in screen.active_bindings.items()
                 if b.binding.show}
        assert {"ctrl+b": "Home", "ctrl+r": "Report", "ctrl+q": "Quit"}.items() <= shown.items()
        assert "escape" not in shown


@pytest.mark.parametrize("finish,goes_home", [(True, True), (False, False)])
async def test_ctrl_b_returns_home_only_after_run_and_closes_session(tmp_cases, finish, goes_home):
    msgs = (*_tool("1", "triage"), _done()) if finish else _tool("1", "triage")[:1]
    app, sessions = _start(tmp_cases, _scripted(*msgs))
    async with app.run_test() as pilot:
        await _open_run(pilot, lambda s: s.model.status == ("idle" if finish else "running"))
        await pilot.press("ctrl+b")
        if goes_home:
            await _until(pilot, lambda: isinstance(pilot.app.screen, HomeScreen))
        assert isinstance(pilot.app.screen, HomeScreen) is goes_home
        assert ("close" in sessions[0].calls) is goes_home


@pytest.mark.parametrize("key", ["ctrl+b", "ctrl+r", "ctrl+q"])
async def test_keys_work_after_prompt_answered(tmp_cases, monkeypatch, key):
    order = []
    _record_exit(monkeypatch, order)
    app, sessions = _start(tmp_cases, _prompt_then(*_init_case(NEW), _done()))
    async with app.run_test() as pilot:
        screen = await _open_run(pilot, lambda s: s.bridge.pending is not None)
        await pilot.press("y", "enter")
        await _until(pilot, lambda: screen.model.status == "idle")
        assert _say(screen).has_focus
        await pilot.press(key)
        expected = {"ctrl+b": lambda: isinstance(pilot.app.screen, HomeScreen),
                    "ctrl+r": lambda: isinstance(pilot.app.screen, CaseScreen),
                    "ctrl+q": lambda: order == ["exit"]}[key]
        await _until(pilot, expected)


async def test_ctrl_r_opens_case_screen_for_pulled_case(tmp_cases):
    app, _ = _start(tmp_cases, _scripted(*_init_case(NEW), _done()))
    async with app.run_test() as pilot:
        await _open_run(pilot, lambda s: s.model.status == "idle")
        await pilot.press("ctrl+r")
        await _until(pilot, lambda: isinstance(pilot.app.screen, CaseScreen))
        assert pilot.app.screen.case_dir == (tmp_cases / NEW).resolve()


@pytest.mark.parametrize("msgs", [(), _init_case("013-" + "c" * 12)])
async def test_ctrl_r_without_pulled_case_notifies(tmp_cases, monkeypatch, msgs):
    notes = _record_notify(monkeypatch)
    app, _ = _start(tmp_cases, _scripted(*msgs, _done()))
    async with app.run_test() as pilot:
        screen = await _open_run(pilot, lambda s: s.model.status == "idle")
        await pilot.press("ctrl+r")
        await _until(pilot, lambda: notes)
        assert pilot.app.screen is screen
        assert len(notes) == 1 and notes[0][1].get("severity") == "error"


@pytest.mark.parametrize("key,broken,screen_type", [("escape", "stop", RunScreen),
                                                     ("ctrl+b", "close", HomeScreen)])
async def test_failing_stop_or_close_notifies_not_crashes(tmp_cases, monkeypatch, key, broken,
                                                          screen_type):
    notes = _record_notify(monkeypatch)
    app, sessions = _start(tmp_cases, _scripted(_done()) if key == "ctrl+b" else None)
    async with app.run_test() as pilot:
        await _open_run(pilot, lambda s: s.model.status == ("idle" if key == "ctrl+b" else "starting"))
        sessions[0].broken = broken
        await pilot.press(key)
        await _until(pilot, lambda: notes and isinstance(pilot.app.screen, screen_type))
        assert [m for m, _ in notes] == [f"{broken} failed: CLI gone"]


def test_elapsed_excludes_idle_gap_before_follow_up():
    screen = RunScreen(H)
    t0 = screen._t0
    screen.model.status = "running"
    assert screen._elapsed(t0 + 10) == 10
    screen.model.status = "idle"
    assert screen._elapsed(t0 + 20) == 20
    assert screen._elapsed(t0 + 100) == 20
    screen.model.status = "running"
    assert screen._elapsed(t0 + 100) == 20
    assert screen._elapsed(t0 + 105) == 25


async def test_event_burst_renders_far_fewer_times_than_events(tmp_cases, monkeypatch):
    renders = []
    original = RunScreen._render_dirty
    monkeypatch.setattr(RunScreen, "_render_dirty",
                        lambda self, *a, **k: renders.append(1) or original(self, *a, **k))

    async def script(s):
        for i in range(1000):
            s.feed(AssistantMessage([TextBlock(f"event {i}")], "m"))
            await asyncio.sleep(0)

    app, sessions = _start(tmp_cases, script)
    async with app.run_test() as pilot:
        screen = await _open_run(pilot, lambda s: (lines := _feed_lines(s))
                                 and "event 999" in lines[-1])
        assert len(sessions[0].model.events) == 1000
        assert len(screen.query_one("#feed").children) == 500
        assert 0 < len(renders) < 20


def _visual_lines(widget):
    return [strip.text.strip("│ ") for strip in widget.render_lines(widget.outer_size.region)]


def _rich_state():
    state = AnalysisState.model_validate({
        "critical_alerts": ["Injects into lsass via remote thread " + "x" * 60, "Disables Defender"],
        "indicators": {"extracted_strings": {"urls": ["http://c2.example/gate"], "ips": ["10.1.2.3"],
                                             "domains": ["evil.top"]}},
        "hypotheses": [{"title": "Second stage pulled from gate", "status": "open"},
                       {"title": "Ransomware", "status": "refuted"}],
    }).model_dump()
    return _tool("st", "update_state", json.dumps(state))


async def test_findings_list_alerts_iocs_and_open_hypotheses_while_running(tmp_cases):
    app, _ = _start(tmp_cases, _scripted(*_rich_state()))
    async with app.run_test() as pilot:
        screen = await _open_run(pilot, lambda s: "Alerts" in _text(s.query_one("#findings")))
        body = " ".join(_text(screen.query_one("#findings", Static)).split())
        for needle in ("Verdict: pending", "Alerts (2)", "Disables Defender", "IOCs (3)",
                       "http://c2.example/gate", "Hypotheses (1 open)",
                       "Second stage pulled from gate"):
            assert needle in body
        assert "Ransomware" not in body
        lines = _visual_lines(screen.query_one("#findings"))
        wrapped = lines[:next(i for i, line in enumerate(lines) if line.startswith("IOCs"))]
        assert not any(line.endswith("…") for line in wrapped)
        assert "x" * 60 in "".join(lines)
        assert body.index("Hypotheses") < body.index("IOCs")


async def test_findings_cap_iocs_and_count_the_rest(tmp_cases):
    urls = [f"http://c2.example/{i}" for i in range(12)]
    state = json.dumps({"indicators": {"extracted_strings": {"urls": urls}}})
    app, _ = _start(tmp_cases, _scripted(*_tool("st", "update_state", state)))
    async with app.run_test() as pilot:
        screen = await _open_run(pilot, lambda s: s.model.state)
        body = _text(screen.query_one("#findings", Static))
        assert "IOCs (12)" in body and "http://c2.example/7" in body
        assert "http://c2.example/8" not in body and "+4 more in report" in body


async def test_page_keys_scroll_feed_while_say_keeps_focus(tmp_cases):
    msgs = [AssistantMessage([TextBlock(f"event {i}")], "m") for i in range(200)]
    app, _ = _start(tmp_cases, _scripted(*msgs))
    async with app.run_test() as pilot:
        screen = await _open_run(pilot, lambda s: len(_feed_lines(s)) == 200)
        feed = screen.query_one("#feed")
        await _until(pilot, lambda: feed.scroll_y == feed.max_scroll_y > 0)
        await pilot.press("pageup")
        await _until(pilot, lambda: feed.scroll_y < feed.max_scroll_y)
        await pilot.press("ctrl+home")
        await _until(pilot, lambda: feed.scroll_y == 0)
        await pilot.press("pagedown")
        await _until(pilot, lambda: feed.scroll_y > 0)
        await pilot.press("ctrl+end")
        await _until(pilot, lambda: feed.scroll_y == feed.max_scroll_y)
        assert _say(screen).has_focus


async def test_footer_shows_feed_keys(tmp_cases):
    app, _ = _start(tmp_cases)
    async with app.run_test() as pilot:
        screen = await _open_run(pilot)
        shown = {k for k, b in screen.active_bindings.items() if b.binding.show}
        assert {"0", "up", "ctrl+n", "ctrl+e", "ctrl+y", "pageup"} <= shown
        assert not {"1", "pagedown", "down", "right_square_bracket"} & shown


async def test_home_case_list_refreshes_after_returning(tmp_cases):
    app, _ = _start(tmp_cases, _scripted(_done()))
    async with app.run_test() as pilot:
        table = pilot.app.screen.query_one("#cases", DataTable)
        assert table.row_count == 2
        await _open_run(pilot, lambda s: s.model.status == "idle")
        shutil.copytree(tmp_cases / NEW, tmp_cases / ("013-" + "c" * 12))
        await pilot.press("ctrl+b")
        await _until(pilot, lambda: isinstance(pilot.app.screen, HomeScreen))
        await _until(pilot, lambda: table.row_count == 3)


async def test_open_in_zed_without_report_notifies(tmp_cases, monkeypatch):
    notes = _record_notify(monkeypatch)
    calls = []
    monkeypatch.setattr(subprocess, "Popen", lambda argv, **k: calls.append(argv))
    async with _app(tmp_cases).run_test() as pilot:
        await _open_case(pilot, 1)
        await pilot.press("o")
        await _until(pilot, lambda: notes)
        assert calls == [] and [m for m, _ in notes] == ["No REPORT.md in this case"]


@pytest.mark.parametrize("evil", ["x\x1b]0;PWNED\x1b\\y", "\x1b]52;c;ZXZpbA==\x07"])
async def test_case_screen_strips_control_characters(tmp_cases, evil):
    state = _state(verdict={"label": "MALICIOUS", "confidence": "high", "anchors": [evil, "second"]},
                   indicators={"extracted_strings": {"urls": [evil]}})
    (tmp_cases / NEW / "CURRENT_STATE.json").write_text(state, encoding="utf-8")
    (tmp_cases / NEW / "REPORT.md").write_text(f"# Report {evil}\n\n{evil}\n", encoding="utf-8")
    async with _app(tmp_cases).run_test() as pilot:
        screen = await _open_case(pilot, 0)
        shown = [_text(screen.query_one("#verdict", Static)), screen.query_one(Markdown).source]
        assert all("\x1b" not in t and "\x07" not in t for t in shown)
        assert "PWNED" in shown[0] or "ZXZpbA" in shown[0]


async def test_call_and_result_share_one_cell(tmp_cases):
    app, _ = _start(tmp_cases, _scripted(*_tool("1", "triage", "line1\nline2")))
    async with app.run_test() as pilot:
        screen = await _open_run(pilot, lambda s: _cells(s) and _cells(s)[0].result)
        (cell,) = _cells(screen)
        assert _title(cell).startswith("[1] triage sha256=")
        assert "line1" in _text(cell) and "line2" in _text(cell)
        assert _plain(cell.border_subtitle).endswith("✓")


async def test_call_numbers_are_global_across_filters(tmp_cases):
    app, _ = _start(tmp_cases, _scripted(*_tool("1", "triage"), *_tool("2", "extract_strings"),
                                         *_tool("3", "pe_info")))
    async with app.run_test() as pilot:
        screen = await _open_run(pilot, lambda s: len(_cells(s)) == 3)
        await pilot.press("3")
        await _until(pilot, lambda: len(_cells(screen)) == 2 and not screen._dirty)
        titles = [_title(c) for c in _cells(screen)]
        assert titles[0].startswith("[2] extract_strings") and titles[1].startswith("[3] pe_info")


async def test_failed_call_cell_has_cross_and_failed_class(tmp_cases):
    app, _ = _start(tmp_cases, _scripted(*_tool("1", "pe_info", "boom", is_error=True)))
    async with app.run_test() as pilot:
        screen = await _open_run(pilot, lambda s: _cells(s) and _cells(s)[0].result)
        (cell,) = _cells(screen)
        assert cell.has_class("-failed") and _plain(cell.border_subtitle).endswith("✗")
        assert "boom" in _text(cell)


def _gated(*first, then=()):
    gate = asyncio.Event()

    async def script(s):
        s.feed(*first)
        await gate.wait()
        s.feed(*then)
    return gate, script


async def test_running_call_shows_spinner_then_result(tmp_cases):
    call, result = _tool("1", "triage", "done")
    gate, script = _gated(call, then=[result])
    app, _ = _start(tmp_cases, script)
    async with app.run_test() as pilot:
        screen = await _open_run(pilot, lambda s: _cells(s))
        (cell,) = _cells(screen)
        assert cell.has_class("-running") and _title(cell).startswith("[*]")
        assert "running" in _text(cell)
        gate.set()
        await _until(pilot, lambda: cell.result is not None)
        assert _cells(screen) == [cell] and not cell.has_class("-running")
        assert _title(cell).startswith("[1]") and "done" in _text(cell)


async def test_stopped_run_freezes_pending_call(tmp_cases):
    gate, script = _gated(_tool("1", "triage")[0])
    app, _ = _start(tmp_cases, script)
    async with app.run_test() as pilot:
        screen = await _open_run(pilot, lambda s: _cells(s))
        await pilot.press("escape")
        (cell,) = _cells(screen)
        await _until(pilot, lambda: "no result" in _text(cell))
        assert not cell.has_class("-running")


TEN = "\n".join(f"r{i}" for i in range(10))


async def test_long_result_previews_four_lines_and_expands(tmp_cases):
    app, _ = _start(tmp_cases, _scripted(*_tool("1", "triage", TEN)))
    async with app.run_test() as pilot:
        screen = await _open_run(pilot, lambda s: _cells(s) and _cells(s)[0].result)
        (cell,) = _cells(screen)
        assert "r3" in _text(cell) and "r4" not in _text(cell) and "▸ 6 more lines" in _text(cell)
        await pilot.press("ctrl+e")
        assert "r9" in _text(cell)
        await pilot.press("ctrl+e")
        assert "r9" not in _text(cell)


@pytest.mark.parametrize("args,shows_json", [({}, False), ({"note": "z" * 200}, True)])
async def test_args_json_shows_only_when_line_was_cut(tmp_cases, args, shows_json):
    app, _ = _start(tmp_cases, _scripted(*_tool("1", "triage", **args)))
    async with app.run_test() as pilot:
        screen = await _open_run(pilot, lambda s: _cells(s) and _cells(s)[0].result)
        await pilot.press("ctrl+e")
        assert ('"sha256"' in _text(_cells(screen)[0])) == shows_json


async def test_expand_all_applies_to_cells_arriving_later(tmp_cases):
    gate, script = _gated(then=_tool("1", "triage", TEN))
    app, _ = _start(tmp_cases, script)
    async with app.run_test() as pilot:
        screen = await _open_run(pilot)
        await pilot.press("ctrl+e")
        gate.set()
        await _until(pilot, lambda: _cells(screen) and _cells(screen)[0].result)
        assert "r9" in _text(_cells(screen)[0])


async def test_agent_text_is_a_note_with_full_text(tmp_cases):
    app, _ = _start(tmp_cases, _scripted(AssistantMessage([TextBlock("word " * 40 + "\nsecond line")], "m")))
    async with app.run_test() as pilot:
        screen = await _open_run(pilot, lambda s: _cells(s))
        (cell,) = _cells(screen)
        assert cell.has_class("-note") and "second line" in _text(cell)
        await _until(pilot, lambda: cell.outer_size.height > 1)
        assert not any(line.endswith("…") for line in _visual_lines(cell))


async def test_steering_message_is_a_you_note(tmp_cases):
    app, _ = _start(tmp_cases)
    async with app.run_test() as pilot:
        screen = await _open_run(pilot)
        await pilot.press(*"check overlay", "enter")
        await _until(pilot, lambda: _cells(screen))
        assert _cells(screen)[-1].has_class("-you")
        assert _text(_cells(screen)[-1]) == "you › check overlay"


async def test_state_result_body_shows_summary_line(tmp_cases):
    app, _ = _start(tmp_cases, _scripted(*_rich_state()))
    async with app.run_test() as pilot:
        screen = await _open_run(pilot, lambda s: _cells(s) and _cells(s)[0].result)
        assert "state saved: 2 alerts, 3 IOCs, 1 open hypotheses" in _text(_cells(screen)[0])


def _dividers(screen):
    return list(screen.query_one("#feed").query(Divider))


async def test_dividers_once_per_main_phase_and_update_live(tmp_cases):
    child = "cd" * 32
    app, _ = _start(tmp_cases, _scripted(*_init_case(NEW), *_tool("1", "triage"),
                                         *_tool("2", "triage", sha=child), *_tool("3", "extract_strings"),
                                         *_tool("4", "extract_strings", sha=child)))
    async with app.run_test() as pilot:
        screen = await _open_run(pilot, lambda s: len(_cells(s)) == 5 and _cells(s)[-1].result)
        assert [d.phase for d in _dividers(screen)] == ["init", "triage", "indicators"]
        triage = _text(_dividers(screen)[1])
        assert "✓ triage" in triage and "· ok" in triage
        assert child[:12] in _title(_cells(screen)[2])


async def test_dividers_hidden_in_phase_filter(tmp_cases):
    app, _ = _start(tmp_cases, _scripted(*_tool("1", "triage")))
    async with app.run_test() as pilot:
        screen = await _open_run(pilot, lambda s: _cells(s))
        await pilot.press("2")
        await _until(pilot, lambda: _cells(screen) and not screen._dirty)
        assert not _dividers(screen)


async def test_orphan_result_gets_its_own_cell(tmp_cases):
    app, _ = _start(tmp_cases, _scripted(UserMessage([ToolResultBlock("zz", "late", None)])))
    async with app.run_test() as pilot:
        screen = await _open_run(pilot, lambda s: _cells(s))
        (cell,) = _cells(screen)
        assert "late" in _cell_text(cell)


@pytest.mark.parametrize("evil", ["[red]x[/red]", "x\x1b]0;PWN\x07y"])
async def test_cell_text_is_literal_and_stripped(tmp_cases, evil):
    app, _ = _start(tmp_cases, _scripted(*_tool("1", "triage", evil, note=evil)))
    async with app.run_test() as pilot:
        screen = await _open_run(pilot, lambda s: _cells(s) and _cells(s)[0].result)
        await pilot.press("ctrl+e")
        shown = _cell_text(_cells(screen)[0])
        assert "\x1b" not in shown and "\x07" not in shown
        if evil.startswith("["):
            assert evil in shown


def _calls(*specs):
    msgs = []
    for i, failed in enumerate(specs, 1):
        msgs += _tool(str(i), "triage", "bad" if failed else "ok", is_error=failed or None)
    return msgs


async def test_selection_starts_on_newest_and_arrows_move_it(tmp_cases):
    app, _ = _start(tmp_cases, _scripted(*_calls(False, False, False)))
    async with app.run_test() as pilot:
        screen = await _open_run(pilot, lambda s: len(_cells(s)) == 3 and s.selected is _cells(s)[-1])
        cells = _cells(screen)
        await pilot.press("up")
        assert screen.selected is cells[1] and cells[1].has_class("-selected")
        assert not cells[2].has_class("-selected")
        await pilot.press("down")
        assert screen.selected is cells[2]


async def test_arrows_clamp_at_ends(tmp_cases):
    app, _ = _start(tmp_cases, _scripted(*_calls(False, False, False)))
    async with app.run_test() as pilot:
        screen = await _open_run(pilot, lambda s: len(_cells(s)) == 3 and s.selected)
        await pilot.press(*["up"] * 5)
        assert screen.selected is _cells(screen)[0]
        await pilot.press(*["down"] * 5)
        assert screen.selected is _cells(screen)[-1]


async def test_enter_on_empty_input_toggles_selected_cell(tmp_cases):
    app, sessions = _start(tmp_cases, _scripted(*_tool("1", "triage", TEN)))
    async with app.run_test() as pilot:
        screen = await _open_run(pilot, lambda s: s.selected and s.selected.result)
        await pilot.press("enter")
        assert screen.selected.expanded and "r9" in _text(screen.selected)
        await pilot.press("enter")
        assert not screen.selected.expanded and sessions[0].calls == []


async def test_enter_with_question_pending_does_not_toggle(tmp_cases):
    question = {"question": "Which path?", "options": [{"label": "alpha"}]}

    async def script(s):
        s.feed(*_tool("1", "triage", TEN))
        s.result = await s.bridge.can_use_tool("AskUserQuestion", {"questions": [question]}, None)

    app, _ = _start(tmp_cases, script)
    async with app.run_test() as pilot:
        screen = await _open_run(pilot, lambda s: s.selected and s.query_one("#prompt").display)
        await pilot.press("enter")
        assert not screen.selected.expanded and screen.query_one("#prompt").display


async def test_ctrl_n_jumps_to_next_failure_and_wraps(tmp_cases):
    app, _ = _start(tmp_cases, _scripted(*_calls(False, True, False, True)))
    async with app.run_test() as pilot:
        screen = await _open_run(pilot, lambda s: len(_cells(s)) == 4 and s.selected is _cells(s)[-1]
                                 and s.selected.result)
        cells = _cells(screen)
        await pilot.press("ctrl+n")
        assert screen.selected is cells[1]
        await pilot.press("ctrl+n")
        assert screen.selected is cells[3]


async def test_new_cells_follow_only_when_on_last(tmp_cases):
    gates = [asyncio.Event(), asyncio.Event()]

    async def script(s):
        s.feed(*_tool("1", "triage"), *_tool("2", "triage"))
        await gates[0].wait()
        s.feed(*_tool("3", "triage"))
        await gates[1].wait()
        s.feed(*_tool("4", "triage"))

    app, _ = _start(tmp_cases, script)
    async with app.run_test() as pilot:
        screen = await _open_run(pilot, lambda s: len(_cells(s)) == 2 and s.selected is _cells(s)[-1])
        await pilot.press("up")
        await _until(pilot, lambda: screen.selected is _cells(screen)[0])
        await _settle(pilot)
        gates[0].set()
        await _until(pilot, lambda: len(_cells(screen)) == 3)
        assert screen.selected is _cells(screen)[0]
        await pilot.press(*["down"] * 5)
        await _until(pilot, lambda: screen.selected is _cells(screen)[-1])
        await _settle(pilot)
        gates[1].set()
        await _until(pilot, lambda: len(_cells(screen)) == 4)
        assert screen.selected is _cells(screen)[-1]


async def test_click_selects_and_title_click_toggles(tmp_cases):
    app, _ = _start(tmp_cases, _scripted(*_tool("1", "triage", TEN), *_tool("2", "triage")))
    async with app.run_test(size=(120, 50)) as pilot:
        screen = await _open_run(pilot, lambda s: len(_cells(s)) == 2 and _cells(s)[-1].result)
        first = _cells(screen)[0]
        await pilot.click(first, offset=(4, 2))
        assert screen.selected is first and not first.expanded
        await pilot.click(first, offset=(4, 0))
        assert first.expanded
        await _until(pilot, lambda: _say(screen).has_focus)


async def test_ctrl_y_copies_selected_output(tmp_cases, monkeypatch):
    copied = []
    monkeypatch.setattr(AnalyzerApp, "copy_to_clipboard", lambda self, text: copied.append(text))
    app, _ = _start(tmp_cases, _scripted(*_tool("1", "triage", "line1\nline2")))
    async with app.run_test() as pilot:
        await _open_run(pilot, lambda s: s.selected and s.selected.result)
        await pilot.press("ctrl+y")
        assert copied == ["line1\nline2"]


async def test_empty_filter_keys_are_noops(tmp_cases, monkeypatch):
    copied = []
    monkeypatch.setattr(AnalyzerApp, "copy_to_clipboard", lambda self, text: copied.append(text))
    app, sessions = _start(tmp_cases, _scripted(*_tool("1", "triage")))
    async with app.run_test() as pilot:
        screen = await _open_run(pilot, lambda s: s.selected)
        await pilot.press("6")
        await _until(pilot, lambda: not _cells(screen) and screen.selected is None)
        await pilot.press("up", "down", "enter", "ctrl+n", "ctrl+y")
        assert screen.selected is None and copied == [] and sessions[0].calls == []


async def test_rail_marks_failed_you_and_selected_rows(tmp_cases):
    app, _ = _start(tmp_cases, _scripted(*_calls(False, True, False)))
    async with app.run_test() as pilot:
        screen = await _open_run(pilot, lambda s: len(_cells(s)) == 3 and _cells(s)[-1].result)
        await pilot.press(*"hi", "enter")
        rail = screen.query_one(Rail)
        await _until(pilot, lambda: len(rail._marks) == 4)
        assert rail._marks == [None, "failed", None, "selected"]


@pytest.mark.parametrize("i,n,height,row", [(0, 5, 9, 0), (4, 5, 9, 8), (2, 5, 9, 4), (0, 1, 9, 0)])
def test_rail_row_mapping(i, n, height, row):
    assert Rail.row_for(i, n, height) == row


async def test_clicking_rail_mark_selects_that_cell(tmp_cases):
    specs = [False] * 21
    specs[5] = True
    app, _ = _start(tmp_cases, _scripted(*_calls(*specs)))
    async with app.run_test(size=(120, 50)) as pilot:
        screen = await _open_run(pilot, lambda s: len(_cells(s)) == 21 and _cells(s)[-1].result)
        rail = screen.query_one(Rail)
        await _until(pilot, lambda: rail._marks and rail._marks[5] == "failed")
        await pilot.click(rail, offset=(0, Rail.row_for(5, 21, rail.size.height)))
        assert screen.selected is _cells(screen)[5]
        await _until(pilot, lambda: _say(screen).has_focus)


async def test_resumed_run_keeps_a_dead_call_ended(tmp_cases):
    gate, script = _gated(_tool("1", "triage")[0])
    app, _ = _start(tmp_cases, script)
    async with app.run_test() as pilot:
        screen = await _open_run(pilot, lambda s: _cells(s))
        cell = _cells(screen)[0]
        await pilot.press("escape")
        await _until(pilot, lambda: "no result" in _text(cell))
        await pilot.press(*"go on", "enter")
        await _until(pilot, lambda: screen.model.status == "running")
        await pilot.pause(1.2)
        assert "no result" in _text(cell) and not cell.has_class("-running")
        assert _title(cell).startswith("[1]")


async def test_error_while_call_pending_freezes_it(tmp_cases):
    async def script(s):
        s.feed(_tool("1", "triage")[0])
        s.model.fail("CLI crashed")
        s.on_update()

    app, _ = _start(tmp_cases, script)
    async with app.run_test() as pilot:
        screen = await _open_run(pilot, lambda s: _cells(s) and s.model.status == "error")
        await _until(pilot, lambda: "no result" in _text(_cells(screen)[0]))
        assert not _cells(screen)[0].has_class("-running")


async def test_feed_subtitle_counts_calls_in_current_filter(tmp_cases):
    app, _ = _start(tmp_cases, _scripted(*_calls(False, False), *_tool("9", "extract_strings")))
    async with app.run_test() as pilot:
        screen = await _open_run(pilot, lambda s: len(_cells(s)) == 3)
        middle = screen.query_one("#middle")
        await _until(pilot, lambda: _plain(middle.border_subtitle) == "3 calls")
        await pilot.press("2")
        await _until(pilot, lambda: _plain(middle.border_subtitle) == "2 calls")


async def test_report_heading_levels_have_distinct_colors(tmp_cases):
    (tmp_cases / NEW / "REPORT.md").write_text("# Top\n\n## Section\n\n### Sub\n\ntext\n", encoding="utf-8")
    async with _app(tmp_cases).run_test() as pilot:
        screen = await _open_case(pilot, 0)
        md = screen.query_one(Markdown)
        await _until(pilot, lambda: md.query("MarkdownH3"))
        colors = [md.query_one(f"MarkdownH{n}").styles.color for n in (1, 2, 3)]
        assert len(set(colors)) == 3
