import json

import pydantic_core
import pytest
from claude_agent_sdk import (
    AssistantMessage,
    ResultMessage,
    SystemMessage,
    TextBlock,
    ThinkingBlock,
    ToolResultBlock,
    ToolUseBlock,
    UserMessage,
)

from core.runner.state import AnalysisState
from tui.model import LINE_CHARS, PHASES, PREVIEW_CHARS, SUMMARY_CHARS, RunModel, clean, short_tool_name

MCP = "mcp__plugin_malre_malre__"
ROOT = "a" * 64
CHILD = "b" * 64


def _assistant(blocks, parent=None):
    return AssistantMessage(content=blocks, model="m", parent_tool_use_id=parent)


def _user_results(blocks, parent=None):
    return UserMessage(content=blocks, parent_tool_use_id=parent)


def _result(is_error=False, subtype=None, **kw):
    return ResultMessage(
        subtype=subtype or ("error" if is_error else "success"), duration_ms=1, duration_api_ms=1,
        is_error=is_error, num_turns=1, session_id="s", **kw,
    )


def _call(m, tool, uid, content="ok", is_error=None, sha=ROOT, parent=None, **args):
    if sha is not None:
        args = {"sha256": sha, **args}
    name = tool if tool in ("Read", "Grep", "Agent", "Task") else MCP + tool
    m.feed(_assistant([ToolUseBlock(id=uid, name=name, input=args)], parent))
    m.feed(_user_results([ToolResultBlock(uid, content, is_error)], parent))


@pytest.fixture
def m():
    t = iter(range(1, 10_000))
    return RunModel(ROOT, clock=lambda: float(next(t)))


def test_short_tool_name_strips_mcp_prefix():
    assert short_tool_name(MCP + "triage") == "triage"
    assert short_tool_name("Read") == "Read"


def test_triage_call_runs_triage_and_finishes_init(m):
    m.feed(_assistant([ToolUseBlock("1", MCP + "triage", {"sha256": ROOT})]))
    assert m.steps["init"].status == "done"
    assert m.steps["triage"].status == "running"
    assert m.steps["indicators"].status == "pending"
    assert m.status == "running"
    assert m.active_tool == "triage"


def test_active_tool_stays_while_a_parallel_call_is_open(m):
    m.feed(_assistant([ToolUseBlock("1", MCP + "extract_strings", {"sha256": ROOT}),
                       ToolUseBlock("2", MCP + "pe_info", {"sha256": ROOT})]))
    m.feed(_user_results([ToolResultBlock("2", "{}")]))
    assert m.active_tool == "extract_strings"
    m.feed(_user_results([ToolResultBlock("1", "{}")]))
    assert m.active_tool == ""


def test_active_tool_names_the_subagent_between_its_calls(m):
    m.feed(_assistant([ToolUseBlock("ag", "Agent", {"subagent_type": "decompiler"})]))
    assert m.active_tool == "decompiler agent"


@pytest.mark.parametrize("subagent_type, shown", [
    ("re\x1b]0;PWN\x07agent", "re]0;PWNagent agent"),
    ("re\x1b]52;c;aGk=\x1b\\agent", "re]52;c;aGk=\\agent agent"),
    ("re\x1b[2Jagent", "re[2Jagent agent"),
    ("re‮agent", "reagent agent"),
])
def test_active_tool_strips_control_characters_from_the_subagent_name(m, subagent_type, shown):
    # The top bar is written to the analyst's terminal; an ESC here would be an
    # escape sequence (window title, clipboard), not text.
    m.feed(_assistant([ToolUseBlock("ag", "Agent", {"subagent_type": subagent_type})]))
    assert m.active_tool == shown


def test_earlier_phase_tool_stays_in_current_phase(m):
    _call(m, "ghidra_decompile", "0")
    _call(m, "decode_blob", "1")
    _call(m, "ghidra_function", "2")
    _call(m, "extract_strings", "3")
    assert [e.phase for e in m.events if e.kind == "tool"] == ["decompile"] + ["payloads"] * 3
    assert m.steps["payloads"].status == "running"
    assert m.steps["indicators"].status == "done"


def test_neutral_tools_do_not_move_phase(m):
    _call(m, "extract_strings", "1")
    _call(m, "update_state", "2", content="not json")
    _call(m, "Read", "3", sha=None)
    assert {e.phase for e in m.events} == {"indicators"}
    assert m.steps["decompile"].status == "pending"


def test_child_sha_goes_to_children_not_root_steps(m):
    _call(m, "triage", "1")
    _call(m, "triage", "2", sha=CHILD)
    _call(m, "ghidra_decompile", "3", sha=CHILD)
    _call(m, "decode_blob", "4", sha=CHILD)
    assert m.children == {CHILD: "payloads"}
    assert m.steps["triage"].status == "running"
    assert m.steps["payloads"].status == "pending"
    child_events = [e for e in m.events if e.case]
    assert len(child_events) == 6
    assert {e.case for e in child_events} == {CHILD[:12]}
    assert all(e.case is None for e in m.events[:2])


def test_case_name_from_init_case_result(m):
    body = json.dumps({"case_root": "C:/cases/015-aaaaaaaaaaaa", "sample_present": True})
    _call(m, "init_case", "1", content=[{"type": "text", "text": body}])
    assert m.case_name == "015-aaaaaaaaaaaa"
    assert m.steps["init"].status == "running"


def test_child_init_case_does_not_set_case_name(m):
    body = json.dumps({"case_root": "C:/cases/016-bbbbbbbbbbbb"})
    _call(m, "init_case", "1", content=body, sha=CHILD)
    assert m.case_name is None


def test_subagent_events_are_attributed_to_subagent_type(m):
    m.feed(_assistant([ToolUseBlock("ag1", "Agent", {"subagent_type": "supervisor", "prompt": "go"})]))
    assert m.open_agents == {"ag1"}
    _call(m, "triage", "2", parent="ag1")
    m.feed(_user_results([ToolResultBlock("ag1", [{"type": "text", "text": "done"}])]))
    assert m.open_agents == set()
    by_id = {e.tool_use_id: e.agent for e in m.events if e.kind == "tool"}
    assert by_id == {"ag1": "main", "2": "supervisor"}
    assert [e.agent for e in m.events if e.kind == "result"] == ["supervisor", "main"]


def test_task_tool_name_is_also_a_subagent(m):
    m.feed(_assistant([ToolUseBlock("t1", "Task", {"subagent_type": "decompiler"})]))
    _call(m, "ghidra_function", "2", parent="t1")
    assert m.events[-1].agent == "decompiler"


def test_unknown_parent_is_attributed_unknown(m):
    m.feed(_assistant([TextBlock("hi")], parent="nope"))
    assert m.events[0].agent == "unknown"


def test_text_event_is_one_line_with_full_detail(m):
    m.feed(_assistant([TextBlock("line one\n  line two"), ThinkingBlock("x", "sig")]))
    assert len(m.events) == 1
    e = m.events[0]
    assert (e.kind, e.text, e.detail) == ("text", "line one line two", "line one\n  line two")


def _state_with(**over):
    s = AnalysisState().model_dump()
    s.update(over)
    return s


def test_findings_from_update_state_result(m):
    s = AnalysisState.model_validate({
        "verdict": {"label": "MALICIOUS", "confidence": "high", "anchors": ["a1", "a2"]},
        "critical_alerts": ["alert"],
        "indicators": {"extracted_strings": {
            "urls": ["http://x", "http://y"], "ips": ["1.2.3.4", "http://x"],
            "domains": ["evil.top"], "registry_paths": ["HKLM\\Run"],
        }},
        "hypotheses": [{"title": "H1", "status": "open"}, {"title": "H2", "status": "confirmed"},
                       {"title": "H3", "status": "refuted"}, {"title": "H4"}],
    }).model_dump()
    _call(m, "update_state", "1", content=[{"type": "text", "text": json.dumps(s)}])
    f = m.findings()
    assert (f.label, f.confidence, f.anchors) == ("MALICIOUS", "high", ["a1", "a2"])
    assert f.alerts == ["alert"]
    assert f.iocs == ["http://x", "http://y", "1.2.3.4", "evil.top", "HKLM\\Run"]
    assert f.open_hypotheses == ["H1", "H4"]


def test_read_state_replaces_state(m):
    s = _state_with(critical_alerts=["from read"])
    _call(m, "read_state", "1", content=json.dumps(s))
    assert m.state == s


def test_child_state_does_not_replace_root_state(m):
    _call(m, "read_state", "1", content=json.dumps(_state_with(critical_alerts=["x"])), sha=CHILD)
    assert m.state == {}


def test_findings_default_when_no_state(m):
    f = m.findings()
    assert (f.label, f.alerts, f.iocs, f.open_hypotheses) == ("", [], [], [])


@pytest.mark.parametrize("kw", [{"is_error": True}, {"content": "{broken"}, {"content": "[1, 2]"}])
def test_failed_or_malformed_state_result_changes_nothing(m, kw):
    good = _state_with(critical_alerts=["keep"])
    _call(m, "update_state", "1", content=json.dumps(good))
    body = json.dumps(_state_with(critical_alerts=["bad"]))
    _call(m, "update_state", "2", **{"content": body, **kw})
    assert m.state == good
    assert m.findings().alerts == ["keep"]
    assert len(m.events) == 4


def test_tool_error_is_red_and_run_continues(m):
    _call(m, "extract_strings", "1", content="PreToolUse:Bash hook error: nope", is_error=True)
    assert m.events[-1].is_error is True
    assert m.status == "running"
    assert all(s.status != "failed" for s in m.steps.values())


def test_huge_result_is_capped(m):
    _call(m, "extract_strings", "1", content="x\n" * 250_000)
    e = m.events[-1]
    assert len(e.detail) <= PREVIEW_CHARS
    assert len(e.text) <= LINE_CHARS
    assert "\n" not in e.text
    assert e.text.startswith("→ ")


def test_long_tool_args_are_capped_in_text_and_detail(m):
    _call(m, "yara_test", "1", rule_text="r" * 5000)
    e = next(e for e in m.events if e.kind == "tool")
    assert len(e.text) <= LINE_CHARS
    assert e.text.startswith("yara_test ")
    assert len(e.detail) == PREVIEW_CHARS and e.detail.startswith('{\n  "sha256"')


def test_result_error_message_fails_run(m):
    m.feed(_assistant([ToolUseBlock("1", MCP + "triage", {"sha256": ROOT})]))
    m.feed(_result(is_error=True, result="boom", errors=["e1"]))
    assert m.status == "error"
    assert "boom" in m.error and "e1" in m.error
    assert m.steps["triage"].status == "failed"
    assert m.steps["init"].status == "done"


def test_result_with_open_agent_stays_running(m):
    m.feed(_assistant([ToolUseBlock("ag", "Agent", {"subagent_type": "s"})]))
    m.feed(_result())
    assert m.status == "running"
    m.feed(_user_results([ToolResultBlock("ag", "done")]))
    m.feed(_result())
    assert m.status == "idle"


def test_successful_write_report_then_result_completes_all_reached_steps(m):
    _call(m, "triage", "1")
    _call(m, "write_report", "2")
    assert m.steps["report"].status == "running"
    m.feed(_result())
    assert m.status == "idle"
    assert {s.status for s in m.steps.values()} == {"done"}


def test_failed_write_report_does_not_complete(m):
    _call(m, "write_report", "1", content="lint failed", is_error=True)
    m.feed(_result())
    assert m.steps["report"].status == "running"


def test_no_write_report_leaves_steps_running(m):
    _call(m, "triage", "1")
    m.feed(_result())
    assert m.steps["triage"].status == "running"


def test_step_summary_is_first_line_of_last_result_cut_to_40(m):
    _call(m, "triage", "1", content="y" * 100 + "\nsecond")
    assert m.steps["triage"].summary == "y" * 40


def test_events_for_filters_by_phase(m):
    _call(m, "triage", "1")
    _call(m, "rank_signals_tool", "2")
    _call(m, "yara_test", "3")
    _call(m, "write_report", "4")
    assert len(m.events_for(None)) == len(m.events) == 8
    assert {e.phase for e in m.events_for("report")} == {"report"}
    assert len(m.events_for("report")) == 2
    assert len(m.events_for("verdict")) == 2
    assert len(m.events_for("triage")) == 4


def test_malformed_tool_result_json_is_kept_as_text(m):
    _call(m, "read_state", "1", content="not json at all")
    assert m.state == {}
    assert m.events[-1].kind == "result"
    assert m.events[-1].detail == "not json at all"


@pytest.mark.parametrize("msg", [
    SystemMessage(subtype="init", data={}),
    SystemMessage(subtype="hook_started", data={}),
    SystemMessage(subtype="task_progress", data={}),
    object(),
])
def test_ignored_messages_create_no_events(m, msg):
    m.feed(msg)
    assert m.events == [] and m.status == "starting"


def test_fail_stopped_and_waiting(m):
    m.feed(_assistant([TextBlock("hi")]))
    m.mark_waiting(True)
    assert m.status == "waiting"
    m.mark_waiting(False)
    assert m.status == "running"
    m.mark_stopped()
    assert m.status == "stopped"
    m.fail("x")
    assert (m.status, m.error) == ("error", "x")


def _start(m):
    m.feed(_assistant([ToolUseBlock("1", MCP + "triage", {"sha256": ROOT})]))


@pytest.mark.parametrize("stop", ["stopped", "error"])
def test_resume_after_stop_or_error_runs_again_and_finishes_idle(m, stop):
    _start(m)
    m.mark_stopped() if stop == "stopped" else m.fail("boom")
    m.feed(_assistant([TextBlock("stray")]))
    assert m.status == stop
    m.resume()
    assert (m.status, m.error) == ("running", "")
    assert m.steps["triage"].status == "running"
    m.feed(_assistant([TextBlock("follow-up")]))
    m.feed(_result())
    assert m.status == "idle"


def test_resume_clears_stale_open_agent_and_active_tool(m):
    m.feed(_assistant([ToolUseBlock("ag", "Agent", {"subagent_type": "s"})]))
    m.mark_stopped()
    m.resume()
    assert m.open_agents == set() and m.active_tool == ""
    m.feed(_result())
    assert m.status == "idle"


def test_resume_revives_only_the_current_phase_step(m):
    _start(m)
    m.fail("boom")
    _call(m, "extract_strings", "2")
    m.resume()
    assert m.steps["triage"].status == "failed"
    assert m.steps["indicators"].status == "running"


def test_run_end_does_not_turn_failed_step_into_done(m):
    _call(m, "triage", "1")
    _call(m, "write_report", "2")
    m.steps["triage"].status = "failed"
    m.feed(_result())
    assert m.steps["triage"].status == "failed"
    assert m.steps["report"].status == "done"


def test_summary_only_from_successful_phase_tool_results(m):
    _call(m, "triage", "1", content="packed: no")
    _call(m, "update_state", "2", content='{"x": 1}')
    _call(m, "triage", "3", content="denied", is_error=True)
    m.feed(_assistant([ToolUseBlock("ag", "Agent", {"subagent_type": "s"})]))
    m.feed(_user_results([ToolResultBlock("ag", "agent output")]))
    assert m.steps["triage"].summary == "packed: no"


@pytest.mark.parametrize("reason", ["aborted_streaming", "aborted_tools"])
def test_aborted_result_is_stopped_not_error_and_resumable(m, reason):
    _start(m)
    m.feed(_result(is_error=True, subtype="error_during_execution", terminal_reason=reason,
                   errors=["[ede_diagnostic] x"]))
    assert (m.status, m.error) == ("stopped", "")
    assert m.steps["triage"].status == "running"
    m.resume()
    m.feed(_assistant([TextBlock("again")]))
    m.feed(_result())
    assert m.status == "idle"


@pytest.mark.parametrize("tool,verb", [("update_state", "saved"), ("read_state", "read")])
def test_state_tool_result_line_is_a_summary_with_full_detail(m, tool, verb):
    s = _state_with(critical_alerts=["a1", "a2"],
                    indicators={"extracted_strings": {"urls": ["http://x"], "ips": ["1.2.3.4"],
                                                      "domains": ["d.top"]}},
                    hypotheses=[{"title": "H1", "status": "open"}, {"title": "H2", "status": "open"},
                                {"title": "H3", "status": "refuted"}])
    body = json.dumps(s)
    _call(m, tool, "1", content=body)
    assert m.events[-1].text == f"→ state {verb}: 2 alerts, 3 IOCs, 2 open hypotheses"
    assert m.events[-1].detail == body


def test_unparseable_state_result_keeps_trimmed_text(m):
    _call(m, "update_state", "1", content="validation failed: bad field")
    assert m.events[-1].text == "→ validation failed: bad field"


def test_init_summary_is_case_name_not_raw_json(m):
    body = json.dumps({"case_root": "C:/cases/015-a5ce7c4d7571", "sample_present": True})
    _call(m, "init_case", "1", content=body)
    assert m.steps["init"].summary == "015-a5ce7c4d7571"


SUPERVISOR_ORDER = [
    ("init_case", "init"), ("triage", "triage"), ("extract_strings", "indicators"),
    ("pe_info", "indicators"), ("capa_yara_scan", "indicators"), ("rank_signals_tool", "indicators"),
    ("ghidra_decompile", "decompile"), ("ghidra_function", "decompile"),
    ("decode_blob", "payloads"), ("extract_child", "payloads"), ("update_state", "payloads"),
    ("yara_test", "verdict"), ("write_report", "report"), ("pull_report", "report"),
]


def test_supervisor_order_fills_every_phase_in_order(m):
    started = []
    for i, (tool, _) in enumerate(SUPERVISOR_ORDER):
        _call(m, tool, str(i))
        started += [p for p in PHASES if m.steps[p].status == "running" and p not in started]
    assert [e.phase for e in m.events if e.kind == "tool"] == [p for _, p in SUPERVISOR_ORDER]
    assert started == list(PHASES)
    assert "rank" not in m.steps
    m.feed(_result())
    assert {s.status for s in m.steps.values()} == {"done"}


@pytest.mark.parametrize("tool", ["decode_blob", "find_blob_candidates", "extract_child",
                                  "upx_unpack"])
def test_payload_tool_before_decompile_stays_in_current_phase(m, tool):
    _call(m, "extract_strings", "1")
    _call(m, tool, "2")
    assert m.events[-1].phase == "indicators"
    assert m.steps["payloads"].status == "pending"
    assert m.steps["indicators"].status == "running"


def _pretty(obj) -> str:
    return pydantic_core.to_json(obj, indent=2).decode()


@pytest.mark.parametrize("tool,result,summary", [
    ("init_case", {"case_root": "C:/cases/015-aaaaaaaaaaaa", "sample_path": "x",
                   "sample_present": True, "state_json": "y"}, "015-aaaaaaaaaaaa"),
    ("triage", {"sample_metadata": {"hashes": {}}, "triage_results": {
        "routing": "native", "compiler": "MSVC", "is_packed": True}}, "native · MSVC · packed"),
    ("extract_strings", {"indicators": {"extracted_strings": {
        "urls": ["http://x"], "ips": ["1.2.3.4"], "deobfuscated_only": ["http://x"]}},
        "critical_alerts": []}, "2 IOCs"),
    ("pe_info", {"sample_metadata": {}, "indicators": {
        "suspicious_apis": ["a", "b"], "anomalous_sections": [{"name": ".x"}]}},
     "2 suspicious APIs, 1 odd sections"),
    ("pe_info", {"not_applicable": "pe_info does not apply"}, "not applicable"),
    ("capa_yara_scan", {"indicators": {"capa_capabilities": ["c"], "yara_matches": []}},
     "1 capabilities, 0 yara matches"),
    ("ghidra_decompile", {"code_analysis": {"key_functions": [{}, {}, {}]}, "export_ok": True,
                          "critical_alerts": []}, "3 key functions"),
    ("decode_blob", {"ok": True, "error": None, "data": {
        "sha256": "c" * 64, "length": 4096, "entropy": 7.912, "starts_with_mz": True}},
     "4096 bytes, entropy 7.91, MZ"),
    ("decode_blob", {"ok": True, "error": None, "data": {"batch": True, "results": [{}, {}]}},
     "2 ranges decoded"),
    ("decode_blob", {"ok": False, "error": "bad range", "data": None}, "error: bad range"),
    ("find_blob_candidates", {"ok": True, "error": None, "data": {"candidates": [{}]},
                              "warnings": []}, "1 candidates"),
    ("yara_test", {"ok": True, "error": None, "data": {"matched": True}, "warnings": ["w"]},
     "matched, 1 warnings"),
    ("extract_child", {"ok": True, "error": None, "child": {
        "sha256": "d" * 64, "case": "016-dddddddddddd", "format": "pe", "size": 512}},
     "child 016-dddddddddddd pe 512 bytes"),
    ("upx_unpack", {"ok": False, "error": "upx -d exited 1", "child": None},
     "error: upx -d exited 1"),
    ("write_report", {"report_path": "C:/cases/x/REPORT.md", "state": {}}, "report written"),
    ("pull_report", {"host_dir": "cases/x", "pulled": ["a.json", "b.md"], "warnings": ["w"]},
     "pulled 2 files, 1 warnings"),
    ("dotnet_decompile", {"code_analysis": {}, "indicators": {}}, "keys: code_analysis, indicators"),
])
def test_pretty_json_result_gets_a_tool_summary(m, tool, result, summary):
    _call(m, tool, "1", content=[{"type": "text", "text": _pretty(result)}])
    assert m.events[-1].text == f"→ {summary}"[:LINE_CHARS]
    assert m.steps[m.events[-1].phase].summary == summary[:SUMMARY_CHARS]


def test_unparseable_multiline_result_summary_is_not_a_lone_brace(m):
    _call(m, "triage", "1", content="{\n  \"partial\": ")
    assert m.steps["triage"].summary == '{ "partial":'
    assert m.events[-1].text == '→ { "partial":'


@pytest.mark.parametrize("tool,content", [
    ("update_state", json.dumps(_state_with(critical_alerts=["late"]))),
    ("write_report", "{}"),
])
def test_steering_mid_run_keeps_in_flight_calls(m, tool, content):
    _call(m, "triage", "0")
    m.feed(_assistant([ToolUseBlock("1", MCP + tool, {"sha256": ROOT})]))
    m.steer("also check the overlay")
    assert m.status == "running" and m.active_tool == tool
    m.feed(_user_results([ToolResultBlock("1", content)]))
    assert m.events[-1].phase == m.events[-3].phase
    m.feed(_result())
    if tool == "update_state":
        assert m.findings().alerts == ["late"]
    else:
        assert m.steps["report"].status == "done"


def test_steer_while_waiting_keeps_waiting(m):
    _start(m)
    m.mark_waiting(True)
    m.steer("hold on")
    assert m.status == "waiting"


def test_steer_adds_a_you_event(m):
    _start(m)
    m.steer("look at\nthe overlay")
    e = m.events[-1]
    assert (e.agent, e.kind, e.phase, e.text, e.detail) == (
        "you", "text", "triage", "look at the overlay", "look at\nthe overlay")


EVIL = ["x\x1b]0;PWNED\x1b\\y", "\x1b]52;c;ZXZpbA==\x07", "a\x9b31mb\x00c"]


def _no_controls(text: str) -> bool:
    return not any((ord(c) < 32 and c not in "\n\t") or 0x7f <= ord(c) <= 0x9f for c in text)


@pytest.mark.parametrize("evil", EVIL)
def test_control_characters_never_reach_events_steps_or_findings(m, evil):
    m.feed(_assistant([ToolUseBlock("ag", "Agent", {"subagent_type": evil})]))
    _call(m, "triage", "1", content=evil, parent="ag", note=evil)
    _call(m, "extract_strings", "2", content=json.dumps({"error": evil}), sha=evil)
    m.feed(_assistant([TextBlock(evil)]))
    state = _state_with(critical_alerts=[evil], verdict={"label": evil, "confidence": evil,
                                                          "anchors": [evil]},
                        hypotheses=[{"title": evil, "status": "open"}],
                        indicators={"extracted_strings": {"urls": [evil]}})
    _call(m, "update_state", "3", content=json.dumps(state))
    m.steer(evil)
    m.fail(evil)
    f = m.findings()
    texts = [m.error, *m.children, *[s.summary for s in m.steps.values()],
             f.label, f.confidence, *f.anchors, *f.alerts, *f.iocs, *f.open_hypotheses,
             *[x for e in m.events for x in (e.text, e.detail, e.agent, e.case or "")]]
    assert all(_no_controls(t) for t in texts)


@pytest.mark.parametrize("char", ["\u202e", "\u2066", "\u2069", "\u200b", "\u200f", "\ufeff", "\u2028"])
def test_clean_strips_characters_that_reorder_or_hide_text(char):
    assert clean(f"rm{char}fdp.txt") == "rmfdp.txt"


def test_clean_keeps_ordinary_unicode():
    assert clean("café 中文 → ✓") == "café 中文 → ✓"
