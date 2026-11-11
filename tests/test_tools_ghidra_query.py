"""Contract tests for the Ghidra query wrappers.

GhidraQuery.java runs inside Ghidra's JVM and cannot be exercised here. What is
testable on the host is the argv it is launched with, the stdout contract, and
the refusal to report success without evidence.
"""

import json

import pytest

from core.runner.tools import ghidra_query as q
from core.runner.validate import assert_safe_command
from tests.conftest import FakeTransport, HASH


DONE = "GhidraQuery: done - xrefs wrote xrefs_main.bmtbwacsvhz_004e34e0.json\n"


def test_build_argv_passes_the_guardrail(cfg, case):
    argv = q.build_argv(cfg, case, HASH, "xrefs", "main.bmtbwacsvhz")
    assert_safe_command("ghidra", argv, case.sample_path)


def test_build_argv_uses_process_and_noanalysis(cfg, case):
    argv = q.build_argv(cfg, case, HASH, "xrefs", "main.bmtbwacsvhz")
    assert argv[argv.index("-process") + 1] == f"{HASH}.bin"
    assert "-noanalysis" in argv
    assert "-import" not in argv
    assert "-deleteProject" not in argv
    assert "GhidraQuery.java" in argv
    assert argv[argv.index("GhidraQuery.java") + 1] == "xrefs"


def test_parse_done_extracts_the_artifact_name():
    assert q.parse_done(DONE) == "xrefs_main.bmtbwacsvhz_004e34e0.json"


def test_parse_done_returns_none_without_the_marker():
    assert q.parse_done("GhidraQuery: ERROR - function not found: nope\n") is None


def test_run_xrefs_returns_the_parsed_artifact(cfg, case):
    payload = {"symbol": "main.bmtbwacsvhz", "entry": "004e34e0",
               "callers": [], "callees": [], "data_refs": []}
    t = FakeTransport({"analyzeHeadless": DONE})
    t.written[f"{case.root}/queries/xrefs_main.bmtbwacsvhz_004e34e0.json"] = json.dumps(payload)
    t.listing[f"{case.root}/ghidra_proj"] = ["proj.gpr"]

    out = q.run_xrefs(cfg, t, case, "main.bmtbwacsvhz")

    assert out["ok"] is True
    assert out["data"]["symbol"] == "main.bmtbwacsvhz"


def test_run_reports_failure_when_the_done_marker_is_absent(cfg, case):
    # analyzeHeadless exits 0 even when the post-script throws or fails to
    # compile, so the marker is the only positive evidence.
    t = FakeTransport({"analyzeHeadless": "GhidraQuery: ERROR - function not found: x\n"})
    t.listing[f"{case.root}/ghidra_proj"] = ["proj.gpr"]
    out = q.run_xrefs(cfg, t, case, "x")
    assert out["ok"] is False
    assert "not found" in out["error"]


def test_run_reports_failure_when_the_artifact_is_missing(cfg, case):
    # Marker present, file absent: a truncated write or a wrong path.
    t = FakeTransport({"analyzeHeadless": DONE})
    t.listing[f"{case.root}/ghidra_proj"] = ["proj.gpr"]
    out = q.run_xrefs(cfg, t, case, "main.bmtbwacsvhz")
    assert out["ok"] is False
    assert "artifact" in out["error"].lower()


def test_run_tells_the_agent_to_index_first_when_the_project_is_absent(cfg, case):
    # A snapshot revert wipes ghidra_proj. Returning an empty result here would
    # read as "no xrefs", which is exactly the lie this pipeline must not tell.
    t = FakeTransport({})
    out = q.run_xrefs(cfg, t, case, "main.bmtbwacsvhz")
    assert out["ok"] is False
    assert "ghidra_decompile" in out["error"]


def test_run_function_returns_the_c_text(cfg, case):
    done = "GhidraQuery: done - function wrote func_main.main_00456780.c\n"
    t = FakeTransport({"analyzeHeadless": done})
    t.written[f"{case.root}/queries/func_main.main_00456780.c"] = "void main(void){}"
    t.listing[f"{case.root}/ghidra_proj"] = ["proj.gpr"]

    out = q.run_function(cfg, t, case, "main.main")

    assert out["ok"] is True
    assert "void main" in out["data"]


SLICE_ARGS = {
    "negative index": -1,
    "non-integer": "one",
}


@pytest.mark.parametrize("bad", SLICE_ARGS.values(), ids=SLICE_ARGS)
def test_run_slice_rejects_a_bad_arg_index(cfg, case, bad):
    t = FakeTransport({})
    out = q.run_slice(cfg, t, case, "main.f", "004d8358", bad)
    assert out["ok"] is False


def _project_ready(case):
    t = FakeTransport({"analyzeHeadless": "GhidraQuery: ERROR - function not found\n"})
    t.listing[f"{case.root}/ghidra_proj"] = ["proj.gpr"]
    return t


QUERIES = {
    "function": lambda cfg, t, case, tok: q.run_function(cfg, t, case, tok),
    "xrefs": lambda cfg, t, case, tok: q.run_xrefs(cfg, t, case, tok),
    "slice function": lambda cfg, t, case, tok: q.run_slice(cfg, t, case, tok, "004d8358", 0),
    "slice callsite": lambda cfg, t, case, tok: q.run_slice(cfg, t, case, "main.f", tok, 0),
}

# analyzeHeadless reads any later token that starts with "-" as one of its own
# options, so a symbol like "-postScript" would load a second script.
BAD_TOKENS = {
    "option -postScript": "-postScript",
    "option -log": "-log",
    "option -scriptPath": "-scriptPath",
    "empty": "",
    "blank": "   ",
    "embedded space": "main -postScript",
    "newline": "main\n-postScript",
    "tab": "main\t-log",
    "not a string": 5,
    "none": None,
    # cmd splits an unquoted batch argument on = and ;, so these become new options
    "equals smuggles options": "x=-postScript=Evil.java=-deleteProject",
    "semicolon": "x;-log",
    "percent expansion": "%TEMP%",
    "caret escape": "a^b",
    "double quote": 'a"b',
}


@pytest.mark.parametrize("query", QUERIES.values(), ids=QUERIES)
@pytest.mark.parametrize("token", BAD_TOKENS.values(), ids=BAD_TOKENS)
def test_a_query_token_that_is_not_a_symbol_is_refused_before_running(cfg, case, query, token):
    t = _project_ready(case)
    out = query(cfg, t, case, token)
    assert out["ok"] is False
    assert t.ran == []


@pytest.mark.parametrize("token", ["operator<", "std::vector<int>::push_back", "a|b", "Foo::operator="])
def test_a_symbol_the_guardrail_refuses_is_an_error_not_a_crash(cfg, case, token):
    t = _project_ready(case)
    out = q.run_function(cfg, t, case, token)
    assert out["ok"] is False
    assert "address" in out["error"]


@pytest.mark.parametrize(
    "token",
    ["main.main", "FUN_00401000", "0x00401000", "004d8358", "Foo::bar",
     "github.com/x/y.Run", "@__security_check_cookie@4", "_WinMain@16", "main.(*T).m"],
)
def test_a_real_symbol_or_address_reaches_ghidra(cfg, case, token):
    t = _project_ready(case)
    q.run_function(cfg, t, case, token)
    assert t.ran and token in t.ran[0]


DISASM_DONE = "GhidraQuery: done - disasm wrote disasm_00401168_100.txt\n"


def test_run_disasm_returns_the_listing_text(cfg, case):
    t = FakeTransport({"analyzeHeadless": DISASM_DONE})
    t.written[f"{case.root}/queries/disasm_00401168_100.txt"] = "00401168  55  PUSH EBP"
    t.listing[f"{case.root}/ghidra_proj"] = ["proj.gpr"]

    out = q.run_disasm(cfg, t, case, 0x401168, 0x100)

    assert out["ok"] is True
    assert "PUSH EBP" in out["data"]
    argv = t.ran[0]
    assert argv[argv.index("GhidraQuery.java") + 1] == "disasm"
    assert argv[-2:] == ["0x401168", "0x100"]


def test_disasm_argv_passes_the_guardrail(cfg, case):
    argv = q.build_argv(cfg, case, HASH, "disasm", "0x401168", "0x100")
    assert_safe_command("ghidra", argv, case.sample_path)


def test_run_disasm_tells_the_agent_to_index_first_when_the_project_is_absent(cfg, case):
    out = q.run_disasm(cfg, FakeTransport({}), case, 0x401168, 0x100)
    assert out["ok"] is False
    assert "ghidra_decompile" in out["error"]


def test_run_disasm_passes_the_script_error_through(cfg, case):
    t = FakeTransport({"analyzeHeadless": "GhidraQuery: ERROR - 0x10 is not in a loaded block\n"})
    t.listing[f"{case.root}/ghidra_proj"] = ["proj.gpr"]
    out = q.run_disasm(cfg, t, case, 0x10, 0x10)
    assert out["ok"] is False
    assert "loaded block" in out["error"]


DISASM_BAD = {
    "negative va": (-1, 0x10),
    "bool va": (True, 0x10),
    "string va": ("0x401000", 0x10),
    "none va": (None, 0x10),
    "float va": (1.5, 0x10),
    "zero length": (0x401000, 0),
    "negative length": (0x401000, -1),
    "length over the cap": (0x401000, 0x1001),
    "bool length": (0x401000, True),
    "string length": (0x401000, "0x10"),
    "none length": (0x401000, None),
}


@pytest.mark.parametrize("va,length", DISASM_BAD.values(), ids=DISASM_BAD)
def test_run_disasm_refuses_a_bad_window_before_running(cfg, case, va, length):
    t = _project_ready(case)
    out = q.run_disasm(cfg, t, case, va, length)
    assert out["ok"] is False
    assert t.ran == []


def test_run_disasm_accepts_the_cap_exactly(cfg, case):
    t = _project_ready(case)
    q.run_disasm(cfg, t, case, 0x401000, 0x1000)
    assert t.ran
