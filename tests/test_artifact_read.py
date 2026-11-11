"""read_artifact / grep_artifacts: the case's text artifacts, readable mid-engagement.

They may see exactly what pull_report could pull and nothing more: never sample/,
ghidra_proj/ or _incoming/, never a non-text extension, never a path outside the
case root.
"""

import pytest

from core.runner import mcp_server
from core.runner.casedir import CaseManager
from core.runner.transport import LocalTransport

HASH = "b" * 64
FUNCS = "[\n" + ",\n".join(f'{{"n": {i}}}' for i in range(10)) + "\n]"


@pytest.fixture
def case(tmp_path):
    t = LocalTransport()
    mgr = CaseManager(t, str(tmp_path))
    c = mgr.resolve_or_create(HASH)
    t.write_text(f"{c.decompilation}/functions.json", FUNCS)
    t.write_text(f"{c.tool_logs}/strings_raw.txt", "alpha\nhttp://evil.example/a\nbeta\n")
    t.write_text(f"{c.root}/sample/notes.txt", "alpha in the sample dir")
    t.write_text(c.sample_path, "MZ binary")
    return t, mgr, c


def test_read_returns_the_requested_window(case):
    t, mgr, _ = case

    out = mcp_server.op_read_artifact(t, mgr, HASH, "decompilation/functions.json", 2, 3)

    assert out["ok"] is True
    assert out["lines"] == FUNCS.splitlines()[2:5]
    assert out["total_lines"] == 12
    assert out["truncated"] is True


def test_a_backslash_path_is_the_same_path(case):
    t, mgr, _ = case
    out = mcp_server.op_read_artifact(t, mgr, HASH, "decompilation\\functions.json")
    assert out["ok"] is True and out["path"] == "decompilation/functions.json"


def test_a_dotdot_that_stays_inside_the_case_is_resolved(case):
    t, mgr, _ = case
    out = mcp_server.op_read_artifact(t, mgr, HASH, "tool-logs/../decompilation/functions.json")
    assert out["ok"] is True and out["path"] == "decompilation/functions.json"


REFUSED = {
    "parent dir": "../x.txt",
    "absolute posix": "/etc/passwd.txt",
    "absolute drive": "C:/cases/x.txt",
    "escaping dotdot": "decompilation/../../x.txt",
    "backslash escape": "decompilation\\..\\..\\x.txt",
    "the sample": f"sample/{HASH}.bin",
    "sample dir text": "sample/notes.txt",
    "sample dir upper case": "SAMPLE/notes.txt",
    "ghidra project": "ghidra_proj/proj.rep/notes.txt",
    "staging": "_incoming/log.txt",
    "non-text": "tool-logs/dump.exe",
    "ntfs stream": "tool-logs/strings_raw.txt:hidden",
    "empty": "",
    "blank": "   ",
    "not a string": 5,
    "none": None,
    "trailing dot on sample": "sample./x.txt",
    "trailing space on ghidra": "ghidra_proj /x.txt",
    "8.3 ghidra": "GHIDRA~1/x.txt",
    "8.3 incoming": "_INCOM~1/x.txt",
    "trailing dot on any segment": "tool-logs./a.txt",
    "nested staging": "decompilation/_incoming/a.txt",
    "nested ghidra project": "tool-logs/ghidra_proj/a.log",
}


@pytest.mark.parametrize("path", REFUSED.values(), ids=REFUSED)
def test_a_path_outside_the_readable_set_is_refused(case, path):
    t, mgr, _ = case
    out = mcp_server.op_read_artifact(t, mgr, HASH, path)
    assert out["ok"] is False and out["error"] and "not found" not in out["error"]


def test_a_destructor_named_file_is_readable(case):
    t, mgr, c = case
    t.write_text(f"{c.decompilation}/decompiled/~CFoo_140001000.c", "void x();")
    out = mcp_server.op_read_artifact(t, mgr, HASH, "decompilation/decompiled/~CFoo_140001000.c")
    assert out["ok"] is True and out["lines"] == ["void x();"]


def test_a_missing_file_is_an_error_not_an_empty_read(case):
    t, mgr, _ = case
    out = mcp_server.op_read_artifact(t, mgr, HASH, "tool-logs/nope.txt")
    assert out["ok"] is False and "not found" in out["error"]


def test_an_oversize_artifact_is_refused_before_reading(case, monkeypatch):
    t, mgr, _ = case
    monkeypatch.setattr(mcp_server, "MAX_ARTIFACT_BYTES", 5)
    out = mcp_server.op_read_artifact(t, mgr, HASH, "decompilation/functions.json")
    assert out["ok"] is False and "bytes" in out["error"]


def test_max_lines_is_clamped(case):
    t, mgr, c = case
    t.write_text(f"{c.tool_logs}/big.txt", "\n".join(str(i) for i in range(2500)))
    out = mcp_server.op_read_artifact(t, mgr, HASH, "tool-logs/big.txt", 0, 5000)
    assert len(out["lines"]) == 2000 and out["truncated"] is True


@pytest.mark.parametrize("start", [-1, "a", True, None])
def test_a_bad_start_line_is_refused(case, start):
    t, mgr, _ = case
    out = mcp_server.op_read_artifact(t, mgr, HASH, "tool-logs/strings_raw.txt", start)
    assert out["ok"] is False


def test_grep_finds_a_fixed_string_with_its_location(case):
    t, mgr, _ = case
    out = mcp_server.op_grep_artifacts(t, mgr, HASH, "evil.example")
    assert out["ok"] is True
    assert out["hits"] == [{"path": "tool-logs/strings_raw.txt", "line": 2,
                            "text": "http://evil.example/a"}]


def test_grep_regex_is_opt_in(case):
    t, mgr, _ = case
    assert mcp_server.op_grep_artifacts(t, mgr, HASH, r"https?://\S+")["hits"] == []
    hits = mcp_server.op_grep_artifacts(t, mgr, HASH, r"https?://\S+", regex=True)["hits"]
    assert [h["line"] for h in hits] == [2]


def test_grep_refuses_a_bad_regex_and_an_empty_pattern(case):
    t, mgr, _ = case
    assert mcp_server.op_grep_artifacts(t, mgr, HASH, "(", regex=True)["ok"] is False
    assert mcp_server.op_grep_artifacts(t, mgr, HASH, "")["ok"] is False


def test_grep_glob_restricts_the_files(case):
    t, mgr, _ = case
    out = mcp_server.op_grep_artifacts(t, mgr, HASH, "n", glob="decompilation/*")
    assert out["hits"] and {h["path"] for h in out["hits"]} == {"decompilation/functions.json"}


def test_grep_never_searches_the_sample_dir(case):
    t, mgr, _ = case
    out = mcp_server.op_grep_artifacts(t, mgr, HASH, "alpha")
    assert {h["path"] for h in out["hits"]} == {"tool-logs/strings_raw.txt"}


def test_grep_stops_at_max_hits_and_says_so(case):
    t, mgr, _ = case
    out = mcp_server.op_grep_artifacts(t, mgr, HASH, '"n"', max_hits=3)
    assert len(out["hits"]) == 3 and out["truncated"] is True


def test_grep_lists_an_oversize_file_it_skipped(case, monkeypatch):
    t, mgr, _ = case
    monkeypatch.setattr(mcp_server, "MAX_ARTIFACT_BYTES", 30)
    out = mcp_server.op_grep_artifacts(t, mgr, HASH, "n")
    assert "decompilation/functions.json" in out["skipped_oversize"]


def test_grep_caps_line_length_before_matching(case):
    t, mgr, c = case
    t.write_text(f"{c.tool_logs}/long.txt", "a" * 4000 + "needle")
    assert mcp_server.op_grep_artifacts(t, mgr, HASH, "needle")["hits"] == []
    t.write_text(f"{c.tool_logs}/long.txt", "needle" + "a" * 4000)
    hit = mcp_server.op_grep_artifacts(t, mgr, HASH, "needle")["hits"][0]
    assert len(hit["text"]) == 300


@pytest.mark.parametrize("rel", ["ghidra_proj/a.txt", "_incoming/a.txt",
                                 "decompilation/_incoming/a.txt", "tool-logs/ghidra_proj/a.log"])
def test_grep_never_hits_excluded_dirs(case, rel):
    t, mgr, c = case
    t.write_text(f"{c.root}/{rel}", "zzneedle")
    assert mcp_server.op_grep_artifacts(t, mgr, HASH, "zzneedle")["hits"] == []
