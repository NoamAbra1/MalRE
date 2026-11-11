"""Tests for core/runner/tools/ghidra.py.

Uses the shared fixtures (cfg, case, sample_path, FakeTransport) from conftest.py.
The Ghidra post-script (vmtools/GhidraExport.java) is VM-only and is not tested here.
"""

import pytest

from core.runner.tools import ghidra as gh
from core.runner.validate import assert_safe_command, UnsafeCommandError
from tests.conftest import FakeTransport, SAMPLE


# --- build_argv ---

def test_build_argv_passes_guardrail(cfg, sample_path):
    argv = gh.build_argv(
        cfg,
        sample_path,
        project_dir="C:/cases/001-aaaaaaaaaaaa/ghidra_proj",
        project_name="proj",
        script_dir="C:/agent-helpers",
        out_dir="C:/cases/001-aaaaaaaaaaaa/decompilation",
        api_list_path="C:/cases/001-aaaaaaaaaaaa/hi_sev_apis.txt",
    )
    assert_safe_command("ghidra", argv, sample_path)


def test_build_argv_structure(cfg, sample_path):
    project_dir = "C:/cases/001-aaaaaaaaaaaa/ghidra_proj"
    project_name = "proj"
    script_dir = "C:/agent-helpers"
    out_dir = "C:/cases/001-aaaaaaaaaaaa/decompilation"

    argv = gh.build_argv(
        cfg,
        sample_path,
        project_dir=project_dir,
        project_name=project_name,
        script_dir=script_dir,
        out_dir=out_dir,
        api_list_path="C:/cases/001-aaaaaaaaaaaa/hi_sev_apis.txt",
    )

    assert argv[0] == cfg.paths.tools["ghidra"]
    assert argv[1] == project_dir
    assert argv[2] == project_name
    assert "-import" in argv
    import_idx = argv.index("-import")
    assert argv[import_idx + 1] == sample_path
    assert "-scriptPath" in argv
    assert "-postScript" in argv
    # Ghidra 12 dropped the embedded Jython, so a .py post-script cannot load at all
    # ("Ghidra was not started with PyGhidra"). Java GhidraScripts are compiled on the
    # fly and need no interpreter, so the post-script must be the .java one.
    assert "GhidraExport.java" in argv
    assert not any(a.endswith(".py") for a in argv)
    assert out_dir in argv
    # Phase B queries this project with -process -noanalysis, so it must survive
    # the run. Deleting it would force a full re-import and re-analysis per query.
    assert "-deleteProject" not in argv
    assert argv[-2] == out_dir
    assert argv[-1] == "C:/cases/001-aaaaaaaaaaaa/hi_sev_apis.txt"


def test_build_argv_still_references_the_sample_as_data(cfg, sample_path):
    argv = gh.build_argv(
        cfg,
        sample_path,
        project_dir="C:/cases/001-aaaaaaaaaaaa/ghidra_proj",
        project_name="proj",
        script_dir="C:/agent-helpers",
        out_dir="C:/cases/001-aaaaaaaaaaaa/decompilation",
        api_list_path="C:/cases/001-aaaaaaaaaaaa/hi_sev_apis.txt",
    )
    # Phase A keeps the -import form, so the existing guardrail applies unchanged.
    assert_safe_command("ghidra", argv, sample_path)
    assert argv[argv.index("-import") + 1] == sample_path


@pytest.mark.parametrize("fmt", ["pe", "sc32"])
def test_build_argv_overwrites_the_retained_program_on_reimport(cfg, sample_path, fmt):
    # Without -overwrite a second ghidra_decompile on the same case fails with
    # "Found conflicting program file in project" (case 005, 2026-10-15).
    argv = gh.build_argv(
        cfg,
        sample_path,
        project_dir="C:/cases/001-aaaaaaaaaaaa/ghidra_proj",
        project_name="proj",
        script_dir="C:/agent-helpers",
        out_dir="C:/cases/001-aaaaaaaaaaaa/decompilation",
        api_list_path="C:/cases/001-aaaaaaaaaaaa/hi_sev_apis.txt",
        sample_format=fmt,
    )
    i = argv.index("-import")
    assert argv[i + 1:i + 3] == [sample_path, "-overwrite"]
    assert_safe_command("ghidra", argv, sample_path)


# --- Negative guardrail boundary ---

def test_sample_as_argv0_raises(sample_path):
    """Placing the sample as argv[0] must be rejected by the guardrail."""
    bad_argv = [
        sample_path,           # sample as the executable — must be refused
        "C:/cases/001-aaaaaaaaaaaa/ghidra_proj",
        "proj",
        "-import",
        sample_path,
    ]
    with pytest.raises(UnsafeCommandError):
        assert_safe_command("ghidra", bad_argv, sample_path)


# --- parse ---

def test_parse_empty_stdout_returns_empty_defaults():
    patch = gh.parse("")
    ca = patch["code_analysis"]
    assert "entry_point_analysis" in ca
    assert ca["key_functions"] == []


def test_parse_does_not_fabricate_functions():
    stdout = "INFO analyzeHeadless starting\nINFO Analysis complete\n"
    patch = gh.parse(stdout)
    assert patch["code_analysis"]["key_functions"] == []


def test_parse_extracts_decompiling_names():
    stdout = (
        "INFO Decompiling FUN_00401000\n"
        "INFO Decompiling WinMain\n"
        "INFO Decompiling FUN_00401000\n"  # duplicate — must be deduplicated
    )
    patch = gh.parse(stdout)
    funcs = patch["code_analysis"]["key_functions"]
    assert "FUN_00401000" in funcs
    assert "WinMain" in funcs
    # deduplication: FUN_00401000 appears once despite two log lines
    assert funcs.count("FUN_00401000") == 1


def test_parse_picks_up_function_count():
    stdout = "INFO 42 functions analyzed\n"
    patch = gh.parse(stdout)
    assert "42" in patch["code_analysis"]["entry_point_analysis"]


def test_parse_notes_errors():
    stdout = "ERROR Failed to decompile FUN_deadbeef\n"
    patch = gh.parse(stdout)
    assert "error" in patch["code_analysis"]["entry_point_analysis"].lower()


# --- gap 1: a skipped function must never be silent ----------------------- #

_SKIPPED_STDOUT = (
    "GhidraExport: 2326 functions found in sample\n"
    "GhidraExport: retrying 2 function(s) at 300s\n"
    "GhidraExport: SKIPPED main.pdbxgnfcwzkvgendyiq @ 004a1f20 "
    "(exceeded 300s in both passes)\n"
    "GhidraExport: SKIPPED runtime.gcDrain @ 0041b0c0 (exceeded 300s in both passes)\n"
    "GhidraExport: done - 2324 function(s) decompiled to C:/cases/x/decompilation\n"
)


def test_parse_surfaces_skipped_functions():
    patch = gh.parse(_SKIPPED_STDOUT)
    assert patch["code_analysis"]["skipped_functions"] == [
        "main.pdbxgnfcwzkvgendyiq @ 004a1f20",
        "runtime.gcDrain @ 0041b0c0",
    ]


def test_parse_raises_a_critical_alert_for_skipped_functions():
    # Live failure this closes: the one skipped function was the only place the
    # sample resolved Windows APIs, and the truncated call graph produced a
    # confident "no C2" conclusion. Silence here is what made that wrong answer
    # look trustworthy.
    alerts = gh.parse(_SKIPPED_STDOUT)["critical_alerts"]
    assert len(alerts) == 1
    assert "main.pdbxgnfcwzkvgendyiq" in alerts[0]
    assert "incomplete" in alerts[0].lower()


def test_parse_reports_no_skipped_functions_when_there_are_none():
    patch = gh.parse("GhidraExport: done - 10 function(s) decompiled to C:/out\n")
    assert patch["code_analysis"]["skipped_functions"] == []
    assert patch["critical_alerts"] == []


def test_skipped_functions_are_not_counted_as_key_functions():
    patch = gh.parse(_SKIPPED_STDOUT)
    assert patch["code_analysis"]["key_functions"] == []


# --- run ---

def test_run_returns_patch_and_decompilation_dir(cfg, case, sample_path):
    stdout = "INFO Decompiling main\nINFO 1 functions analyzed\n"
    transport = FakeTransport({"analyzeHeadless": stdout})

    patch = gh.run(cfg, transport, case, sample_path)

    assert "code_analysis" in patch
    assert patch["decompilation_dir"] == case.decompilation


def test_run_writes_raw_log(cfg, case, sample_path):
    stdout = "INFO analyzeHeadless output\n"
    transport = FakeTransport({"analyzeHeadless": stdout})

    gh.run(cfg, transport, case, sample_path)

    log_path = f"{case.tool_logs}/ghidra_raw.txt"
    assert log_path in transport.written
    assert transport.written[log_path] == stdout


def test_run_argv_references_sample(cfg, case, sample_path):
    transport = FakeTransport({"analyzeHeadless": "INFO  REPORT: Analysis succeeded for file"})
    gh.run(cfg, transport, case, sample_path)

    assert transport.ran, "transport.run was not called"
    argv = transport.ran[0]
    assert sample_path in argv


# --- gap 2: analyzeHeadless exits 0 even when the post-script throws ------- #

_DONE = "GhidraExport: done - 12 function(s) decompiled to C:/out\n"


def _ghidra_transport(stdout, produced, case):
    return FakeTransport({"analyzeHeadless": stdout}, listing={case.decompilation: produced})


def test_run_reports_success_only_when_output_actually_landed(cfg, case, sample_path):
    transport = _ghidra_transport(_DONE, ["functions.json", "coverage.json"], case)
    patch = gh.run(cfg, transport, case, sample_path)

    assert patch["export_ok"] is True


# Both live failures reported success with an empty decompilation/ because
# analyzeHeadless exited 0 regardless: the PyGhidra load error (post-script never
# ran at all) and the 380-char-filename crash (loop died at 2245 of 2326, so the
# "done" line was never printed).
SILENT_FAILURES = {
    "post-script never ran": (
        "INFO  ANALYZING all memory and code\nINFO  Analysis succeeded\n", []
    ),
    "post-script threw mid-loop": (
        "GhidraExport: 2326 functions found in sample\n"
        "java.io.FileNotFoundException: name too long\n",
        ["decompiled.c"],
    ),
    "done line but nothing written": (_DONE, []),
}


@pytest.mark.parametrize(
    "stdout,produced", SILENT_FAILURES.values(), ids=SILENT_FAILURES
)
def test_run_flags_a_silent_post_script_failure(cfg, case, sample_path, stdout, produced):
    transport = _ghidra_transport(stdout, produced, case)
    patch = gh.run(cfg, transport, case, sample_path)

    assert patch["export_ok"] is False
    assert patch["critical_alerts"], "a silent failure must raise a critical alert"
    assert "decompilation" in " ".join(patch["critical_alerts"]).lower()


def test_run_does_not_trust_the_tool_returncode(cfg, case, sample_path):
    """rc==0 is exactly what analyzeHeadless returns on the failure path."""
    transport = _ghidra_transport("INFO  Analysis succeeded\n", [], case)
    assert transport.run(["analyzeHeadless"]).returncode == 0

    assert gh.run(cfg, transport, case, sample_path)["export_ok"] is False


def test_run_creates_the_project_dir_before_launching(cfg, case, sample_path):
    # analyzeHeadless does NOT create its project directory: it aborts with
    # "Directory not found: <project_dir>". Observed live - the whole Ghidra step
    # failed on every run because nothing created <case.root>/ghidra_proj.
    class _RecordingTransport(FakeTransport):
        def __init__(self):
            super().__init__({"analyzeHeadless": "INFO  REPORT: Analysis succeeded for file"})
            self.calls: list[str] = []

        def makedirs(self, path):
            self.calls.append(f"makedirs:{path}")

        def run(self, argv, *, timeout=None):
            self.calls.append("run")
            return super().run(argv, timeout=timeout)

    transport = _RecordingTransport()
    gh.run(cfg, transport, case, sample_path)

    project_dir = f"{case.root}/ghidra_proj"
    assert f"makedirs:{project_dir}" in transport.calls
    # and it must happen BEFORE the tool is launched, not after
    assert transport.calls.index(f"makedirs:{project_dir}") < transport.calls.index("run")


@pytest.mark.parametrize("fmt,lang", [("sc32", "x86:LE:32:default"), ("sc64", "x86:LE:64:default")])
def test_shellcode_is_imported_raw_with_an_entry_pre_script(cfg, case, fmt, lang):
    from core.runner.tools import ghidra as g
    from core.runner.validate import assert_safe_command

    argv = g.build_argv(cfg, case.sample_path, project_dir=f"{case.root}/ghidra_proj",
                        project_name="proj", script_dir="C:/agent-helpers",
                        out_dir=case.decompilation, api_list_path=f"{case.root}/hi_sev_apis.txt",
                        sample_format=fmt, entry=0x10)

    assert argv[argv.index("-loader") + 1] == "BinaryLoader"
    assert argv[argv.index("-processor") + 1] == lang
    assert argv[argv.index("-preScript") + 1:argv.index("-preScript") + 3] == ["RawEntry.java", "0x10"]
    assert argv.index("-preScript") < argv.index("-postScript")
    assert_safe_command("ghidra", argv, case.sample_path)


def test_run_alerts_when_the_entry_pre_script_never_reported(cfg, case):
    from core.runner.tools import ghidra as g

    t = FakeTransport({"analyzeHeadless": "GhidraExport: done - 1 function(s)\n"})
    t.listing[case.decompilation] = ["functions.json"]

    patch = g.run(cfg, t, case, case.sample_path, sample_format="sc64", entry=0)

    assert any("RawEntry" in a for a in patch["critical_alerts"])
