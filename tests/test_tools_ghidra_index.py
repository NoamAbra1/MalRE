"""Host-side contract tests for the Ghidra indexing pass.

GhidraExport.java runs inside Ghidra's JVM and cannot be exercised here. What IS
testable on the host - and is what actually broke twice in production - is the
contract between its output and this wrapper. These fixtures ARE that contract.
"""

import pytest

from core.runner.tools import ghidra as gh
from tests.conftest import FakeTransport


_INDEX_STDOUT = (
    "GhidraExport: 2326 functions found in aa7e.bin\n"
    "GhidraExport: origin sample=20 runtime=1800 stdlib=480 library=20 thunk=6 unknown=0\n"
    "GhidraExport: 41 imported API(s) cross-referenced\n"
    "GhidraExport: 22690 string(s) indexed\n"
    "GhidraExport: 3 dynamic API resolution site(s)\n"
    "GhidraExport: decompiling 80 function(s) (20 sample-origin + 60 ranked)\n"
    "GhidraExport: done - 80 function(s) decompiled to C:/cases/x/decompilation\n"
)


def test_parse_reports_origin_counts():
    note = gh.parse(_INDEX_STDOUT)["code_analysis"]["entry_point_analysis"]
    assert "20 sample-origin" in note


def test_parse_reports_dynamic_api_resolution_sites():
    note = gh.parse(_INDEX_STDOUT)["code_analysis"]["entry_point_analysis"]
    assert "3 dynamic API resolution site(s)" in note


def test_parse_is_unchanged_when_the_new_lines_are_absent():
    # Backward compatibility: an older post-script must not crash the wrapper.
    patch = gh.parse("GhidraExport: done - 10 function(s) decompiled to C:/out\n")
    assert patch["code_analysis"]["skipped_functions"] == []
    assert patch["critical_alerts"] == []


# --- summarize_index ---

_FUNCS = [
    {"name": "main.main", "entry": "00456780", "origin": "sample",
     "priority": 1000, "decompiled": True, "file": "main.main_00456780.c"},
    {"name": "main.pdbxgnfcwzkvgendyiq", "entry": "004cf4b0", "origin": "sample",
     "priority": 1000, "decompiled": True, "file": "main.pdbx_004cf4b0.c"},
    {"name": "runtime.gcDrain", "entry": "0041b0c0", "origin": "runtime",
     "priority": 15, "decompiled": False, "file": None},
]

_CLEAN_HOLES = {"exec_bytes": 4096, "in_function_bytes": 4096,
                "orphan_instruction_bytes": 0, "undefined_code_bytes": 0, "truncated": False,
                "unresolved_jumps_by_origin": {}, "unresolved_jumps": [], "regions": []}
_CLEAN_HOLES_SUMMARY = {"exec_bytes": 4096, "in_function_bytes": 4096,
                        "orphan_instruction_bytes": 0, "undefined_code_bytes": 0,
                        "unresolved_jumps": 0, "unresolved_jumps_in_sample_code": 0,
                        "truncated": False, "largest_regions": []}

_COVERAGE = {
    "total": 3,
    "decompiled": [{"name": "main.main", "entry": "00456780", "file": "a.c"},
                   {"name": "main.pdbxgnfcwzkvgendyiq", "entry": "004cf4b0", "file": "b.c"}],
    "not_decompiled": [{"name": "runtime.gcDrain", "entry": "0041b0c0",
                        "reason": "below_priority_cutoff"}],
    "failed": [],
    "control_flow_holes": _CLEAN_HOLES,
}


def test_summarize_index_counts_coverage():
    out = gh.summarize_index(_COVERAGE, _FUNCS)
    assert out["coverage"] == {"total": 3, "decompiled": 2,
                               "not_decompiled": 1, "failed": 0,
                               "strings_truncated": False,
                               "unresolved_api_arg_sites": 0,
                               "control_flow_holes": _CLEAN_HOLES_SUMMARY}


def test_summarize_index_carries_gap_scalars_from_coverage():
    # These describe gaps in strings.json and api_resolution.json, which the host
    # never opens. If they stop at coverage.json they reach no analyst at all.
    coverage = dict(_COVERAGE, strings_truncated=True, unresolved_api_arg_sites=4)
    out = gh.summarize_index(coverage, _FUNCS)
    assert out["coverage"]["strings_truncated"] is True
    assert out["coverage"]["unresolved_api_arg_sites"] == 4


def test_summarize_index_alerts_on_unresolved_api_arg_sites():
    coverage = dict(_COVERAGE, unresolved_api_arg_sites=2)
    alerts = gh.summarize_index(coverage, _FUNCS)["critical_alerts"]
    assert len(alerts) == 1
    # The alert must not read as "no dynamic resolution here": the sites exist.
    assert "2 dynamic API resolution site(s) were FOUND" in alerts[0]
    assert "NOT" in alerts[0]


@pytest.mark.parametrize("coverage_extra", [{}, {"unresolved_api_arg_sites": 0}])
def test_summarize_index_does_not_alert_when_no_sites_are_unresolved(coverage_extra):
    coverage = dict(_COVERAGE, **coverage_extra)
    assert gh.summarize_index(coverage, _FUNCS)["critical_alerts"] == []


def test_summarize_index_survives_a_non_numeric_unresolved_site_count():
    # A broken post-script must degrade to "no count", never crash the wrapper.
    coverage = dict(_COVERAGE, unresolved_api_arg_sites="lots")
    out = gh.summarize_index(coverage, _FUNCS)
    assert out["coverage"]["unresolved_api_arg_sites"] == 0
    assert out["critical_alerts"] == []


def test_summarize_index_lists_sample_functions_as_key_functions():
    out = gh.summarize_index(_COVERAGE, _FUNCS)
    assert out["key_functions"] == ["main.main", "main.pdbxgnfcwzkvgendyiq"]
    assert "runtime.gcDrain" not in out["key_functions"]


def test_summarize_index_orders_key_functions_by_priority():
    funcs = [
        {"name": "low", "entry": "1", "origin": "sample", "priority": 1000,
         "decompiled": True, "file": "l.c"},
        {"name": "high", "entry": "2", "origin": "sample", "priority": 1040,
         "decompiled": True, "file": "h.c"},
    ]
    out = gh.summarize_index({"total": 2, "decompiled": [], "not_decompiled": [],
                              "failed": []}, funcs)
    assert out["key_functions"] == ["high", "low"]


def test_summarize_index_alerts_when_a_sample_function_failed():
    # This is engagement 001 exactly: the one function that failed to decompile
    # was the only place the sample resolved Windows APIs, and the truncated call
    # graph produced a confident "no C2" verdict that was wrong.
    coverage = dict(_COVERAGE, failed=[
        {"name": "main.pdbxgnfcwzkvgendyiq", "entry": "004cf4b0",
         "reason": "exceeded 300s in both passes"}])
    alerts = gh.summarize_index(coverage, _FUNCS)["critical_alerts"]
    assert len(alerts) == 1
    assert "main.pdbxgnfcwzkvgendyiq" in alerts[0]
    assert "sample" in alerts[0].lower()


def test_summarize_index_does_not_alert_when_only_runtime_failed():
    coverage = dict(_COVERAGE, failed=[
        {"name": "runtime.gcDrain", "entry": "0041b0c0",
         "reason": "exceeded 300s in both passes"}])
    assert gh.summarize_index(coverage, _FUNCS)["critical_alerts"] == []


def test_summarize_index_survives_an_empty_index():
    out = gh.summarize_index({}, [])
    assert out["coverage"] == {"total": 0, "decompiled": 0,
                               "not_decompiled": 0, "failed": 0,
                               "strings_truncated": False,
                               "unresolved_api_arg_sites": 0,
                               "control_flow_holes": None}
    assert out["key_functions"] == []
    assert out["critical_alerts"] == []


def test_summarize_index_alerts_on_sample_origin_budget_overflow():
    coverage = {"total": 500, "control_flow_holes": _CLEAN_HOLES, "decompiled": [], "failed": [],
                "not_decompiled": [{"name": "sub_401000", "entry": "401000",
                                    "reason": "sample_origin_over_budget"}]}
    funcs = [{"name": "sub_401000", "entry": "401000", "origin": "sample",
              "priority": 1000, "decompiled": False, "file": None}]
    alerts = gh.summarize_index(coverage, funcs)["critical_alerts"]
    assert len(alerts) == 1
    assert "sub_401000" in alerts[0]


def test_summarize_index_does_not_alert_on_sample_origin_below_priority_cutoff():
    coverage = {"total": 500, "control_flow_holes": _CLEAN_HOLES, "decompiled": [], "failed": [],
                "not_decompiled": [{"name": "sub_401000", "entry": "401000",
                                    "reason": "below_priority_cutoff"}]}
    funcs = [{"name": "sub_401000", "entry": "401000", "origin": "sample",
              "priority": 1000, "decompiled": False, "file": None}]
    assert gh.summarize_index(coverage, funcs)["critical_alerts"] == []


# --- run ---

import json


_DONE = "GhidraExport: done - 2 function(s) decompiled to C:/out\n"


def _index_transport(case, *, stdout=_DONE, coverage=None, functions=None,
                     produced=("functions.json", "coverage.json")):
    t = FakeTransport({"analyzeHeadless": stdout},
                      listing={case.decompilation: list(produced)})
    if coverage is not None:
        t.written[f"{case.decompilation}/coverage.json"] = json.dumps(coverage)
    if functions is not None:
        t.written[f"{case.decompilation}/functions.json"] = json.dumps(functions)
    return t


def test_run_writes_the_high_severity_api_list_before_launching(cfg, case, sample_path):
    class _Recording(FakeTransport):
        def __init__(self):
            super().__init__({"analyzeHeadless": "INFO  REPORT: Analysis succeeded for file"})
            self.order: list[str] = []

        def write_text(self, path, text):
            self.order.append(f"write:{path}")
            super().write_text(path, text)

        def run(self, argv, *, timeout=None):
            self.order.append("run")
            return super().run(argv, timeout=timeout)

    t = _Recording()
    gh.run(cfg, t, case, sample_path)

    api_list = f"{case.root}/hi_sev_apis.txt"
    assert f"write:{api_list}" in t.order
    assert t.order.index(f"write:{api_list}") < t.order.index("run")


def test_high_severity_api_list_contains_injection_apis_and_not_low_severity(cfg, case,
                                                                             sample_path):
    t = FakeTransport({"analyzeHeadless": "INFO  REPORT: Analysis succeeded for file"})
    gh.run(cfg, t, case, sample_path)

    listed = set(t.written[f"{case.root}/hi_sev_apis.txt"].split())
    assert "createremotethread" in listed
    assert "writeprocessmemory" in listed
    # discovery weighs 3 in rank._WEIGHTS, below the >=4 cut.
    assert "isdebuggerpresent" not in listed


def test_run_folds_coverage_into_the_patch(cfg, case, sample_path):
    t = _index_transport(
        case,
        coverage={"total": 3,
                  "decompiled": [{"name": "main.main", "entry": "1", "file": "a.c"}],
                  "not_decompiled": [{"name": "r", "entry": "2", "reason": "x"}],
                  "failed": []},
        functions=[{"name": "main.main", "entry": "1", "origin": "sample",
                    "priority": 1000, "decompiled": True, "file": "a.c"}],
    )
    patch = gh.run(cfg, t, case, sample_path)

    assert patch["code_analysis"]["coverage"]["total"] == 3
    assert patch["code_analysis"]["key_functions"] == ["main.main"]
    assert patch["index_ok"] is True


def test_run_flags_a_missing_index_without_inventing_coverage(cfg, case, sample_path):
    # The post-script printed "done" but wrote no index. Reporting zero coverage as
    # if it were real is the failure mode that made two silent breakages look green.
    t = _index_transport(case, coverage=None, functions=None, produced=("decompiled",))
    patch = gh.run(cfg, t, case, sample_path)

    assert patch["index_ok"] is False
    assert any("index" in a.lower() for a in patch["critical_alerts"])


def test_run_flags_unparseable_index_json(cfg, case, sample_path):
    t = _index_transport(case, produced=("functions.json", "coverage.json"))
    t.written[f"{case.decompilation}/coverage.json"] = "{not json"
    t.written[f"{case.decompilation}/functions.json"] = "[]"

    patch = gh.run(cfg, t, case, sample_path)

    assert patch["index_ok"] is False
    assert any("index" in a.lower() for a in patch["critical_alerts"])


def test_run_propagates_a_sample_function_decompile_failure_as_an_alert(cfg, case,
                                                                       sample_path):
    t = _index_transport(
        case,
        coverage={"total": 2, "decompiled": [], "not_decompiled": [],
                  "failed": [{"name": "main.big", "entry": "004cf4b0",
                              "reason": "exceeded 300s in both passes"}]},
        functions=[{"name": "main.big", "entry": "004cf4b0", "origin": "sample",
                    "priority": 1000, "decompiled": False, "file": None}],
    )
    patch = gh.run(cfg, t, case, sample_path)

    assert any("main.big" in a for a in patch["critical_alerts"])


def test_run_export_ok_is_false_when_decompilation_dir_is_empty_despite_done_marker(
    cfg, case, sample_path
):
    # api_list_path now lives at case.root, not out_dir, so it can never seed
    # produced and make this check trivially true. This must fail if the
    # `and bool(produced)` half of export_ok's guard is removed.
    t = FakeTransport({"analyzeHeadless": _DONE}, listing={case.decompilation: []})
    patch = gh.run(cfg, t, case, sample_path)

    assert patch["export_ok"] is False


def test_run_flags_a_non_numeric_coverage_total_as_a_bad_index(cfg, case, sample_path):
    t = _index_transport(case, produced=("functions.json", "coverage.json"))
    t.written[f"{case.decompilation}/coverage.json"] = json.dumps(
        {"total": "many", "decompiled": [], "not_decompiled": [], "failed": []}
    )
    t.written[f"{case.decompilation}/functions.json"] = "[]"

    patch = gh.run(cfg, t, case, sample_path)

    assert patch["index_ok"] is False
    assert any("index" in a.lower() for a in patch["critical_alerts"])


# --- A14: the host side must see unknown-origin functions too --------------- #
# GhidraExport now scores and budgets "unknown" with "sample", because only
# GoLangHint ever returns "sample" and MsvcLangHint returns "stdlib" or nothing.
# A summarize_index that still filters on "sample" alone would leave the host
# blind to exactly the functions the producer change exists to surface.

def test_an_unknown_origin_function_over_budget_alerts():
    # Measured on a stripped MSVC binary: origin sample=0, unknown=89. A
    # "sample"-only filter here can never fire, so a budget overflow of the
    # sample's own code would raise nothing at all.
    coverage = {"total": 500, "control_flow_holes": _CLEAN_HOLES, "decompiled": [], "failed": [],
                "not_decompiled": [{"name": "FUN_401000", "entry": "401000",
                                    "reason": "sample_origin_over_budget"}]}
    funcs = [{"name": "FUN_401000", "entry": "401000", "origin": "unknown",
              "priority": 900, "decompiled": False, "file": None}]
    alerts = gh.summarize_index(coverage, funcs)["critical_alerts"]
    assert len(alerts) == 1
    assert "FUN_401000" in alerts[0]


def test_an_unknown_origin_function_that_failed_to_decompile_alerts():
    coverage = {"total": 500, "decompiled": [],
                "failed": [{"name": "FUN_401000", "entry": "401000"}],
                "not_decompiled": []}
    funcs = [{"name": "FUN_401000", "entry": "401000", "origin": "unknown",
              "priority": 900, "decompiled": False, "file": None}]
    assert gh.summarize_index(coverage, funcs)["critical_alerts"]


@pytest.mark.parametrize("origin", ["runtime", "stdlib", "library", "thunk"])
def test_a_known_non_sample_origin_failing_still_raises_no_alert(origin):
    # The point of the origin classifier: a CRT function timing out is noise.
    # Only the unattributed bucket is treated as the sample's.
    coverage = {"total": 500, "control_flow_holes": _CLEAN_HOLES, "decompiled": [],
                "failed": [{"name": "memcpy", "entry": "401000"}],
                "not_decompiled": []}
    funcs = [{"name": "memcpy", "entry": "401000", "origin": origin,
              "priority": 0, "decompiled": False, "file": None}]
    assert gh.summarize_index(coverage, funcs)["critical_alerts"] == []


def test_key_functions_include_unknown_origin_functions():
    # Otherwise key_functions is permanently EMPTY on every MSVC sample, which
    # is every stripped Windows binary this pipeline exists for.
    coverage = {"total": 2, "decompiled": [{"name": "FUN_401000",
                                            "entry": "401000"}],
                "failed": [], "not_decompiled": []}
    funcs = [
        {"name": "FUN_401000", "entry": "401000", "origin": "unknown",
         "priority": 940, "decompiled": True, "file": "FUN_401000.c"},
        {"name": "memcpy", "entry": "402000", "origin": "library",
         "priority": -50, "decompiled": True, "file": "memcpy.c"},
    ]
    keys = gh.summarize_index(coverage, funcs)["key_functions"]
    assert "FUN_401000" in " ".join(keys)
    assert "memcpy" not in " ".join(keys)


def test_key_functions_order_sample_above_unknown_at_equal_evidence():
    # A hint that DID identify the sample's code is better evidence than its
    # absence, which is why the producer scores sample above unknown. The host
    # ordering must not flatten that back out.
    coverage = {"total": 2, "decompiled": [{"name": "a", "entry": "1"},
                                           {"name": "b", "entry": "2"}],
                "failed": [], "not_decompiled": []}
    funcs = [
        {"name": "unknown_fn", "entry": "2", "origin": "unknown",
         "priority": 900, "decompiled": True, "file": "b.c"},
        {"name": "sample_fn", "entry": "1", "origin": "sample",
         "priority": 1000, "decompiled": True, "file": "a.c"},
    ]
    keys = gh.summarize_index(coverage, funcs)["key_functions"]
    assert keys[0].startswith("sample_fn")


def test_the_unattributed_origin_set_has_one_definition():
    # mcp_server._untraced_sample_functions and summarize_index must agree about
    # what counts as the sample's own code; two copies of the set would drift.
    from core.runner import mcp_server

    assert mcp_server._UNATTRIBUTED_ORIGINS is gh.UNATTRIBUTED_ORIGINS


def _holes(**overrides):
    return dict(_COVERAGE, control_flow_holes=dict(_CLEAN_HOLES, **overrides))


def test_summarize_index_alerts_on_unresolved_jumps_in_sample_code():
    # Case 005's shape: FUN_140005d30 jumps through DAT_140036020 into blocks Ghidra
    # never made into functions; nothing else in the index can see them.
    coverage = _holes(unresolved_jumps_by_origin={"unknown": 17, "none": 373, "runtime": 5},
                      undefined_code_bytes=416,
                      regions=[{"start": "14000696a", "length": 416, "kind": "undefined"}])
    out = gh.summarize_index(coverage, _FUNCS)
    assert out["coverage"]["control_flow_holes"]["unresolved_jumps"] == 395
    assert out["coverage"]["control_flow_holes"]["unresolved_jumps_in_sample_code"] == 390
    [alert] = out["critical_alerts"]
    assert "390 unresolved computed jump(s)" in alert
    assert "14000696a (416 bytes, undefined)" in alert
    assert "NOT counted in coverage" in alert
    assert "holes.json" in alert


def test_jumps_only_in_library_code_do_not_alert():
    coverage = _holes(unresolved_jumps_by_origin={"runtime": 4, "library": 2})
    assert gh.summarize_index(coverage, _FUNCS)["critical_alerts"] == []


@pytest.mark.parametrize("orphan,alerts", [(99, 0), (100, 1)])
def test_orphan_code_alerts_from_one_percent_of_executable_bytes(orphan, alerts):
    coverage = _holes(exec_bytes=10000, orphan_instruction_bytes=orphan)
    assert len(gh.summarize_index(coverage, _FUNCS)["critical_alerts"]) == alerts


@pytest.mark.parametrize("jumps,alerts", [(gh.SAMPLE_JUMP_ALERT_COUNT - 1, 0),
                                          (gh.SAMPLE_JUMP_ALERT_COUNT, 1)])
def test_sample_code_jumps_alert_from_the_count(jumps, alerts):
    coverage = _holes(unresolved_jumps_by_origin={"unknown": jumps})
    assert len(gh.summarize_index(coverage, _FUNCS)["critical_alerts"]) == alerts


def test_the_benign_baseline_does_not_alert():
    # Case 003, a signed MSVC x64 binary: CFG dispatch and EH trampolines are jmp rax
    # by design and land in "unknown" on a stripped binary.
    coverage = _holes(exec_bytes=336384, in_function_bytes=298925, orphan_instruction_bytes=287,
                      undefined_code_bytes=28572,
                      unresolved_jumps_by_origin={"library": 1, "unknown": 5})
    assert gh.summarize_index(coverage, _FUNCS)["critical_alerts"] == []


def test_orphan_code_with_no_executable_byte_count_does_not_divide_by_zero():
    coverage = _holes(exec_bytes=0, orphan_instruction_bytes=500)
    assert gh.summarize_index(coverage, _FUNCS)["critical_alerts"] == []


def test_undefined_bytes_alone_do_not_alert():
    coverage = _holes(undefined_code_bytes=100000)
    assert gh.summarize_index(coverage, _FUNCS)["critical_alerts"] == []


def test_a_missing_hole_scan_alerts_rather_than_reading_as_clean():
    coverage = {k: v for k, v in _COVERAGE.items() if k != "control_flow_holes"}
    out = gh.summarize_index(coverage, _FUNCS)
    assert out["coverage"]["control_flow_holes"] is None
    [alert] = out["critical_alerts"]
    assert "UNMEASURED" in alert


def test_a_truncated_scan_says_its_counts_are_a_lower_bound():
    [alert] = gh.summarize_index(_holes(truncated=True), _FUNCS)["critical_alerts"]
    assert "LOWER bound" in alert


def test_malformed_hole_values_degrade_to_zero():
    coverage = _holes(exec_bytes="lots", orphan_instruction_bytes=-5,
                      unresolved_jumps_by_origin={"sample": "x"}, regions="nope")
    out = gh.summarize_index(coverage, _FUNCS)
    holes = out["coverage"]["control_flow_holes"]
    assert (holes["exec_bytes"], holes["orphan_instruction_bytes"],
            holes["unresolved_jumps_in_sample_code"], holes["largest_regions"]) == (0, 0, 0, [])
    assert out["critical_alerts"] == []


def test_a_truncated_scan_does_not_claim_holes_json_is_complete():
    coverage = _holes(truncated=True, unresolved_jumps_by_origin={"unknown": 25})
    hole_alert, truncated_alert = gh.summarize_index(coverage, _FUNCS)["critical_alerts"]
    assert "every region" not in hole_alert
    assert "INCOMPLETE" in hole_alert
    assert "LOWER bound" in truncated_alert
