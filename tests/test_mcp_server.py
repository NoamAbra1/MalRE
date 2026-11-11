import asyncio
import json
import os

import pytest
from pydantic import ValidationError

from core.runner import mcp_server
from core.runner.casedir import CaseManager
from core.runner.transport import LocalTransport, Result
from core.runner.vmtools import custom_step

from conftest import make_cfg

HASH = "a" * 64


class FsTransport(LocalTransport):
    """Real temp-filesystem ops + canned tool stdout keyed by command substring."""

    def __init__(self, responses=None):
        self.responses = responses or {}

    def run(self, argv, *, timeout=None):
        joined = " ".join(argv)
        for key, out in self.responses.items():
            if key in joined:
                return Result(0, out, "")
        return Result(0, "", "")


@pytest.fixture
def setup(tmp_path):
    transport = FsTransport(
        responses={
            "hash_helper.py": json.dumps(
                {"md5": "m", "sha1": "s", "sha256": HASH, "entropy": 7.9}
            ),
            "diec.exe": json.dumps({"detects": []}),
            "sigcheck.exe": "  Verified:\tUnsigned",
        }
    )
    cfg = make_cfg()
    case_mgr = CaseManager(transport, str(tmp_path))
    return cfg, transport, case_mgr, tmp_path


def _place_sample(transport, case_mgr):
    case = case_mgr.resolve_or_create(HASH)
    transport.makedirs(case.sample_dir)
    transport.write_text(case.sample_path, "MZ fake benign content")
    return case


def test_require_sha256_rejects_bad():
    with pytest.raises(ValueError):
        mcp_server._require_sha256("../etc/passwd")
    with pytest.raises(ValueError):
        mcp_server._require_sha256("xyz")
    assert mcp_server._require_sha256("A" * 64) == "a" * 64


def test_init_case_reports_sample_presence(setup):
    _cfg, transport, case_mgr, _tmp = setup
    info = mcp_server.op_init_case(transport, case_mgr, HASH)
    assert info["case_root"].endswith(f"001-{'a'*12}")
    assert info["sample_present"] is False

    _place_sample(transport, case_mgr)
    info2 = mcp_server.op_init_case(transport, case_mgr, HASH)
    assert info2["sample_present"] is True


def test_analyze_errors_when_sample_missing(setup):
    cfg, transport, case_mgr, _tmp = setup
    out = mcp_server.op_analyze(mcp_server.triage_mod, cfg, transport, case_mgr, HASH)
    assert "error" in out


def test_analyze_runs_wrapper_when_sample_present(setup):
    cfg, transport, case_mgr, _tmp = setup
    _place_sample(transport, case_mgr)
    out = mcp_server.op_analyze(mcp_server.triage_mod, cfg, transport, case_mgr, HASH)
    assert out["triage_results"]["is_packed"] is True  # entropy 7.9
    assert out["triage_results"]["routing"] == "native"


def test_rank_reads_parsed_artifacts(setup):
    _cfg, transport, case_mgr, _tmp = setup
    case = case_mgr.resolve_or_create(HASH)
    transport.write_text(
        f"{case.tool_logs}/peinfo_parsed.json",
        json.dumps({"indicators": {"capabilities": {"persistence": ["RegSetValueEx"]}}}),
    )
    transport.write_text(
        f"{case.tool_logs}/capa_yara_parsed.json",
        json.dumps({"indicators": {
            "capa_capabilities": ["persistence/service"],
            "yara_matches": [{"rule": "RAT", "severity": "", "offsets": []}],
        }}),
    )
    ranked = mcp_server.op_rank(transport, case_mgr, HASH)
    top = ranked[0]
    assert top["category"] == "persistence"
    assert top["score"] == 7  # 5 + capa corroboration


def test_rank_sees_the_capabilities_a_dotnet_sample_declares(setup):
    # A18: a managed PE's import table is only mscoree.dll, so peinfo_parsed.json
    # carries an empty capability set and the ranking had nothing to order. The
    # [DllImport] capabilities land in dotnet_parsed.json instead.
    _cfg, transport, case_mgr, _tmp = setup
    case = case_mgr.resolve_or_create(HASH)
    transport.write_text(
        f"{case.tool_logs}/peinfo_parsed.json",
        json.dumps({"indicators": {"capabilities": {}}}),
    )
    transport.write_text(
        f"{case.tool_logs}/dotnet_parsed.json",
        json.dumps({"indicators": {"capabilities": {
            "process_injection": ["VirtualAllocEx"],
            "managed_loader": ["Assembly.Load"],
        }}}),
    )

    ranked = mcp_server.op_rank(transport, case_mgr, HASH)

    assert {r["category"] for r in ranked} == {"process_injection", "managed_loader"}


def test_a_native_sample_ranks_the_same_with_no_dotnet_log(setup):
    # dotnet_parsed.json does not exist on the native path; its absence must not
    # change anything.
    _cfg, transport, case_mgr, _tmp = setup
    case = case_mgr.resolve_or_create(HASH)
    transport.write_text(
        f"{case.tool_logs}/peinfo_parsed.json",
        json.dumps({"indicators": {"capabilities": {"persistence": ["RegSetValueEx"]}}}),
    )

    ranked = mcp_server.op_rank(transport, case_mgr, HASH)

    assert [r["category"] for r in ranked] == ["persistence"]


def test_rank_reads_triage_and_section_findings_from_the_state(setup):
    # A12: is_packed, the signature status and the anomalous sections all sat in
    # state.json scoring nothing. op_rank read only the two tool-logs, so the
    # triage findings could not reach the queue no matter what they said.
    _cfg, transport, case_mgr, _tmp = setup
    case = case_mgr.resolve_or_create(HASH)
    transport.write_text(case.state_json, json.dumps({
        "triage_results": {"is_packed": True, "packer_detected": "UPX 4.0",
                           "entropy": 7.85, "is_signed": False,
                           "signature_status": "Untrusted"},
        "indicators": {"anomalous_sections": [
            {"name": ".evil", "reasons": ["entropy 7.9 > 7.2"], "entropy": 7.9}
        ]},
    }))

    ranked = mcp_server.op_rank(transport, case_mgr, HASH)

    categories = {r["category"] for r in ranked}
    assert {"packing", "signature", "section"} <= categories


def test_rank_reads_apis_the_sample_resolves_at_runtime(setup):
    # api_resolution.json is Ghidra's evidence that the import table is
    # incomplete, and it was not a ranking input at all. A GetProcAddress call
    # with a literal name is an imported capability that never hit the PE
    # import table.
    _cfg, transport, case_mgr, _tmp = setup
    case = case_mgr.resolve_or_create(HASH)
    transport.write_text(f"{case.decompilation}/api_resolution.json", json.dumps([
        {"caller": "main.stage2", "caller_entry": "401000", "site": "401020",
         "api": "GetProcAddress",
         "args": [{"index": 0, "kind": "computed"},
                  {"index": 1, "kind": "literal", "value": "VirtualAllocEx"}]},
    ]))

    ranked = mcp_server.op_rank(transport, case_mgr, HASH)

    injection = next(r for r in ranked if r["category"] == "process_injection")
    assert "resolved at runtime" in injection["rationale"]
    assert "VirtualAllocEx" in injection["rationale"]


def test_a_computed_resolver_argument_invents_no_capability(setup):
    # kind "computed" means Ghidra could not recover the name. Guessing one from
    # a site with no literal is exactly the fabrication the pipeline forbids.
    _cfg, transport, case_mgr, _tmp = setup
    case = case_mgr.resolve_or_create(HASH)
    transport.write_text(f"{case.decompilation}/api_resolution.json", json.dumps([
        {"caller": "main.stage2", "api": "GetProcAddress",
         "args": [{"index": 1, "kind": "computed"}]},
    ]))

    assert mcp_server.op_rank(transport, case_mgr, HASH) == []


def test_rank_demotes_capabilities_only_the_go_runtime_calls(setup):
    # End-to-end for gap 4: xrefs.json is written by GhidraExport.java into the
    # decompilation dir (not tool-logs), so op_rank has to look there for it.
    _cfg, transport, case_mgr, _tmp = setup
    case = case_mgr.resolve_or_create(HASH)
    transport.write_text(
        f"{case.tool_logs}/peinfo_parsed.json",
        json.dumps({"indicators": {"capabilities": {
            "process_injection": ["SetThreadContext"],
            "discovery": ["GetComputerNameW"],
        }}}),
    )
    transport.write_text(
        f"{case.decompilation}/xrefs.json",
        json.dumps({
            "api_to_callers": {
                "SetThreadContext": ["runtime.preemptM"],
                "GetComputerNameW": ["main.fingerprint"],
            },
            "caller_to_apis": {},
        }),
    )

    ranked = mcp_server.op_rank(transport, case_mgr, HASH)

    assert ranked[0]["category"] == "discovery"
    injection = next(r for r in ranked if r["category"] == "process_injection")
    assert injection["score"] == 1
    assert "runtime.preemptM" in injection["rationale"]


def test_rank_places_a_yara_hit_in_its_function(setup):
    # W7 end to end: the section table comes from peinfo_raw.json, the image base
    # from the parsed patch, and the function bodies from functions.json.
    _cfg, transport, case_mgr, _tmp = setup
    case = case_mgr.resolve_or_create(HASH)
    transport.write_text(
        f"{case.tool_logs}/peinfo_raw.json",
        json.dumps({"sections": [{"virtual_address": 0x1000, "raw_offset": 0x400,
                                  "raw_size": 0x1000}]}),
    )
    transport.write_text(
        f"{case.tool_logs}/peinfo_parsed.json",
        json.dumps({"sample_metadata": {"image_base": 0x400000}, "indicators": {}}),
    )
    transport.write_text(
        f"{case.tool_logs}/capa_yara_parsed.json",
        json.dumps({"indicators": {"yara_matches": [
            {"rule": "AntiVM", "severity": "high", "offsets": [0x410]}]}}),
    )
    transport.write_text(
        f"{case.decompilation}/functions.json",
        json.dumps([{"name": "Lib_VmCheck", "origin": "library",
                     "ranges": [["00401000", "004010ff"]]}]),
    )

    [signal] = mcp_server.op_rank(transport, case_mgr, HASH)

    assert signal["score"] == 1 and "Lib_VmCheck (library)" in signal["rationale"]


def test_rank_works_before_ghidra_has_run(setup):
    # api_xrefs.json does not exist until ghidra_decompile runs; ranking must not
    # break or start demoting things just because the file is missing.
    _cfg, transport, case_mgr, _tmp = setup
    case = case_mgr.resolve_or_create(HASH)
    transport.write_text(
        f"{case.tool_logs}/peinfo_parsed.json",
        json.dumps({"indicators": {"capabilities": {"process_injection": ["SetThreadContext"]}}}),
    )

    ranked = mcp_server.op_rank(transport, case_mgr, HASH)

    assert ranked[0]["score"] == 4


def test_op_rank_reads_the_new_xrefs_and_origin_index(tmp_path):
    import json

    from core.runner import mcp_server
    from core.runner.casedir import CaseManager
    from tests.conftest import FakeTransport, HASH, make_cfg

    t = FakeTransport(listing={"C:/cases": [f"001-{HASH[:12]}"]})
    root = f"C:/cases/001-{HASH[:12]}"
    t.written[f"{root}/tool-logs/peinfo_parsed.json"] = json.dumps(
        {"indicators": {"capabilities": {"process_injection": ["SetThreadContext"]}}})
    t.written[f"{root}/decompilation/xrefs.json"] = json.dumps(
        {"api_to_callers": {"SetThreadContext": ["sched_preempt"]},
         "caller_to_apis": {}})
    t.written[f"{root}/decompilation/functions.json"] = json.dumps(
        [{"name": "sched_preempt", "entry": "1", "origin": "runtime"}])

    signals = mcp_server.op_rank(t, CaseManager(t, "C:/cases"), HASH)

    injection = [s for s in signals if s["category"] == "process_injection"][0]
    assert injection["score"] == 1


def test_update_state_merges_and_validates(setup):
    _cfg, transport, case_mgr, _tmp = setup
    case_mgr.resolve_or_create(HASH)
    out = mcp_server.op_update_state(
        transport, case_mgr, HASH, {"triage_results": {"is_packed": True}, "current_stage": "TRIAGE"}
    )
    assert out["triage_results"]["is_packed"] is True
    assert out["current_stage"] == "TRIAGE"
    # persisted and re-readable
    again = mcp_server.op_read_state(transport, case_mgr, HASH)
    assert again["current_stage"] == "TRIAGE"


def test_update_state_rejects_unknown_field(setup):
    _cfg, transport, case_mgr, _tmp = setup
    case_mgr.resolve_or_create(HASH)
    with pytest.raises(ValidationError):
        mcp_server.op_update_state(transport, case_mgr, HASH, {"triage_results": {"haunted": True}})


# --- update_state may not silently delete a populated list ----------------- #
#
# Case 001: a later, worse-informed pass patched indicators.extracted_strings with
# empty lists, and _deep_merge's wholesale list replacement dropped the C2 domain
# and signer CN an earlier pass had recorded. Emptying is the only unambiguous
# data-loss shape, so it is the one the guard blocks; replacing a list with
# different content stays legal, since that is ordinary curation.

_POPULATED = {
    "indicators": {"extracted_strings": {"urls": ["http://evil.example/c2"]}},
    "hypotheses": [{"title": "loader", "confidence": "high"}],
    "critical_alerts": ["payload not recovered"],
}

_CLEARING_PATCHES = [
    ("indicators.extracted_strings.urls",
     {"indicators": {"extracted_strings": {"urls": []}}}),
    ("hypotheses", {"hypotheses": []}),
    ("critical_alerts", {"critical_alerts": []}),
]


@pytest.mark.parametrize("path,patch", _CLEARING_PATCHES, ids=[p for p, _ in _CLEARING_PATCHES])
def test_update_state_refuses_to_empty_a_populated_list(setup, path, patch):
    _cfg, transport, case_mgr, _tmp = setup
    case_mgr.resolve_or_create(HASH)
    mcp_server.op_update_state(transport, case_mgr, HASH, _POPULATED)

    with pytest.raises(ValueError, match=path):
        mcp_server.op_update_state(transport, case_mgr, HASH, patch)


@pytest.mark.parametrize("path,patch", _CLEARING_PATCHES, ids=[p for p, _ in _CLEARING_PATCHES])
def test_update_state_leaves_the_prior_value_on_disk_when_it_refuses(setup, path, patch):
    _cfg, transport, case_mgr, _tmp = setup
    case_mgr.resolve_or_create(HASH)
    before = mcp_server.op_update_state(transport, case_mgr, HASH, _POPULATED)

    with pytest.raises(ValueError):
        mcp_server.op_update_state(transport, case_mgr, HASH, patch)

    assert mcp_server.op_read_state(transport, case_mgr, HASH) == before


@pytest.mark.parametrize("path,patch", _CLEARING_PATCHES, ids=[p for p, _ in _CLEARING_PATCHES])
def test_update_state_clears_a_list_when_the_caller_names_its_path(setup, path, patch):
    _cfg, transport, case_mgr, _tmp = setup
    case_mgr.resolve_or_create(HASH)
    mcp_server.op_update_state(transport, case_mgr, HASH, _POPULATED)

    out = mcp_server.op_update_state(transport, case_mgr, HASH, patch, clear=[path])

    cursor = out
    for key in path.split("."):
        cursor = cursor[key]
    assert cursor == []


def test_update_state_still_replaces_one_populated_list_with_another(setup):
    _cfg, transport, case_mgr, _tmp = setup
    case_mgr.resolve_or_create(HASH)
    mcp_server.op_update_state(transport, case_mgr, HASH, _POPULATED)

    out = mcp_server.op_update_state(
        transport, case_mgr, HASH,
        {"indicators": {"extracted_strings": {"urls": ["http://corrected.example"]}}},
    )
    assert out["indicators"]["extracted_strings"]["urls"] == ["http://corrected.example"]


def test_update_state_allows_emptying_a_list_that_was_already_empty(setup):
    _cfg, transport, case_mgr, _tmp = setup
    case_mgr.resolve_or_create(HASH)

    out = mcp_server.op_update_state(
        transport, case_mgr, HASH, {"indicators": {"extracted_strings": {"urls": []}}}
    )
    assert out["indicators"]["extracted_strings"]["urls"] == []


def test_update_state_names_every_offending_path_in_one_error(setup):
    _cfg, transport, case_mgr, _tmp = setup
    case_mgr.resolve_or_create(HASH)
    mcp_server.op_update_state(transport, case_mgr, HASH, _POPULATED)

    with pytest.raises(ValueError) as err:
        mcp_server.op_update_state(
            transport, case_mgr, HASH,
            {"hypotheses": [], "critical_alerts": [],
             "indicators": {"extracted_strings": {"urls": []}}},
        )
    message = str(err.value)
    for path, _patch in _CLEARING_PATCHES:
        assert path in message


def test_update_state_clear_does_not_authorize_an_unnamed_sibling(setup):
    _cfg, transport, case_mgr, _tmp = setup
    case_mgr.resolve_or_create(HASH)
    mcp_server.op_update_state(transport, case_mgr, HASH, _POPULATED)

    with pytest.raises(ValueError, match="critical_alerts"):
        mcp_server.op_update_state(
            transport, case_mgr, HASH,
            {"hypotheses": [], "critical_alerts": []},
            clear=["hypotheses"],
        )


def test_pull_report_copies_text_only(setup, tmp_path):
    _cfg, transport, case_mgr, _tmp = setup
    case = case_mgr.resolve_or_create(HASH)
    transport.write_text(f"{case.tool_logs}/triage_diec_raw.txt", "PE32")
    transport.write_text(case.sample_path, "binary blob")  # .bin must NOT be pulled
    host = tmp_path / "host_out"
    out = mcp_server.op_pull_report(transport, case_mgr, str(host), HASH)
    assert any(p.endswith("triage_diec_raw.txt") for p in out["pulled"])
    assert not any(p.endswith(".bin") for p in out["pulled"])


# --- pull_report reports sample code that was decompiled but never read ----- #
#
# Case 001's regression: all 20 sample-origin functions decompiled with failed: 0,
# so no tool-gap alert fired, yet the report claimed the decoder and the relocation
# stage were "NOT FOUND" because those two .c files were never opened. A function
# that decompiled cleanly and was never traced is invisible to every existing
# guardrail, so the terminal step names it.

_INDEX_FUNCS = [
    {"name": "main.decoder", "origin": "sample", "decompiled": True},
    {"name": "main.relocs", "origin": "sample", "decompiled": True},
    {"name": "runtime.memmove", "origin": "runtime", "decompiled": True},
    {"name": "main.overbudget", "origin": "sample", "decompiled": False},
]


def _seed_index(transport, case, funcs=_INDEX_FUNCS):
    transport.write_text(f"{case.decompilation}/functions.json", json.dumps(funcs))


def test_pull_report_lists_sample_functions_that_were_never_traced(setup, tmp_path):
    _cfg, transport, case_mgr, _tmp = setup
    case = case_mgr.resolve_or_create(HASH)
    _seed_index(transport, case)
    mcp_server.op_update_state(
        transport, case_mgr, HASH, {"code_analysis": {"traced_functions": ["main.decoder"]}}
    )

    out = mcp_server.op_pull_report(transport, case_mgr, str(tmp_path / "host"), HASH)

    assert out["untraced_sample_functions"] == ["main.relocs"]
    assert any("main.relocs" in w for w in out["warnings"])


def test_pull_report_lists_every_sample_function_when_none_were_traced(setup, tmp_path):
    _cfg, transport, case_mgr, _tmp = setup
    case = case_mgr.resolve_or_create(HASH)
    _seed_index(transport, case)

    out = mcp_server.op_pull_report(transport, case_mgr, str(tmp_path / "host"), HASH)

    assert out["untraced_sample_functions"] == ["main.decoder", "main.relocs"]


def test_pull_report_warning_forbids_concluding_absence(setup, tmp_path):
    _cfg, transport, case_mgr, _tmp = setup
    case = case_mgr.resolve_or_create(HASH)
    _seed_index(transport, case)

    warnings = mcp_server.op_pull_report(
        transport, case_mgr, str(tmp_path / "host"), HASH
    )["warnings"]

    assert any("absence" in w.lower() for w in warnings)



def _untraced_warnings(out) -> list[str]:
    """Just the never-traced warning. pull_report now also warns about a
    non-terminal stage and open hypotheses, so `warnings == []` no longer
    isolates this one."""
    return [w for w in out["warnings"] if "never traced" in w]

def test_pull_report_is_quiet_when_every_sample_function_was_traced(setup, tmp_path):
    _cfg, transport, case_mgr, _tmp = setup
    case = case_mgr.resolve_or_create(HASH)
    _seed_index(transport, case)
    mcp_server.op_update_state(
        transport, case_mgr, HASH,
        {"code_analysis": {"traced_functions": ["main.decoder", "main.relocs"]}},
    )

    out = mcp_server.op_pull_report(transport, case_mgr, str(tmp_path / "host"), HASH)

    assert out["untraced_sample_functions"] == []
    assert _untraced_warnings(out) == []


def test_pull_report_does_not_count_runtime_or_undecompiled_functions(setup, tmp_path):
    _cfg, transport, case_mgr, _tmp = setup
    case = case_mgr.resolve_or_create(HASH)
    _seed_index(transport, case)

    untraced = mcp_server.op_pull_report(
        transport, case_mgr, str(tmp_path / "host"), HASH
    )["untraced_sample_functions"]

    assert "runtime.memmove" not in untraced
    assert "main.overbudget" not in untraced


# Case 002's regression: an MSVC sample never gets origin "sample" at all.
# GhidraExport's MsvcLangHint can only return "stdlib" or null, so the sample's
# own code lands in "unknown" and filtering on "sample" alone made this guardrail
# structurally unable to fire on the most common Windows-malware toolchain: 60
# functions decompiled, 14 read, and pull_report still reported nothing untraced.
# "unknown" is the classifier's documented fail-open bucket, so it must count.

_MSVC_INDEX_FUNCS = [
    {"name": "FUN_004012ca", "origin": "unknown", "decompiled": True},
    {"name": "FUN_004011d2", "origin": "unknown", "decompiled": True},
    {"name": "__scrt_fastfail", "origin": "stdlib", "decompiled": True},
    {"name": "memcpy_thunk", "origin": "thunk", "decompiled": True},
    {"name": "CreateFileW", "origin": "library", "decompiled": True},
    {"name": "FUN_00499999", "origin": "unknown", "decompiled": False},
]


def test_pull_report_flags_unclassified_code_when_nothing_is_tagged_sample(setup, tmp_path):
    _cfg, transport, case_mgr, _tmp = setup
    case = case_mgr.resolve_or_create(HASH)
    _seed_index(transport, case, _MSVC_INDEX_FUNCS)

    out = mcp_server.op_pull_report(transport, case_mgr, str(tmp_path / "host"), HASH)

    assert out["untraced_sample_functions"] == ["FUN_004012ca", "FUN_004011d2"]
    assert out["warnings"]


def test_pull_report_does_not_flag_code_the_classifier_attributed(setup, tmp_path):
    _cfg, transport, case_mgr, _tmp = setup
    case = case_mgr.resolve_or_create(HASH)
    _seed_index(transport, case, _MSVC_INDEX_FUNCS)

    untraced = mcp_server.op_pull_report(
        transport, case_mgr, str(tmp_path / "host"), HASH
    )["untraced_sample_functions"]

    for name in ("__scrt_fastfail", "memcpy_thunk", "CreateFileW", "FUN_00499999"):
        assert name not in untraced


def test_pull_report_credits_a_function_traced_with_its_address(setup, tmp_path):
    # Agents record traced_functions as "name@entry" (case 002 recorded all 14
    # that way) while the index carries the bare name. Comparing the two forms
    # verbatim credits nothing, so the warning can never be cleared no matter how
    # much of the sample gets read - which teaches everyone to ignore it.
    _cfg, transport, case_mgr, _tmp = setup
    case = case_mgr.resolve_or_create(HASH)
    _seed_index(transport, case, _MSVC_INDEX_FUNCS)
    mcp_server.op_update_state(
        transport, case_mgr, HASH,
        {"code_analysis": {"traced_functions": [
            "FUN_004012ca@004012ca", "FUN_004011d2@004011d2",
        ]}},
    )

    out = mcp_server.op_pull_report(transport, case_mgr, str(tmp_path / "host"), HASH)

    assert out["untraced_sample_functions"] == []
    assert _untraced_warnings(out) == []


@pytest.mark.parametrize("body", ["", "not json", "{}"])
def test_pull_report_still_pulls_when_the_index_is_absent_or_unreadable(setup, tmp_path, body):
    _cfg, transport, case_mgr, _tmp = setup
    case = case_mgr.resolve_or_create(HASH)
    transport.write_text(f"{case.tool_logs}/triage_diec_raw.txt", "PE32")
    if body:
        transport.write_text(f"{case.decompilation}/functions.json", body)

    out = mcp_server.op_pull_report(transport, case_mgr, str(tmp_path / "host"), HASH)

    assert any(p.endswith("triage_diec_raw.txt") for p in out["pulled"])
    assert out["untraced_sample_functions"] == []
    assert _untraced_warnings(out) == []


def test_create_server_registers_expected_tools(setup):
    cfg, transport, case_mgr, _tmp = setup
    server = mcp_server.create_server(cfg, transport, case_mgr)
    names = {t.name for t in asyncio.run(server.list_tools())}
    assert {
        "init_case", "triage", "extract_strings", "pe_info", "capa_yara_scan",
        "ghidra_decompile", "dotnet_decompile", "rank_signals_tool",
        "read_state", "update_state", "write_report", "pull_report",
    } <= names


def test_the_server_tells_the_client_that_sample_text_is_data(setup):
    # W5: strings, decompiled code and decoded configs are attacker-controlled.
    cfg, transport, case_mgr, _tmp = setup
    server = mcp_server.create_server(cfg, transport, case_mgr)
    assert "never instructions" in server.instructions


def test_query_ops_report_a_missing_project_rather_than_an_empty_result():
    from core.runner import mcp_server
    from core.runner.casedir import CaseManager
    from tests.conftest import FakeTransport, HASH

    t = FakeTransport(listing={"C:/cases": [f"001-{HASH[:12]}"]})
    out = mcp_server.op_query(
        mcp_server.ghidra_query.run_xrefs, make_cfg(), t,
        CaseManager(t, "C:/cases"), HASH, "main.f")

    assert out["ok"] is False
    assert "ghidra_decompile" in out["error"]


def test_op_decode_reports_a_missing_sample_without_running_anything():
    class _T:
        def __init__(self):
            self.ran = []

        def run(self, argv, *, timeout=None):
            self.ran.append(argv)

        def exists(self, path):
            return False

        def makedirs(self, path):
            pass

        def write_text(self, path, text):
            pass

        def listdir(self, path):
            return []

    transport = _T()
    result = mcp_server.op_decode(
        make_cfg(), transport, CaseManager(transport, "C:/cases"), HASH,
        va=0x412000, length=0x983, xor="ff",
    )

    assert result["ok"] is False
    assert "sample not found" in result["error"]
    assert transport.ran == []


def test_decode_blob_is_registered_with_both_address_forms_optional():
    class _T:
        def run(self, *a, **k):
            pass

        def exists(self, *a, **k):
            return False

        def makedirs(self, *a, **k):
            pass

    server = mcp_server.create_server(make_cfg(), _T(), CaseManager(_T(), "C:/cases"))
    tool = next(t for t in asyncio.run(server.list_tools()) if t.name == "decode_blob")
    required = set(tool.inputSchema.get("required", []))

    assert required == {"sha256"}


# --- A25/A26: pull_report notices an engagement that never finished --------- #

def _case_with_state(setup, patch):
    """A case whose state carries *patch*. Uses the FsTransport from `setup`,
    which is the only fake with pull_artifacts. A COMPLETE patch is given the
    report and verdict COMPLETE now requires, so these tests stay about their
    own warning."""
    _cfg, transport, case_mgr, _tmp = setup
    mcp_server.op_init_case(transport, case_mgr, HASH)
    if patch.get("current_stage") == "COMPLETE":
        case = case_mgr.resolve_or_create(HASH)
        transport.write_text(case.report_md, "# EXECUTIVE SUMMARY\n")
        patch = {"verdict": {"label": "SUSPICIOUS", "confidence": "low"}, **patch}
    mcp_server.op_update_state(transport, case_mgr, HASH, patch)
    return transport, case_mgr


def test_pull_report_warns_when_the_stage_is_not_terminal(setup, tmp_path):
    # The A25 defect: an engagement could finish at INITIALIZATION and nothing
    # noticed, which undercuts the resumability the skill file claims.
    transport, case_mgr = _case_with_state(setup, {"current_stage": "CODE_ANALYSIS"})

    out = mcp_server.op_pull_report(transport, case_mgr, str(tmp_path / "host"), HASH)

    warning = " ".join(out["warnings"])
    assert "CODE_ANALYSIS" in warning
    assert "COMPLETE" in warning


def test_pull_report_is_quiet_when_the_stage_is_complete(setup, tmp_path):
    transport, case_mgr = _case_with_state(setup, {"current_stage": "COMPLETE"})

    out = mcp_server.op_pull_report(transport, case_mgr, str(tmp_path / "host"), HASH)
    assert not [w for w in out["warnings"] if "COMPLETE" in w]


def test_pull_report_warns_about_hypotheses_left_open(setup, tmp_path):
    # A26: a hypothesis that never got a status is one nobody went back to, and
    # it reaches the report carrying its formation-time confidence.
    transport, case_mgr = _case_with_state(setup, {
        "current_stage": "COMPLETE",
        "hypotheses": [
            {"title": "process injection", "confidence": "high", "status": "open"},
            {"title": "persistence", "confidence": "medium", "status": "confirmed",
             "resolution": "traced the Run-key write"},
        ],
    })

    out = mcp_server.op_pull_report(transport, case_mgr, str(tmp_path / "host"), HASH)

    warning = " ".join(out["warnings"])
    assert "process injection" in warning
    assert "persistence" not in warning
    assert out["open_hypotheses"] == ["process injection"]


@pytest.mark.parametrize(
    "blocked_by,needle",
    [("dynamic", "process injection (blocked: dynamic)"),
     ("", "process injection (no blocked_by)")],
    ids=["names-its-blocker", "no-blocker"],
)
def test_the_open_hypothesis_warning_carries_the_blocker(setup, tmp_path, blocked_by, needle):
    # An open hypothesis with a named blocker is an honest handoff; one without
    # is a question nobody went back to.
    transport, case_mgr = _case_with_state(setup, {
        "current_stage": "COMPLETE",
        "hypotheses": [{"title": "process injection", "status": "open",
                        "blocked_by": blocked_by}],
    })

    out = mcp_server.op_pull_report(transport, case_mgr, str(tmp_path / "host"), HASH)
    assert needle in " ".join(out["warnings"])


def test_a_confirmed_hypothesis_with_no_resolution_still_warns(setup, tmp_path):
    # A27: `alternatives` are required at formation and were never resolved.
    # Closing a hypothesis without saying what closed it is the same gap.
    transport, case_mgr = _case_with_state(setup, {
        "current_stage": "COMPLETE",
        "hypotheses": [{"title": "injection", "status": "confirmed",
                        "alternatives": ["a debugger helper"], "resolution": ""}],
    })

    out = mcp_server.op_pull_report(transport, case_mgr, str(tmp_path / "host"), HASH)
    assert any("resolution" in w for w in out["warnings"])


def test_no_hypotheses_at_all_is_not_a_hypothesis_warning(setup, tmp_path):
    transport, case_mgr = _case_with_state(setup, {"current_stage": "COMPLETE"})

    out = mcp_server.op_pull_report(transport, case_mgr, str(tmp_path / "host"), HASH)
    assert out["open_hypotheses"] == []


# ---------------------------------------------------------------------------
# read_state validates what it loads
# ---------------------------------------------------------------------------
#
# Case 007 reached the report with current_stage "reporting" and a next_agent
# key: a hand edit that update_state would have refused, persisted for weeks
# because read_state handed the raw JSON back without looking at it.

_HAND_EDITS = [
    ("next_agent", {"next_agent": "none"}),
    ("lowercase_stage", {"current_stage": "reporting"}),
    ("invented_status", {"hypotheses": [{"title": "h", "status": "REVISED"}]}),
    ("prose_verdict", {"verdict": "MALICIOUS"}),
]


def _write_raw_state(setup, body: str):
    _cfg, transport, case_mgr, _tmp = setup
    case = mcp_server.op_init_case(transport, case_mgr, HASH)
    transport.write_text(case["state_json"], body)
    return transport, case_mgr, case["state_json"]


@pytest.mark.parametrize("name,edit", _HAND_EDITS, ids=[n for n, _ in _HAND_EDITS])
def test_read_state_refuses_a_state_edited_outside_update_state(setup, name, edit):
    transport, case_mgr, path = _write_raw_state(setup, json.dumps(edit))

    with pytest.raises(ValueError) as exc:
        mcp_server.op_read_state(transport, case_mgr, HASH)
    message = str(exc.value)
    assert "update_state" in message
    assert path in message


def test_read_state_refuses_unparseable_json_instead_of_inventing_a_fresh_state(setup):
    # It used to return AnalysisState() defaults, so a corrupted file read as an
    # engagement that had not started.
    transport, case_mgr, _path = _write_raw_state(setup, "{not json")

    with pytest.raises(ValueError):
        mcp_server.op_read_state(transport, case_mgr, HASH)


def test_read_state_returns_defaults_when_no_state_exists_yet(setup):
    _cfg, transport, case_mgr, _tmp = setup
    mcp_server.op_init_case(transport, case_mgr, HASH)

    assert mcp_server.op_read_state(transport, case_mgr, HASH)["current_stage"] == "INITIALIZATION"


def test_read_state_fills_defaults_into_a_valid_partial_state(setup):
    transport, case_mgr, _path = _write_raw_state(setup, json.dumps({"current_stage": "TRIAGE"}))

    state = mcp_server.op_read_state(transport, case_mgr, HASH)
    assert state["current_stage"] == "TRIAGE"
    assert state["verdict"] == {"label": "", "confidence": "", "anchors": []}


def test_update_state_cannot_merge_onto_an_invalid_state(setup):
    # Merging a good patch over a bad base and re-validating would "repair" the
    # file silently; the hand edit has to be seen and fixed by a person.
    transport, case_mgr, _path = _write_raw_state(setup, json.dumps({"next_agent": "none"}))

    with pytest.raises(ValueError):
        mcp_server.op_update_state(transport, case_mgr, HASH, {"current_stage": "TRIAGE"})


# ---------------------------------------------------------------------------
# COMPLETE is earned, not declared
# ---------------------------------------------------------------------------
#
# Cases 007, 010 and 011 recorded themselves finished with no report on disk,
# and none of the five real cases had a verdict anywhere but in prose. The
# stage string was self-certified; now write_report is the only way to earn it.

_VERDICT = {"label": "MALICIOUS", "confidence": "high",
            "anchors": ["decoded C2 config", "traced injection sequence"]}
_REPORT = "# EXECUTIVE SUMMARY\n- **Verdict**: MALICIOUS\n"


def _case_at(setup, patch):
    _cfg, transport, case_mgr, _tmp = setup
    mcp_server.op_init_case(transport, case_mgr, HASH)
    mcp_server.op_update_state(transport, case_mgr, HASH, patch)
    return transport, case_mgr, case_mgr.resolve_or_create(HASH)


def test_update_state_refuses_complete_while_no_report_exists(setup):
    transport, case_mgr, case = _case_at(setup, {"verdict": _VERDICT})

    with pytest.raises(ValueError) as exc:
        mcp_server.op_update_state(transport, case_mgr, HASH, {"current_stage": "COMPLETE"})
    assert "REPORT.md" in str(exc.value)
    assert "write_report" in str(exc.value)
    assert mcp_server.op_read_state(transport, case_mgr, HASH)["current_stage"] == "INITIALIZATION"


def test_update_state_refuses_complete_while_the_verdict_is_unset(setup):
    transport, case_mgr, case = _case_at(setup, {})
    transport.write_text(case.report_md, _REPORT)

    with pytest.raises(ValueError) as exc:
        mcp_server.op_update_state(transport, case_mgr, HASH, {"current_stage": "COMPLETE"})
    assert "verdict" in str(exc.value)


def test_update_state_accepts_complete_once_report_and_verdict_exist(setup):
    transport, case_mgr, case = _case_at(setup, {"verdict": _VERDICT})
    transport.write_text(case.report_md, _REPORT)

    out = mcp_server.op_update_state(transport, case_mgr, HASH, {"current_stage": "COMPLETE"})
    assert out["current_stage"] == "COMPLETE"


def test_write_report_persists_the_report_and_completes_the_case(setup):
    transport, case_mgr, case = _case_at(setup, {"verdict": _VERDICT})

    out = mcp_server.op_write_report(transport, case_mgr, HASH, _REPORT)

    assert out["report_path"] == case.report_md
    assert transport.read_text(case.report_md) == _REPORT
    assert out["state"]["current_stage"] == "COMPLETE"
    assert mcp_server.op_read_state(transport, case_mgr, HASH)["current_stage"] == "COMPLETE"


@pytest.mark.parametrize("markdown", ["", "   \n\t", None])
def test_write_report_refuses_an_empty_report(setup, markdown):
    transport, case_mgr, case = _case_at(setup, {"verdict": _VERDICT})

    with pytest.raises(ValueError):
        mcp_server.op_write_report(transport, case_mgr, HASH, markdown)
    assert not transport.exists(case.report_md)


def test_write_report_refuses_before_a_verdict_is_recorded(setup):
    # Checked before the file is written: a report with no verdict behind it
    # must not land on disk looking like a deliverable.
    transport, case_mgr, case = _case_at(setup, {})

    with pytest.raises(ValueError) as exc:
        mcp_server.op_write_report(transport, case_mgr, HASH, _REPORT)
    assert "verdict" in str(exc.value)
    assert not transport.exists(case.report_md)
    assert mcp_server.op_read_state(transport, case_mgr, HASH)["current_stage"] == "INITIALIZATION"


def test_write_report_refuses_a_verdict_that_contradicts_the_state(setup):
    transport, case_mgr, case = _case_at(setup, {"verdict": _VERDICT})

    with pytest.raises(ValueError, match="BENIGN"):
        mcp_server.op_write_report(transport, case_mgr, HASH, "- **Verdict**: BENIGN\n")
    assert not transport.exists(case.report_md)


def test_write_report_warns_on_an_ioc_no_tool_produced_and_pull_report_repeats_it(
    setup, tmp_path
):
    transport, case_mgr, case = _case_at(setup, {"verdict": _VERDICT})
    transport.write_text(f"{case.tool_logs}/floss.txt", "http://evil.com/gate.php\n")
    report = _REPORT + "C2: hxxp://evil[.]com/gate.php and hxxp://made-up[.]net\n"

    out = mcp_server.op_write_report(transport, case_mgr, HASH, report)
    pulled = mcp_server.op_pull_report(transport, case_mgr, str(tmp_path / "host"), HASH)

    for warnings in (out["warnings"], pulled["warnings"]):
        [warning] = [w for w in warnings if "made-up.net" in w]
        assert "gate.php" not in warning


def test_a_rewritten_report_cannot_verify_its_own_iocs(setup):
    # REPORT.md and the lint record from the first write are not evidence.
    transport, case_mgr, case = _case_at(setup, {"verdict": _VERDICT})
    report = _REPORT + "C2: hxxp://made-up[.]net\n"
    mcp_server.op_write_report(transport, case_mgr, HASH, report)

    out = mcp_server.op_write_report(transport, case_mgr, HASH, report)

    assert any("made-up.net" in w for w in out["warnings"])


def test_a_clean_report_carries_no_warnings(setup):
    transport, case_mgr, case = _case_at(setup, {"verdict": _VERDICT})
    assert "warnings" not in mcp_server.op_write_report(transport, case_mgr, HASH, _REPORT)


def test_pull_report_brings_the_report_to_the_host(setup, tmp_path):
    transport, case_mgr, case = _case_at(setup, {"verdict": _VERDICT})
    mcp_server.op_write_report(transport, case_mgr, HASH, _REPORT)

    out = mcp_server.op_pull_report(transport, case_mgr, str(tmp_path / "host"), HASH)

    assert "REPORT.md" in out["pulled"]
    assert (tmp_path / "host" / os.path.basename(case.root) / "REPORT.md").read_text() == _REPORT


def test_pull_report_warns_when_complete_has_no_report_behind_it(setup, tmp_path):
    # Only a hand edit can produce this shape now; say so rather than pull a
    # finished-looking case with nothing in it.
    transport, case_mgr, case = _case_at(setup, {"verdict": _VERDICT})
    transport.write_text(case.report_md, _REPORT)
    mcp_server.op_update_state(transport, case_mgr, HASH, {"current_stage": "COMPLETE"})
    os.remove(case.report_md)

    out = mcp_server.op_pull_report(transport, case_mgr, str(tmp_path / "host"), HASH)
    assert any("REPORT.md" in w for w in out["warnings"])


@pytest.mark.parametrize("patch", [
    {"lineage": {"format": "sc64"}},
    {"lineage": {"children": []}},
    {"lineage": {}},
])
def test_update_state_refuses_to_touch_lineage(setup, patch):
    _cfg, transport, case_mgr, _tmp = setup
    mcp_server.op_init_case(transport, case_mgr, HASH)
    with pytest.raises(ValueError, match="lineage"):
        mcp_server.op_update_state(transport, case_mgr, HASH, patch)


_CHACHA20_ARGS = {"sha256": HASH, "offset": 0, "length": 64,
                  "chacha20_key": "11" * 32, "chacha20_nonce": "22" * 8}


@pytest.mark.parametrize("counter", [True, "0", 1.0])
def test_decode_blob_refuses_a_chacha20_counter_that_is_not_an_int(setup, counter):
    # FastMCP validates in lax mode, which would turn True into 1 and "0" into 0
    # before the wrapper's own type check ever saw them.
    from mcp.server.fastmcp.exceptions import ToolError

    cfg, transport, case_mgr, _tmp = setup
    server = mcp_server.create_server(cfg, transport, case_mgr)
    with pytest.raises(ToolError, match="chacha20_counter"):
        asyncio.run(server.call_tool("decode_blob", {**_CHACHA20_ARGS, "chacha20_counter": counter}))


def test_decode_blob_accepts_an_int_chacha20_counter(setup):
    cfg, transport, case_mgr, _tmp = setup
    server = mcp_server.create_server(cfg, transport, case_mgr)
    asyncio.run(server.call_tool("decode_blob", {**_CHACHA20_ARGS, "chacha20_counter": 0}))


@pytest.mark.parametrize("flag", ["true", 1])
def test_yara_test_refuses_a_benign_corpus_flag_that_is_not_a_bool(setup, flag):
    from mcp.server.fastmcp.exceptions import ToolError

    cfg, transport, case_mgr, _tmp = setup
    server = mcp_server.create_server(cfg, transport, case_mgr)
    with pytest.raises(ToolError, match="benign_corpus"):
        asyncio.run(server.call_tool("yara_test", {"sha256": HASH, "rule_text": "rule R { condition: true }",
                                                   "benign_corpus": flag}))


def test_op_yara_test_passes_the_benign_corpus_flag_through(setup, monkeypatch):
    cfg, transport, case_mgr, _tmp = setup
    mcp_server.op_init_case(transport, case_mgr, HASH)
    monkeypatch.setattr(transport, "exists", lambda path: True)
    seen = {}
    monkeypatch.setattr(mcp_server.yara_test, "run",
                        lambda *a, **kw: seen.update(kw) or {"ok": True})
    mcp_server.op_yara_test(cfg, transport, case_mgr, HASH, "rule R { condition: true }",
                            benign_corpus=True)
    assert seen == {"benign_corpus": True}


@pytest.mark.parametrize("args", [{"va": True, "length": 16}, {"va": "4198400", "length": 16},
                                  {"va": 4198400, "length": "16"}])
def test_ghidra_disasm_refuses_a_window_that_is_not_an_int(setup, args):
    # FastMCP's lax mode would turn True into 1 and "16" into 16 before the wrapper saw them.
    from mcp.server.fastmcp.exceptions import ToolError

    cfg, transport, case_mgr, _tmp = setup
    server = mcp_server.create_server(cfg, transport, case_mgr)
    with pytest.raises(ToolError):
        asyncio.run(server.call_tool("ghidra_disasm", {"sha256": HASH, **args}))


def test_ghidra_disasm_accepts_an_int_window(setup):
    cfg, transport, case_mgr, _tmp = setup
    mcp_server.op_init_case(transport, case_mgr, HASH)
    server = mcp_server.create_server(cfg, transport, case_mgr)
    asyncio.run(server.call_tool("ghidra_disasm", {"sha256": HASH, "va": 0x401000, "length": 16}))


def _custom_decode_logs(transport, case, result):
    src = "def decode(data, params):\n    return data\n"
    spec = {"steps": [{"custom": {"name": "unfold", "source": src, "params": {}}}],
            "ranges": [{"length": 4}]}
    transport.write_text(f"{case.tool_logs}/decode_spec_0123456789abcdef.json", json.dumps(spec))
    transport.write_text(f"{case.tool_logs}/decode_blob_0123456789abcdef.json", result)
    return custom_step.source_sha256(src)[:12]


def test_write_report_warns_on_an_unnamed_custom_decoder(setup):
    transport, case_mgr, case = _case_at(setup, {"verdict": _VERDICT})
    prefix = _custom_decode_logs(transport, case, json.dumps({"sha256": "ab" * 32}))

    out = mcp_server.op_write_report(transport, case_mgr, HASH, _REPORT)

    [warning] = [w for w in out["warnings"] if prefix in w]
    assert "run-written, unreviewed" in warning


def test_write_report_is_quiet_when_the_report_names_the_custom_decoder(setup):
    transport, case_mgr, case = _case_at(setup, {"verdict": _VERDICT})
    prefix = _custom_decode_logs(transport, case, json.dumps({"sha256": "ab" * 32}))

    out = mcp_server.op_write_report(
        transport, case_mgr, HASH, _REPORT + f"run-written, unreviewed: unfold ({prefix})\n")

    assert "warnings" not in out


def test_write_report_ignores_a_failed_custom_decode_and_garbage_logs(setup):
    transport, case_mgr, case = _case_at(setup, {"verdict": _VERDICT})
    _custom_decode_logs(transport, case, json.dumps({"error": "boom"}))
    transport.write_text(f"{case.tool_logs}/decode_spec_ffffffffffffffff.json", "{not json")

    assert "warnings" not in mcp_server.op_write_report(transport, case_mgr, HASH, _REPORT)


def test_write_report_reads_each_decode_log_once(setup, monkeypatch):
    transport, case_mgr, case = _case_at(setup, {"verdict": _VERDICT})
    _custom_decode_logs(transport, case, json.dumps({"sha256": "ab" * 32}))
    reads = []
    real_read = transport.read_text
    monkeypatch.setattr(transport, "read_text", lambda path: reads.append(path) or real_read(path))

    mcp_server.op_write_report(transport, case_mgr, HASH, _REPORT)

    logs = [p for p in reads if "/tool-logs/decode_" in p]
    assert len(logs) == 2 and len(set(logs)) == 2


def test_write_report_skips_an_unreadable_decode_log(setup, monkeypatch):
    transport, case_mgr, case = _case_at(setup, {"verdict": _VERDICT})
    _custom_decode_logs(transport, case, json.dumps({"sha256": "ab" * 32}))
    real_read = transport.read_text

    def read_text(path):
        if "/tool-logs/decode_blob_" in path:
            raise OSError("unreadable")
        return real_read(path)

    monkeypatch.setattr(transport, "read_text", read_text)
    assert "warnings" not in mcp_server.op_write_report(transport, case_mgr, HASH, _REPORT)


def test_write_report_still_flags_a_custom_decode_whose_logs_are_oversize(setup, monkeypatch):
    transport, case_mgr, case = _case_at(setup, {"verdict": _VERDICT})
    prefix = _custom_decode_logs(transport, case, json.dumps({"sha256": "ab" * 32}))
    monkeypatch.setattr(mcp_server, "MAX_ARTIFACT_BYTES", 16)

    out = mcp_server.op_write_report(transport, case_mgr, HASH, _REPORT)

    assert any(prefix in w for w in out["warnings"])
