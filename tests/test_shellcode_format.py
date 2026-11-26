"""A shellcode child gets shellcode-aware tool flags; a PE gets exactly today's argv."""

import json

import pytest

from core.runner import mcp_server
from core.runner.casedir import CaseManager
from core.runner.tools import capa_yara, find_blobs, strings_floss, triage
from core.runner.transport import LocalTransport, Result

from conftest import SAMPLE, make_cfg

SC = "d" * 64


@pytest.mark.parametrize("fmt", ["sc32", "sc64"])
def test_floss_and_capa_get_the_shellcode_format(fmt):
    cfg = make_cfg()
    assert strings_floss.build_floss_argv(cfg, SAMPLE, sample_format=fmt) == [
        "floss.exe", "-j", "--format", fmt, SAMPLE]
    assert capa_yara.build_capa_argv(cfg, SAMPLE, sample_format=fmt) == [
        "capa.exe", "-j", "-f", fmt, SAMPLE]


def test_find_blobs_raw_skips_the_section_parse():
    assert find_blobs.build_argv(make_cfg(), SAMPLE, raw=True)[-1] == "--raw"


class _Fs(LocalTransport):
    def __init__(self):
        self.ran = []

    def run(self, argv, *, timeout=None):
        self.ran.append(list(argv))
        joined = " ".join(argv)
        outs = {
            "hash_helper.py": json.dumps({"md5": "m", "sha1": "s", "sha256": SC, "entropy": 6.1}),
            "diec.exe": json.dumps({"detects": [{"values": [
                {"type": "Library", "name": ".NET", "version": "4.0"}]}]}),
            "sigcheck.exe": "  Verified:\tUnsigned",
            "strings.exe": "x\n", "floss.exe": "x\n", "capa.exe": json.dumps({"rules": {}}),
            "find_blobs.py": json.dumps({"candidates": [], "window": 4096, "min_entropy": 7.4,
                                         "partial_errors": []}),
        }
        for k, v in outs.items():
            if k in joined:
                return Result(0, v, "")
        return Result(0, "", "")


@pytest.fixture
def sc_case(tmp_path):
    t = _Fs()
    mgr = CaseManager(t, str(tmp_path))
    case = mgr.resolve_or_create(SC)
    t.write_text(case.sample_path, "\xb8\x01")
    state = mcp_server.op_read_state(t, mgr, SC)
    state["lineage"].update({"format": "sc64", "entry": 0, "parent": {
        "sha256": "a" * 64, "case": "001-aaaaaaaaaaaa", "method": "decode", "source": {}}})
    mcp_server._write_state(t, case, state)
    return t, mgr, case


@pytest.fixture
def pe_case(tmp_path):
    t = _Fs()
    mgr = CaseManager(t, str(tmp_path))
    case = mgr.resolve_or_create(SC)
    t.write_text(case.sample_path, "MZ")
    return t, mgr, case


def test_op_analyze_passes_the_format_to_format_aware_wrappers(sc_case):
    t, mgr, _ = sc_case
    mcp_server.op_analyze(strings_floss, make_cfg(), t, mgr, SC)
    mcp_server.op_analyze(capa_yara, make_cfg(), t, mgr, SC)
    assert any(a[:4] == ["floss.exe", "-j", "--format", "sc64"] for a in t.ran)
    assert any(a[:4] == ["capa.exe", "-j", "-f", "sc64"] for a in t.ran)


def test_triage_routes_shellcode_to_native(sc_case):
    t, mgr, _ = sc_case
    out = mcp_server.op_analyze(triage, make_cfg(), t, mgr, SC)
    assert out["triage_results"]["routing"] == "native"


def test_triage_routes_the_same_diec_output_by_compiler_for_a_pe(pe_case):
    t, mgr, _ = pe_case
    out = mcp_server.op_analyze(triage, make_cfg(), t, mgr, SC)
    assert out["triage_results"]["routing"] == "dotnet"


def test_pe_info_does_not_apply_and_says_so(sc_case):
    t, mgr, _ = sc_case
    out = mcp_server.op_analyze(mcp_server.peinfo, make_cfg(), t, mgr, SC)
    assert "not_applicable" in out and "sc64" in out["not_applicable"]
    assert t.ran == []


def test_dotnet_decompile_is_refused_on_shellcode(sc_case):
    t, mgr, _ = sc_case
    out = mcp_server.op_analyze(mcp_server.dotnet, make_cfg(), t, mgr, SC)
    assert "error" in out and t.ran == []


def test_find_blobs_scans_shellcode_raw(sc_case):
    t, mgr, _ = sc_case
    mcp_server.op_find_blobs(make_cfg(), t, mgr, SC)
    assert t.ran[-1][-1] == "--raw"


def test_decode_blob_on_shellcode_takes_offset_not_va(sc_case):
    t, mgr, _ = sc_case
    out = mcp_server.op_decode(make_cfg(), t, mgr, SC, va=0x401000, length=4)
    assert out["ok"] is False and "offset" in out["error"]
    out = mcp_server.op_decode(make_cfg(), t, mgr, SC,
                               ranges=[{"va": 0x401000, "length": 4}])
    assert out["ok"] is False and "offset" in out["error"]


@pytest.mark.parametrize("wrapper,needle", [
    (strings_floss, "--format"),
    (capa_yara, "-f"),
])
def test_pe_case_analyze_argv_has_no_format_flag(pe_case, wrapper, needle):
    t, mgr, _ = pe_case
    mcp_server.op_analyze(wrapper, make_cfg(), t, mgr, SC)
    tool = {"--format": "floss.exe", "-f": "capa.exe"}[needle]
    assert [a for a in t.ran if a[0] == tool] and all(
        needle not in a for a in t.ran if a[0] == tool)


def test_pe_case_find_blobs_argv_has_no_raw(pe_case):
    t, mgr, _ = pe_case
    mcp_server.op_find_blobs(make_cfg(), t, mgr, SC)
    assert "--raw" not in t.ran[-1]
