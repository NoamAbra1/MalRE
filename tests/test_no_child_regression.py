"""A case with no children behaves exactly as it did before the payload-chain slice.

Pinned against the code as it stood before the slice (spec section "Invariant: a
case with no children behaves exactly as today"). Never edit a literal here to make
a later change pass: a change that breaks one has broken the invariant.
"""

import json

import pytest

from core.runner import mcp_server
from core.runner.casedir import CaseManager
from core.runner.state import AnalysisState
from core.runner.tools import (
    capa_yara, decode_blob, dotnet, find_blobs, ghidra, peinfo, strings_floss, triage,
)
from core.runner.transport import LocalTransport, Result

from conftest import SAMPLE, FakeCase, FakeTransport, make_cfg

HASH = "c" * 64
CASE = "C:/cases/001-aaaaaaaaaaaa"

PE_ARGV = {
    "hash": (lambda cfg: triage.build_hash_argv(cfg, SAMPLE),
             ["python", "C:/agent-helpers/hash_helper.py", SAMPLE]),
    "diec": (lambda cfg: triage.build_diec_argv(cfg, SAMPLE), ["diec.exe", "-j", SAMPLE]),
    "sigcheck": (lambda cfg: triage.build_sigcheck_argv(cfg, SAMPLE),
                 ["sigcheck.exe", "-accepteula", "-nobanner", "-a", SAMPLE]),
    "strings": (lambda cfg: strings_floss.build_strings_argv(cfg, SAMPLE),
                ["strings.exe", "-accepteula", "-nobanner", SAMPLE]),
    "floss": (lambda cfg: strings_floss.build_floss_argv(cfg, SAMPLE), ["floss.exe", "-j", SAMPLE]),
    "capa": (lambda cfg: capa_yara.build_capa_argv(cfg, SAMPLE), ["capa.exe", "-j", SAMPLE]),
    "yara": (lambda cfg: capa_yara.build_yara_argv(cfg, SAMPLE),
             ["yara64.exe", "-s", "-m", "C:/agent-helpers/yara/index.yar", SAMPLE]),
    "peinfo": (lambda cfg: peinfo.build_argv(cfg, SAMPLE),
               ["python", "C:/agent-helpers/peinfo_helper.py", SAMPLE]),
    "dotnet": (lambda cfg: dotnet.build_argv(cfg, SAMPLE), ["ilspycmd", SAMPLE]),
    "find_blobs": (lambda cfg: find_blobs.build_argv(cfg, SAMPLE),
                   ["python", "C:/agent-helpers/find_blobs.py", SAMPLE]),
    "ghidra": (
        lambda cfg: ghidra.build_argv(
            cfg, SAMPLE, project_dir=f"{CASE}/ghidra_proj", project_name="proj",
            script_dir="C:/agent-helpers", out_dir=f"{CASE}/decompilation",
            api_list_path=f"{CASE}/hi_sev_apis.txt",
        ),
        ["C:/ghidra/support/analyzeHeadless.bat", f"{CASE}/ghidra_proj", "proj",
         "-import", SAMPLE, "-overwrite", "-scriptPath", "C:/agent-helpers",
         "-postScript", "GhidraExport.java", f"{CASE}/decompilation",
         f"{CASE}/hi_sev_apis.txt"],
    ),
}


@pytest.mark.parametrize("build,expected", PE_ARGV.values(), ids=PE_ARGV)
def test_a_pe_sample_gets_todays_argv(build, expected):
    assert build(make_cfg()) == expected


def test_a_single_transform_decode_is_unchanged():
    t = FakeTransport({"decode_blob.py": json.dumps({"sha256": "x"})})

    out = decode_blob.run(make_cfg(), t, FakeCase(), SAMPLE, offset=0x10, length=0x20, xor="ff")

    assert t.ran == [["python", "C:/agent-helpers/decode_blob.py", SAMPLE,
                      "--offset", "0x10", "--len", "0x20", "--xor", "ff", "--head", "256"]]
    assert list(t.written) == [f"{CASE}/tool-logs/decode_blob_off10_20_xor_ff.json"]
    assert out == {"ok": True, "error": None, "data": {"sha256": "x"}}


class _Fs(LocalTransport):
    def __init__(self, responses):
        self.responses = responses
        self.ran: list[list[str]] = []

    def run(self, argv, *, timeout=None):
        self.ran.append(list(argv))
        joined = " ".join(argv)
        for key, out in self.responses.items():
            if key in joined:
                return Result(0, out, "")
        return Result(0, "", "")


@pytest.fixture
def fs(tmp_path):
    t = _Fs({
        "hash_helper.py": json.dumps({"md5": "m", "sha1": "s", "sha256": HASH, "entropy": 5.0}),
        "diec.exe": json.dumps({"detects": []}),
        "sigcheck.exe": "  Verified:\tUnsigned",
        "strings.exe": "hello world\n",
        "floss.exe": "hello world\n",
        "capa.exe": json.dumps({"rules": {}}),
    })
    mgr = CaseManager(t, str(tmp_path))
    case = mgr.resolve_or_create(HASH)
    t.write_text(case.sample_path, "MZ benign")
    return t, mgr, case, tmp_path


@pytest.mark.parametrize("wrapper,keys", [
    (triage, ("hash_helper.py", "diec.exe", "sigcheck.exe")),
    (strings_floss, ("strings.exe", "floss.exe")),
    (capa_yara, ("capa.exe", "yara64.exe")),
], ids=["triage", "extract_strings", "capa_yara_scan"])
def test_op_analyze_runs_todays_argv_for_a_childless_case(fs, wrapper, keys):
    t, mgr, case, _ = fs
    cfg = make_cfg()

    mcp_server.op_analyze(wrapper, cfg, t, mgr, HASH)

    expected = {
        "hash_helper.py": triage.build_hash_argv(cfg, case.sample_path),
        "diec.exe": triage.build_diec_argv(cfg, case.sample_path),
        "sigcheck.exe": triage.build_sigcheck_argv(cfg, case.sample_path),
        "strings.exe": strings_floss.build_strings_argv(cfg, case.sample_path),
        "floss.exe": strings_floss.build_floss_argv(cfg, case.sample_path),
        "capa.exe": capa_yara.build_capa_argv(cfg, case.sample_path),
        "yara64.exe": capa_yara.build_yara_argv(cfg, case.sample_path),
    }
    assert t.ran == [expected[k] for k in keys]


def test_a_state_file_from_before_the_slice_loads_unchanged():
    old = AnalysisState(
        current_stage="HYPOTHESES",
        critical_alerts=["an alert"],
        hypotheses=[{"title": "h", "confidence": "low"}],
    ).model_dump()
    old.pop("lineage", None)

    loaded = AnalysisState(**json.loads(json.dumps(old))).model_dump()

    assert {k: loaded[k] for k in old} == old
    assert set(loaded) - set(old) <= {"lineage"}
    assert loaded.get("lineage") in (
        None, {"format": "pe", "entry": 0, "parent": None, "children": []},
    )


def test_pull_report_for_a_childless_case_returns_todays_keys(fs):
    t, mgr, _case, tmp = fs

    out = mcp_server.op_pull_report(t, mgr, str(tmp / "host"), HASH)

    assert set(out) == {"host_dir", "pulled", "untraced_sample_functions",
                        "open_hypotheses", "warnings"}
    assert len(out["warnings"]) == 1
    assert out["warnings"][0].startswith("current_stage is 'INITIALIZATION'")


def test_write_report_for_a_childless_case_accepts_benign_as_today(fs):
    t, mgr, case, _ = fs
    mcp_server.op_update_state(t, mgr, HASH, {"verdict": {"label": "BENIGN", "confidence": "high"}})

    out = mcp_server.op_write_report(t, mgr, HASH, "# EXECUTIVE SUMMARY\n- **Verdict**: BENIGN\n")

    assert set(out) == {"report_path", "state"}
    assert out["state"]["current_stage"] == "COMPLETE"
