"""End-to-end spine test using the LOCAL transport on a BENIGN file.

This exercises the real plumbing — case-dir creation, a real subprocess tool
(the hash helper), state persistence, and the host-clean artifact pull — without
a VM and without any malware. The tool-specific e2e (diec/capa/Ghidra) runs on
the VM and is covered by docs/SETUP-VM.md's verification checklist.
"""

import hashlib
import json
import sys
from pathlib import Path

from core.runner import mcp_server, runner
from core.runner.casedir import CaseManager
from core.runner.tools import triage
from core.runner.transport import LocalTransport

from conftest import make_cfg

VMTOOLS = (Path(__file__).resolve().parents[1] / "core" / "runner" / "vmtools").as_posix()


def test_local_pipeline_spine(tmp_path):
    transport = LocalTransport()
    cfg = make_cfg(
        tools={"python": sys.executable},
        vm_helpers_dir=VMTOOLS,
        host_pull_dir=str(tmp_path / "host_pull"),
    )
    case_mgr = CaseManager(transport, str(tmp_path / "cases"))

    # A benign sample, defanged as <sha256>.bin.
    data = b"MZ benign test content for the pipeline spine"
    sha256 = hashlib.sha256(data).hexdigest()

    info = mcp_server.op_init_case(transport, case_mgr, sha256)
    assert info["sample_present"] is False
    Path(info["sample_path"]).write_bytes(data)
    assert mcp_server.op_init_case(transport, case_mgr, sha256)["sample_present"] is True

    case = case_mgr.resolve_or_create(sha256)

    # Run the REAL hash helper as a subprocess through the guarded runner.
    argv = triage.build_hash_argv(cfg, case.sample_path)
    res = runner.run_tool(cfg, transport, "triage", argv, case.sample_path)
    parsed = triage.parse_hash(res.stdout)
    assert parsed["sha256"] == sha256  # the tool agrees with our hash

    # Persist a schema-shaped patch and read it back.
    mcp_server.op_update_state(
        transport, case_mgr, sha256,
        {"triage_results": {"entropy": parsed["entropy"]}, "current_stage": "TRIAGE"},
    )
    state = mcp_server.op_read_state(transport, case_mgr, sha256)
    assert state["current_stage"] == "TRIAGE"

    # Write a text + a binary artifact into the case, then pull: text only.
    transport.write_text(f"{case.tool_logs}/triage_hash_raw.txt", res.stdout)
    Path(case.sample_path).write_bytes(data)  # the .bin must NOT be pulled
    out = mcp_server.op_pull_report(transport, case_mgr, cfg.paths.host_pull_dir, sha256)
    assert any(p.endswith("triage_hash_raw.txt") for p in out["pulled"])
    assert not any(p.endswith(".bin") for p in out["pulled"])
    # CURRENT_STATE.json is text and comes back too.
    assert any(p.endswith("CURRENT_STATE.json") for p in out["pulled"])
