"""End-to-end check against the REAL VM with a BENIGN sample.

Not a pytest test: the suite is offline and VM-free by design. This is the
counterpart the offline tests cannot be - it drives `triage` / `peinfo` /
`extract_strings` / `find_blob_candidates` / `yara_test` / the chain and batch
`decode_blob` (incl. the custom step: a rolling xor checked against the built-in, a busy
loop checked against the call budget) / `extract_child` (a shellcode child, indexed by Ghidra) /
`upx_unpack` (when a UPX-packed benign binary is on the VM) through the real
runner -> validate -> SSH transport -> parse path, validates every state patch
against `AnalysisState`, checks all three yara_test outcomes (a compile failure
and a clean miss are byte-identical on stdout), and asserts the host-clean
invariant by checking that `pull_report` pulled no binary.

Run it for **every change that touches a parser**. The offline tests prove the
mapping; only the real tools prove the shape. The phase-5 run of this script
found three data defects no hand-written fixture could reach: a build date in
2074 from a reproducible-build `TimeDateStamp`, the pipeline reporting its own
case directory as a dropped-file indicator (FLOSS echoes its input path), and
`http://%s/%s` ranking as a C2 indicator.

    uv run python scripts/vm_e2e_check.py [path-to-benign-PE-on-the-VM]

Exits non-zero on any schema rejection or host-clean violation. Requires
`config/runner.toml` pointing at a reachable VM with the helpers deployed
(docs/PREFLIGHT.md). FLOSS dominates the runtime - it took minutes at 3 GB RSS
on a 1.2 MB system DLL - so prefer a small binary.
"""

import json
import os
import sys
import time

from core.runner import mcp_server
from core.runner.config import load_config
from core.runner.casedir import CaseManager
from core.runner.state import AnalysisState
from core.runner.tools import peinfo, strings_floss, triage
from core.runner.transport import TEXT_ARTIFACT_EXT, SSHTransport
from core.runner.vmtools.custom_step import source_sha256

# A benign, signed, Microsoft-shipped PE already on the VM. Never a sample.
# x64 on both VM layouts: System32 is ARM64 on Windows 11 ARM, which FLOSS
# cannot load and extract_child cannot carve as sc64.
DEFAULT_BENIGN = "C:/tools/sysinternals/strings64.exe"

ROLLING_XOR_NAME = "e2e_rolling_xor"
ROLLING_XOR_SOURCE = """def decode(data, params):
    key = bytes.fromhex(params["key"])
    out = bytearray(len(data))
    for i in range(len(data)):
        out[i] = data[i] ^ key[i % len(key)]
    return bytes(out)
"""
BUSY_NAME = "e2e_busy_loop"
BUSY_LOOP_SOURCE = """def decode(data, params):
    n = 0
    while True:
        n = n + 1
"""
CUSTOM_JOB = {"active_processes": 1, "memory_bytes": 1073741824, "kill_on_close": True}
BUDGET_WALL_S = 70.0


def custom_step_failures(decode, clock=time.monotonic) -> list[str]:
    """Check the custom decode step on the real VM. *decode*(transforms) -> op_decode result.

    The expected output comes from the built-in repeating xor over the same range, so the
    host never needs the sample bytes.
    """
    key = "01020304"
    params = {"key": key}
    step = {"custom": {"name": ROLLING_XOR_NAME, "source": ROLLING_XOR_SOURCE, "params": params}}
    failures: list[str] = []
    got, ref = decode([step]), decode([{"xor": key}])
    if not got["ok"] or not ref["ok"]:
        failures.append(f"custom decode: custom={got['error']!r} builtin={ref['error']!r}")
    else:
        data = got["data"]
        if data["sha256"] != ref["data"]["sha256"]:
            failures.append(f"custom decode: sha256 {data['sha256']} differs from the "
                            f"built-in xor {ref['data']['sha256']}")
        echo = [{"custom": {"name": ROLLING_XOR_NAME,
                            "source_sha256": source_sha256(ROLLING_XOR_SOURCE), "params": params}}]
        if data["source"]["transform"] != echo:
            failures.append(f"custom decode: echo {data['source']['transform']} != {echo}")
        if data["source"].get("custom_job") != CUSTOM_JOB:
            failures.append(f"custom decode: custom_job {data['source'].get('custom_job')} "
                            f"!= {CUSTOM_JOB}")

    busy = {"custom": {"name": BUSY_NAME, "source": BUSY_LOOP_SOURCE, "params": {}}}
    start = clock()
    out = decode([busy])
    elapsed = clock() - start
    if out["ok"] or "budget" not in (out["error"] or ""):
        failures.append(f"busy-loop decoder did not hit the call budget: {out}")
    elif elapsed > BUDGET_WALL_S:
        failures.append(f"budget error took {elapsed:.0f} s, over {BUDGET_WALL_S:.0f} s")
    return failures


def _place_sample(cfg, transport, case_mgr, vm_path: str) -> str:
    sha256 = transport.run([
        cfg.paths.tools.get("python", "python"), "-c",
        "import hashlib,sys;"
        "print(hashlib.sha256(open(sys.argv[1],'rb').read()).hexdigest())",
        vm_path,
    ]).stdout.strip()
    if len(sha256) != 64:
        print(f"could not hash {vm_path} on the VM: {sha256!r}")
        return ""
    info = mcp_server.op_init_case(transport, case_mgr, sha256)
    case = case_mgr.resolve_or_create(sha256)
    print(f"sample: {vm_path}\nsha256: {sha256}\n"
          f"case: {case.root} (sample_present: {info['sample_present']})")
    if not info["sample_present"]:
        # Defanged as <sha256>.bin by the case layout; copied, never executed.
        transport.run(["cmd", "/c", "copy", "/y",
                       vm_path.replace("/", "\\"),
                       case.sample_path.replace("/", "\\")])
        if not mcp_server.op_init_case(
            transport, case_mgr, sha256
        )["sample_present"]:
            print("failed to place the sample")
            return ""
    return sha256


def main(argv: list[str]) -> int:
    benign = argv[1] if len(argv) > 1 else DEFAULT_BENIGN

    cfg = load_config("config/runner.toml")
    t = cfg.transport
    transport = SSHTransport(t.host, t.user, t.key_path, t.port)

    case_mgr = CaseManager(transport, cfg.paths.vm_case_root)
    sha256 = _place_sample(cfg, transport, case_mgr, benign)
    if not sha256:
        return 2
    case = case_mgr.resolve_or_create(sha256)

    failures: list[str] = []
    for name, mod in (("triage", triage), ("peinfo", peinfo),
                      ("extract_strings", strings_floss)):
        print(f"\n--- {name} ---")
        patch = mod.run(cfg, transport, case, case.sample_path)
        try:
            AnalysisState.model_validate(patch)
        except Exception as exc:
            failures.append(f"{name}: schema rejected its own patch: {exc}")
            continue
        mcp_server.op_update_state(transport, case_mgr, sha256, patch)
        print(json.dumps(patch, indent=1, ensure_ascii=False)[:1200])

    # --- the question-answering tools: they parse real tool output too ----- #
    print("\n--- find_blob_candidates ---")
    blobs = mcp_server.op_find_blobs(cfg, transport, case_mgr, sha256)
    if not blobs["ok"]:
        failures.append(f"find_blob_candidates: {blobs['error']}")
    else:
        for c in blobs["data"]["candidates"]:
            print(f"  {c['reason']:22} off={c['offset']:#08x} "
                  f"len={c['length']:#07x} H={c['entropy']:.3f} in={c['location']!r}")
        for w in blobs["warnings"]:
            print(f"  warn: {w[:100]}")

    print("\n--- yara_test ---")
    # Three outcomes, three different findings. All three are checked, because
    # a compile failure and a clean miss are byte-identical on stdout.
    probes = {
        "fires": (
            'rule E2E_Fires {\n'
            '  meta:\n    severity = "low"\n'
            '  strings:\n    $mz = { 4D 5A }\n'
            '  condition:\n    $mz at 0\n}\n'
        ),
        "misses": (
            'rule E2E_Misses {\n'
            '  strings:\n    $x = "zzz_absent_zzz"\n'
            '  condition:\n    $x\n}\n'
        ),
        "broken": "rule E2E_Broken { strings: $a = notaquote condition: $a }\n",
        "include refused": 'include "index.yar"\nrule R { condition: true }',
    }
    expected = {
        "fires": (True, True, True),
        "misses": (True, True, False),
        "broken": (False, False, False),
        "include refused": (False, None, None),
    }
    for label, rule in probes.items():
        out = mcp_server.op_yara_test(cfg, transport, case_mgr, sha256, rule)
        d = out["data"] or {}
        got = (out["ok"], d.get("compiled"), d.get("matched"))
        print(f"  {label:17} ok={out['ok']!s:5} compiled={d.get('compiled')!s:5} "
              f"matched={d.get('matched')!s:5}")
        if got != expected[label]:
            failures.append(f"yara_test {label}: expected {expected[label]}, got {got}")

    state = mcp_server.op_read_state(transport, case_mgr, sha256)
    print("\n=== merged state ===")
    for block in ("sample_metadata", "triage_results"):
        print(f"{block}: {json.dumps(state[block], ensure_ascii=False)}")
    print("indicators with content:",
          sorted(k for k, v in state["indicators"].items() if v))

    print("\n=== ranked signals (top 12) ===")
    for r in mcp_server.op_rank(transport, case_mgr, sha256)[:12]:
        print(f"  {r['score']:>2}  {r['category']:<20} {str(r['signal'])[:60]}")

    print("\n--- decode_blob chain + batch ---")
    batch = mcp_server.op_decode(cfg, transport, case_mgr, sha256,
                                 ranges=[{"offset": 0, "length": 16},
                                         {"offset": 16, "length": 16}],
                                 transforms=[{"xor": "00"}, {"reverse": True}])
    if (not batch["ok"] or len(batch["data"]["results"]) != 2
            or any("error" in r for r in batch["data"]["results"])):
        failures.append(f"batch decode: {batch}")

    print("\n--- custom decode step (rolling xor, then a busy loop against the budget) ---")
    failures += custom_step_failures(
        lambda transforms: mcp_server.op_decode(
            cfg, transport, case_mgr, sha256, offset=0, length=64, transforms=transforms))

    print("\n--- extract_child (sc64 from real code at the entry point) ---")
    pe_raw = json.loads(transport.read_text(f"{case.tool_logs}/peinfo_raw.json"))
    entry_rva = pe_raw["entry_point"]
    entry_off = next((s["raw_offset"] + entry_rva - s["virtual_address"]
                      for s in pe_raw["sections"]
                      if s["virtual_address"] <= entry_rva < s["virtual_address"] + s["raw_size"]),
                     None)
    if pe_raw.get("machine") != "0x8664" or entry_off is None or entry_off < 0x10:
        failures.append(f"cannot derive an x64 entry file offset: machine={pe_raw.get('machine')}, "
                        f"entry_rva={entry_rva:#x}, offset={entry_off}")
    else:
        child_out = mcp_server.op_extract_child(cfg, transport, case_mgr, sha256, format="sc64",
                                                offset=entry_off - 0x10, length=0x200, entry=0x10)
        if not child_out["ok"]:
            failures.append(f"extract_child: {child_out['error']}")
        else:
            child_sha = child_out["child"]["sha256"]
            g = mcp_server.op_analyze(mcp_server.ghidra, cfg, transport, case_mgr, child_sha)
            child_case = case_mgr.resolve_or_create(child_sha)
            funcs = json.loads(transport.read_text(f"{child_case.decompilation}/functions.json")
                               or "[]")
            print(f"  child {child_sha[:12]}: {len(funcs)} function(s)")
            at_entry = [f for f in funcs if int(f["entry"].split(":")[-1], 16) == 0x10]
            if not at_entry:
                failures.append(f"shellcode child has no function at entry 0x10: "
                                f"{[f['entry'] for f in funcs][:5]} {g.get('critical_alerts')}")

    upx_sample = "C:/agent-helpers/e2e/where_upx.exe"
    if transport.exists(upx_sample):
        print("\n--- upx_unpack ---")
        upx_sha = _place_sample(cfg, transport, case_mgr, upx_sample)
        if not upx_sha:
            failures.append("upx_unpack: could not place the packed sample")
        else:
            up = mcp_server.op_upx_unpack(cfg, transport, case_mgr, upx_sha)
            if not up["ok"] or up["child"]["format"] != "pe":
                failures.append(f"upx_unpack: {up}")
            else:
                print(f"  unpacked child {up['child']['sha256'][:12]}")

    pulled = mcp_server.op_pull_report(
        transport, case_mgr, cfg.paths.host_pull_dir, sha256)
    # The host-clean invariant, asserted rather than assumed.
    binaries = [p for p in pulled["pulled"]
                if not p.lower().endswith(tuple(TEXT_ARTIFACT_EXT))]
    print(f"\npulled {len(pulled['pulled'])} artifacts; non-text: {binaries}")
    if binaries:
        failures.append(f"HOST-CLEAN VIOLATION: non-text artifacts pulled: {binaries}")
    for c in pulled.get("children", []):
        for root, _dirs, files in os.walk(c["host_dir"]):
            bad = [f for f in files if not f.lower().endswith(tuple(TEXT_ARTIFACT_EXT))]
            if bad:
                failures.append(f"HOST-CLEAN VIOLATION in child {c['case']}: {bad}")

    print("\nFAILURES:", failures or "none")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
