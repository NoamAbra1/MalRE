"""Ghidra headless indexing wrapper.

Runs ``analyzeHeadless`` on the VM, imports the sample, and executes the
``GhidraExport.java`` post-script which writes a structured function index
(``functions.json``, ``coverage.json``) plus a ranked subset of decompiled C
files to *out_dir*. The Ghidra project is kept (no ``-deleteProject``) so
Phase B query tools can reopen it cheaply. The post-script is Java because
Ghidra 12 removed the embedded Jython; Ghidra compiles ``.java`` scripts on
the fly.

Wrapper contract (mirror strings_floss.py):
  * ``build_argv(cfg, sample_path, *, project_dir, project_name, script_dir,
    out_dir, api_list_path)`` - pure; must pass
    validate.assert_safe_command("ghidra", ...).
  * ``parse(stdout) -> dict``  — pure; derives only what the stdout contains.
  * ``summarize_index(coverage, functions) -> dict`` - pure; folds the index
    JSON into a state-patch fragment.
  * ``run(cfg, transport, case, sample_path) -> dict`` — orchestration.
"""

from __future__ import annotations

import re

from .. import runner

# Origins that count as the sample's own code. "unknown" belongs here because
# only GhidraExport's GoLangHint ever returns "sample": MsvcLangHint returns
# "stdlib" or nothing, and detectHint returns null outright for Delphi, Rust,
# MinGW, VB6 and every packed binary. Measured on a stripped MSVC binary,
# origin sample=0 and unknown=89 - so a "sample"-only filter here can never fire
# and reports a clean bill of health no matter how much of the sample went
# undecompiled or unread. "unknown" is the classifier's documented fail-open
# bucket; an unattributed function is the sample's until shown otherwise.
#
# mcp_server imports this rather than keeping its own copy: the two must agree
# about what counts as the sample's code, and two sets would drift.
UNATTRIBUTED_ORIGINS = frozenset({"sample", "unknown"})

# shortcut: calibrated on two samples only - benign case 003 (0.09% orphan code, 5 runtime-stub
# jumps) and case 005 (41%, 390 jumps); recalibrate once the regression set (W8) exists.
ORPHAN_CODE_ALERT_RATIO = 0.01
SAMPLE_JUMP_ALERT_COUNT = 20
_HOLE_COUNTS = ("exec_bytes", "in_function_bytes", "orphan_instruction_bytes",
                "undefined_code_bytes")


def _count(value) -> int:
    try:
        return max(int(value), 0)
    except (TypeError, ValueError):
        return 0


def _control_flow_holes(coverage: dict) -> dict | None:
    """The post-script's hole scan, normalized; None when it did not run.

    None, not zeros: an older GhidraExport.java or a scan phase that threw measured
    nothing, and zeros would read as "no code outside functions".
    """
    raw = coverage.get("control_flow_holes")
    if not isinstance(raw, dict):
        return None
    by_origin = raw.get("unresolved_jumps_by_origin")
    by_origin = ({str(k): _count(v) for k, v in by_origin.items()}
                 if isinstance(by_origin, dict) else {})
    regions = raw.get("regions") if isinstance(raw.get("regions"), list) else []
    out = {k: _count(raw.get(k)) for k in _HOLE_COUNTS}
    out["unresolved_jumps"] = sum(by_origin.values())
    out["unresolved_jumps_in_sample_code"] = sum(
        n for origin, n in by_origin.items() if origin in UNATTRIBUTED_ORIGINS or origin == "none")
    out["truncated"] = bool(raw.get("truncated"))
    out["largest_regions"] = [f"{r.get('start')} ({_count(r.get('length'))} bytes, {r.get('kind')})"
                              for r in regions[:5] if isinstance(r, dict)]
    return out

_DECOMP_RE = re.compile(r"Decompiling\s+(\S+)", re.IGNORECASE)
_FUNC_COUNT_RE = re.compile(r"(\d+)\s+functions?\s+(?:found|analyzed|decompiled)", re.IGNORECASE)
_ERROR_RE = re.compile(r"ERROR\s+(.+)", re.IGNORECASE)
_SKIPPED_RE = re.compile(r"GhidraExport:\s+SKIPPED\s+(.+?)\s+\(exceeded", re.IGNORECASE)
# The post-script prints this only after the export loop completes. analyzeHeadless
# exits 0 even when the post-script throws or fails to compile, so this line - not the
# returncode - is the only positive evidence the decompilation actually happened.
_DONE_RE = re.compile(r"GhidraExport:\s+done\s+-\s+\d+\s+function", re.IGNORECASE)
_ORIGIN_RE = re.compile(r"GhidraExport:\s+origin\s+sample=(\d+)", re.IGNORECASE)
_PROCESSORS = {"sc32": "x86:LE:32:default", "sc64": "x86:LE:64:default"}
_RAW_ENTRY_RE = re.compile(r"RawEntry:\s+entry at", re.IGNORECASE)
_API_SITES_RE = re.compile(
    r"GhidraExport:\s+(\d+)\s+dynamic API resolution site\(s\)", re.IGNORECASE
)


def build_argv(
    cfg,
    sample_path: str,
    *,
    project_dir: str,
    project_name: str,
    script_dir: str,
    out_dir: str,
    api_list_path: str,
    sample_format: str = "pe",
    entry: int = 0,
) -> list[str]:
    """Build the analyzeHeadless argv for the indexing pass.

    The project is deliberately NOT deleted: Phase B query tools reopen it with
    -process -noanalysis, which is only cheap because the analysis survives.
    -overwrite replaces that retained program on a re-run, which otherwise fails
    with "Found conflicting program file in project".
    """
    argv = [cfg.paths.tools["ghidra"], project_dir, project_name,
            "-import", sample_path, "-overwrite"]
    if sample_format != "pe":
        argv += ["-loader", "BinaryLoader", "-loader-baseAddr", "0",
                 "-processor", _PROCESSORS[sample_format]]
    argv += ["-scriptPath", script_dir]
    if sample_format != "pe":
        argv += ["-preScript", "RawEntry.java", hex(entry)]
    return argv + ["-postScript", "GhidraExport.java", out_dir, api_list_path]


def parse(stdout: str) -> dict:
    """Derive a light state patch from analyzeHeadless stdout.

    Only extracts what is actually present in the output — no invented data.
    Returns an empty ``key_functions`` list when none are parseable.
    """
    functions: list[str] = []

    # Collect function names mentioned in "Decompiling <name>" lines.
    for m in _DECOMP_RE.finditer(stdout):
        name = m.group(1).strip()
        if name and name not in functions:
            functions.append(name)

    # Build a short entry-point note from what the stdout tells us.
    entry_note = ""
    count_match = _FUNC_COUNT_RE.search(stdout)
    if count_match:
        entry_note = f"{count_match.group(1)} functions reported by analyzeHeadless"
    elif functions:
        entry_note = f"Decompilation started; first function: {functions[0]}"
    else:
        entry_note = "analyzeHeadless completed; no function names parsed from stdout"

    origin = _ORIGIN_RE.search(stdout)
    if origin:
        entry_note += f"; {origin.group(1)} sample-origin function(s)"

    sites = _API_SITES_RE.search(stdout)
    if sites:
        entry_note += f"; {sites.group(1)} dynamic API resolution site(s)"

    errors = _ERROR_RE.findall(stdout)
    if errors:
        entry_note += f"; {len(errors)} error(s) in log"

    skipped = [m.strip() for m in _SKIPPED_RE.findall(stdout)]
    alerts: list[str] = []
    if skipped:
        entry_note += f"; {len(skipped)} function(s) skipped"
        alerts.append(
            f"Ghidra could not decompile {len(skipped)} function(s) after both passes: "
            f"{', '.join(skipped)}. The call graph is INCOMPLETE - do not conclude an "
            f"absence of capability (C2, injection, persistence) from it until these "
            f"are recovered."
        )

    return {
        "code_analysis": {
            "entry_point_analysis": entry_note,
            "key_functions": functions,
            "skipped_functions": skipped,
        },
        "critical_alerts": alerts,
    }


def summarize_index(coverage: dict, functions: list[dict]) -> dict:
    """Fold the index artifacts into a state patch fragment. Pure.

    A function the decompiler gave up on is only a critical alert when it is the
    sample's own code: a runtime function timing out is noise, while a sample
    function timing out is the exact hole that inverted the verdict on case 001.
    A sample-origin function bumped out of the decompile budget entirely
    (``not_decompiled`` with reason ``sample_origin_over_budget``) is the same
    hole in the evidence and alerts the same way; ``below_priority_cutoff`` does
    not, since that budget line is drawn below sample-origin functions already.

    That last clause was FALSE until GhidraExport budgeted "unknown" with
    "sample". On a stripped MSVC binary every function landed in the
    below-cutoff bucket, so 44 of the sample's own functions on the measured
    case went undecompiled AND raised nothing - the alert was correct about its
    premise and the premise had quietly stopped holding. ``origin`` is matched
    against UNATTRIBUTED_ORIGINS here for the same reason.

    ``strings_truncated``, ``unresolved_api_arg_sites`` and ``control_flow_holes`` are fields the
    post-script records in ``coverage.json`` because they describe gaps in
    artifacts the host never opens (``strings.json``, ``api_resolution.json``).
    They are carried through to the state patch here; a signal nothing reads is
    the failure mode this whole index exists to remove. ``control_flow_holes`` is
    the only measure of code Ghidra never made into a function; every other count
    here is blind to it.
    """
    failed = coverage.get("failed") or []
    not_decompiled = coverage.get("not_decompiled") or []
    overflow = [f for f in not_decompiled if f.get("reason") == "sample_origin_over_budget"]
    origin_by_entry = {f.get("entry"): f.get("origin") for f in functions}

    # Guarded, unlike "total", which _read_index has already proven coercible.
    try:
        unresolved_sites = int(coverage.get("unresolved_api_arg_sites") or 0)
    except (TypeError, ValueError):
        unresolved_sites = 0

    counts = {
        "total": int(coverage.get("total") or 0),
        "decompiled": len(coverage.get("decompiled") or []),
        "not_decompiled": len(not_decompiled),
        "failed": len(failed),
        "strings_truncated": bool(coverage.get("strings_truncated")),
        "unresolved_api_arg_sites": unresolved_sites,
    }
    counts["control_flow_holes"] = holes = _control_flow_holes(coverage)

    sample_decompiled = [
        f for f in functions
        if f.get("origin") in UNATTRIBUTED_ORIGINS and f.get("decompiled")
    ]
    sample_decompiled.sort(key=lambda f: (-int(f.get("priority") or 0), f.get("name") or ""))

    alerts: list[str] = []
    lost = [
        f for f in failed + overflow
        if origin_by_entry.get(f.get("entry")) in UNATTRIBUTED_ORIGINS
    ]
    if lost:
        names = ", ".join(f"{f.get('name')} @ {f.get('entry')}" for f in lost)
        alerts.append(
            f"{len(lost)} function(s) of the SAMPLE's own code could not be decompiled: "
            f"{names}. The call graph is INCOMPLETE - do not conclude an absence of "
            f"capability (C2, injection, persistence) from it until these are recovered "
            f"via ghidra_function."
        )

    if unresolved_sites:
        alerts.append(
            f"{unresolved_sites} dynamic API resolution site(s) were FOUND but their "
            f"arguments could not be classified. The call sites exist - this is NOT "
            f"evidence that the sample resolves no APIs dynamically, only that the "
            f"resolved API names could not be recovered. Do not conclude an absence of "
            f"capability from the API list; inspect the sites in api_resolution.json."
        )

    if holes is None:
        if counts["total"]:
            alerts.append(
                "The control-flow hole scan did not run (coverage.json has no "
                "control_flow_holes: an older GhidraExport.java on the VM, or the scan phase "
                "failed - see ghidra_raw.txt). Code outside Ghidra's functions is UNMEASURED; "
                "do not treat the function counts as complete coverage."
            )
    else:
        orphan_share = (holes["orphan_instruction_bytes"] / holes["exec_bytes"]
                        if holes["exec_bytes"] else 0.0)
        if (holes["unresolved_jumps_in_sample_code"] >= SAMPLE_JUMP_ALERT_COUNT
                or orphan_share >= ORPHAN_CODE_ALERT_RATIO):
            regions = "; ".join(holes["largest_regions"]) or "none listed"
            listing = ("lists the regions and jumps found before the scan budget ran out - it "
                       "is INCOMPLETE" if holes["truncated"] else
                       "lists every region (start/end, in address order) and every unresolved jump")
            alerts.append(
                f"{holes['unresolved_jumps_in_sample_code']} unresolved computed jump(s) in "
                f"the sample's own code, {holes['orphan_instruction_bytes']} byte(s) of "
                f"disassembled code outside every function and "
                f"{holes['undefined_code_bytes']} undefined byte(s) in executable sections "
                f"(largest regions: {regions}). Code reached only through them was never "
                f"made into functions, so it is NOT decompiled and NOT counted in coverage. "
                f"Do not conclude an absence of capability (C2, injection, persistence) from "
                f"the functions read. decompilation/holes.json {listing}. "
                f"ghidra_function/xrefs/slice "
                f"cannot open these addresses; read them as raw bytes with decode_blob."
            )
        if holes["truncated"]:
            alerts.append("The control-flow hole scan hit its budget; its counts are a "
                          "LOWER bound, not the total.")

    return {
        "coverage": counts,
        "key_functions": [f["name"] for f in sample_decompiled],
        "critical_alerts": alerts,
    }


def _high_severity_apis() -> list[str]:
    """Canonical API names in the capability classes rank.py weights at 4 or more.

    Sourced from _signatures.CAPABILITY_APIS so there is one definition of what
    counts as dangerous; the post-script cannot import Python, so the host writes
    the list to the VM instead of Java carrying its own copy.
    """
    from .._rank_weights import HIGH_SEVERITY_CAPABILITIES
    from ._signatures import CAPABILITY_APIS

    out: set[str] = set()
    for capability in HIGH_SEVERITY_CAPABILITIES:
        out |= set(CAPABILITY_APIS.get(capability, ()))
    return sorted(out)


def run(cfg, transport, case, sample_path: str, sample_format: str = "pe", entry: int = 0) -> dict:
    """Run the Ghidra indexing pass and return a state patch.

    Writes raw stdout to ``case.tool_logs/ghidra_raw.txt``. The post-script writes
    the index JSON and the decompiled subset to ``case.decompilation``.
    """
    project_dir = f"{case.root}/ghidra_proj"
    out_dir = case.decompilation
    # Kept out of out_dir: export_ok's disk check below (bool(produced)) must reflect
    # only what the post-script wrote, or a self-seeded file would make it trivially
    # true and mask a repeat of the two silent post-script failures it exists to catch.
    api_list_path = f"{case.root}/hi_sev_apis.txt"

    # analyzeHeadless will not create its own project directory - it aborts with
    # "Directory not found: <project_dir>" - and casedir does not make one either.
    transport.makedirs(project_dir)
    transport.write_text(api_list_path, "\n".join(_high_severity_apis()) + "\n")

    argv = build_argv(
        cfg,
        sample_path,
        project_dir=project_dir,
        project_name="proj",
        script_dir=cfg.paths.vm_helpers_dir,
        out_dir=out_dir,
        api_list_path=api_list_path,
        sample_format=sample_format,
        entry=entry,
    )

    res = runner.run_tool(cfg, transport, "ghidra", argv, sample_path)
    transport.write_text(f"{case.tool_logs}/ghidra_raw.txt", res.stdout)

    patch = parse(res.stdout)
    patch["decompilation_dir"] = out_dir

    # Twice now a broken post-script left decompilation/ empty while analyzeHeadless
    # still exited 0, and the pipeline reported success. Trust the completion marker
    # and the artifacts on disk, never rc.
    produced = transport.listdir(out_dir)
    patch["export_ok"] = bool(_DONE_RE.search(res.stdout)) and bool(produced)
    if not patch["export_ok"]:
        patch["critical_alerts"] = patch.get("critical_alerts", []) + [
            f"Ghidra decompilation did NOT complete: no post-script completion marker "
            f"and/or no files in {out_dir} (analyzeHeadless returned {res.returncode}, "
            f"which it does even on failure). Treat the code analysis as MISSING, not "
            f"as evidence of nothing; see {case.tool_logs}/ghidra_raw.txt."
        ]

    if sample_format != "pe" and not _RAW_ENTRY_RE.search(res.stdout):
        patch["critical_alerts"] = patch.get("critical_alerts", []) + [
            f"RawEntry.java did not report marking the shellcode entry ({hex(entry)}). A raw "
            f"import has no entry point of its own, so the index may hold no functions; "
            f"see {case.tool_logs}/ghidra_raw.txt."
        ]

    coverage, functions, index_ok = _read_index(transport, out_dir)
    patch["index_ok"] = index_ok
    if index_ok:
        summary = summarize_index(coverage, functions)
        patch["code_analysis"]["coverage"] = summary["coverage"]
        patch["code_analysis"]["key_functions"] = summary["key_functions"]
        patch["critical_alerts"] = patch.get("critical_alerts", []) + summary["critical_alerts"]
    else:
        patch["critical_alerts"] = patch.get("critical_alerts", []) + [
            f"Ghidra index is MISSING or unreadable ({out_dir}/functions.json, "
            f"coverage.json). Function attribution, coverage and API-resolution sites "
            f"are unavailable, so no absence of capability may be concluded from this "
            f"run; see {case.tool_logs}/ghidra_raw.txt."
        ]

    return patch


def _read_index(transport, out_dir: str) -> tuple[dict, list[dict], bool]:
    """Load coverage.json + functions.json. Returns (coverage, functions, ok).

    ok is False for absent or malformed JSON. Reporting an empty index as real
    coverage is the same class of lie as trusting analyzeHeadless's exit code.
    """
    import json

    coverage: dict = {}
    functions: list[dict] = []
    for path, target in (("coverage.json", "coverage"), ("functions.json", "functions")):
        full = f"{out_dir}/{path}"
        if not transport.exists(full):
            return {}, [], False
        try:
            loaded = json.loads(transport.read_text(full))
        except ValueError:  # json.JSONDecodeError subclasses ValueError
            return {}, [], False
        if target == "coverage":
            if not isinstance(loaded, dict):
                return {}, [], False
            # Same coercion summarize_index applies to "total"; catch here so a
            # present-but-non-numeric value reports as a bad index, not a crash.
            try:
                int(loaded.get("total") or 0)
            except (TypeError, ValueError):
                return {}, [], False
            coverage = loaded
        else:
            if not isinstance(loaded, list):
                return {}, [], False
            functions = loaded
    return coverage, functions, True
