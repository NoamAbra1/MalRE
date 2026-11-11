"""Ghidra query wrappers: one fresh JVM per question, against the retained project.

`ghidra_decompile` leaves an analyzed project at <case>/ghidra_proj. These
wrappers reopen it with -process -noanalysis, which skips the multi-minute
analysis pass, and run one mode of GhidraQuery.java.

Wrapper contract (mirrors ghidra.py):
  * build_argv / parse_done are pure
  * run_* orchestrate transport and never infer success from a return code
"""

from __future__ import annotations

import json
import re

from .. import runner
from ..validate import UnsafeCommandError

_DONE_RE = re.compile(r"GhidraQuery:\s+done\s+-\s+\w+\s+wrote\s+(\S+)")
_ERROR_RE = re.compile(r"GhidraQuery:\s+ERROR\s+-\s+(.+)")

_SCRIPT = "GhidraQuery.java"
# Mirrors MAX_DISASM_BYTES in GhidraQuery.java.
DISASM_MAX_BYTES = 0x1000
_PROJECT_NAME = "proj"


def build_argv(cfg, case, sha256: str, mode: str, *extra: str) -> list[str]:
    """Build the argv for one query against the retained project."""
    return [
        cfg.paths.tools["ghidra"],
        f"{case.root}/ghidra_proj",
        _PROJECT_NAME,
        "-process",
        f"{sha256.lower()}.bin",
        "-noanalysis",
        "-scriptPath",
        cfg.paths.vm_helpers_dir,
        "-postScript",
        _SCRIPT,
        mode,
        f"{case.root}/queries",
        *extra,
    ]


def parse_done(stdout: str) -> str | None:
    """The artifact name from the completion line, or None if it is absent."""
    m = _DONE_RE.search(stdout)
    return m.group(1) if m else None


def _fail(error: str) -> dict:
    return {"ok": False, "artifact": None, "error": error, "data": None}


def _bad_token(token) -> str | None:
    """Why *token* cannot be passed as a query argument, or None.

    analyzeHeadless reads any later token starting with "-" as one of its own
    options, so a symbol named "-postScript" would load a second script. Symbol
    names can come from the sample, which makes this an injection path.
    """
    if not isinstance(token, str) or not token.strip():
        return f"expected a symbol name or address, got {token!r}"
    if token.startswith("-"):
        return f"{token!r} would be read as an analyzeHeadless option"
    if any(c.isspace() or ord(c) < 32 for c in token):
        return f"{token!r} contains whitespace or a control character"
    # cmd splits an unquoted batch argument on = and ;, so "x=-postScript=..." reaches
    # analyzeHeadless.bat as new options; % and ^ expand or escape, " ends quoting.
    if any(c in '=;%^"' for c in token):
        return f"{token!r} contains a character cmd treats specially (= ; % ^ \"); give its address instead"
    return None


def _run(cfg, transport, case, mode: str, *extra: str, as_json: bool) -> dict:
    for token in extra:
        if reason := _bad_token(token):
            return _fail(reason)
    project_dir = f"{case.root}/ghidra_proj"
    if not transport.exists(project_dir):
        return _fail(
            f"no Ghidra project at {project_dir}; run ghidra_decompile first "
            f"(a VM snapshot revert wipes it)"
        )

    out_dir = f"{case.root}/queries"
    transport.makedirs(out_dir)

    argv = build_argv(cfg, case, case.sha256, mode, *extra)
    try:
        res = runner.run_tool(cfg, transport, "ghidra", argv, case.sample_path)
    except UnsafeCommandError as exc:
        return _fail(f"{exc}. Pass the function's address instead of its name.")

    name = parse_done(res.stdout)
    if not name:
        err = _ERROR_RE.search(res.stdout)
        return _fail(
            err.group(1).strip() if err
            else f"GhidraQuery {mode} did not complete; no done marker in stdout "
                 f"(analyzeHeadless returned {res.returncode}, which it does even on failure)"
        )

    path = f"{out_dir}/{name}"
    if not transport.exists(path):
        return _fail(f"GhidraQuery reported {name} but the artifact is not on disk at {path}")

    text = transport.read_text(path)
    if not as_json:
        return {"ok": True, "artifact": path, "error": None, "data": text}
    try:
        return {"ok": True, "artifact": path, "error": None, "data": json.loads(text)}
    except ValueError:  # json.JSONDecodeError subclasses ValueError
        return _fail(f"GhidraQuery wrote unparseable JSON at {path}")


def run_function(cfg, transport, case, name_or_addr: str) -> dict:
    return _run(cfg, transport, case, "function", name_or_addr, as_json=False)


def run_xrefs(cfg, transport, case, symbol: str) -> dict:
    return _run(cfg, transport, case, "xrefs", symbol, as_json=True)


def run_slice(cfg, transport, case, function: str, callsite: str, arg_index) -> dict:
    if not isinstance(arg_index, int) or isinstance(arg_index, bool) or arg_index < 0:
        return _fail(f"arg_index must be a non-negative integer, got {arg_index!r}")
    return _run(cfg, transport, case, "slice", function, callsite, str(arg_index), as_json=True)


def run_disasm(cfg, transport, case, va, length) -> dict:
    for name, value in (("va", va), ("length", length)):
        if not isinstance(value, int) or isinstance(value, bool):
            return _fail(f"{name} must be an integer, got {value!r}")
    if va < 0:
        return _fail(f"va must be >= 0, got {va:#x}")
    if not 0 < length <= DISASM_MAX_BYTES:
        return _fail(f"length must be 1..{DISASM_MAX_BYTES:#x}, got {length:#x}; "
                     f"step va through a longer region")
    return _run(cfg, transport, case, "disasm", hex(va), hex(length), as_json=False)
