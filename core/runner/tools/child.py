"""Argv and output for adopting a payload as a child sample (vmtools/child_helper.py).

The payload is always an <parent case>/_incoming/<uuid>.tmp on the VM; validate.py
refuses any other path for these commands.
"""

from __future__ import annotations

import json
import uuid

_HELPER = "child_helper.py"
FORMATS = ("pe", "sc32", "sc64")


def incoming_tmp(case) -> str:
    return f"{case.root}/_incoming/{uuid.uuid4().hex}.tmp"


def _helper(cfg) -> list[str]:
    return [cfg.paths.tools.get("python", "python"), f"{cfg.paths.vm_helpers_dir}/{_HELPER}"]


def build_inspect_argv(cfg, tmp: str, fmt: str, parent_sample: str) -> list[str]:
    return _helper(cfg) + ["inspect", tmp, "--format", fmt, "--parent", parent_sample]


def build_place_argv(cfg, tmp: str, dest: str, parent_sample: str) -> list[str]:
    return _helper(cfg) + ["place", tmp, dest, "--parent", parent_sample]


def parse(stdout: str) -> dict:
    try:
        data = json.loads(stdout)
    except ValueError:
        return {"ok": False, "error": f"child_helper returned unparseable output: "
                                      f"{stdout[:200]!r}", "data": None}
    if not isinstance(data, dict):
        return {"ok": False, "error": f"child_helper returned {data!r}", "data": None}
    if "error" in data:
        return {"ok": False, "error": str(data["error"]), "data": None}
    return {"ok": True, "error": None, "data": data}


def build_upx_argv(cfg, tmp: str, sample_path: str) -> list[str]:
    # No -q: run_tool treats a silent success as a tool that failed to run.
    return [cfg.paths.tools["upx"], "-d", "-o", tmp, sample_path]
