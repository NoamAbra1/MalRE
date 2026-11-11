"""Run-written decoders: custom decode steps whose decode succeeded.

Pure over {tool-logs file name: text}, so the host review script and
write_report's lint read the same definition of "succeeded".
"""

from __future__ import annotations

import json

from .vmtools.custom_step import source_sha256

_SPEC_PREFIX, _RESULT_PREFIX = "decode_spec_", "decode_blob_"


def _load(text: str | None):
    try:
        return json.loads(text) if text is not None else None
    except ValueError:
        return None


def _decoded(result) -> bool:
    if not isinstance(result, dict) or "error" in result:
        return False
    if "sha256" in result:
        return True
    items = result.get("results")
    return isinstance(items, list) and any(isinstance(i, dict) and "error" not in i for i in items)


def succeeded(logs: dict[str, str]) -> list[dict]:
    found: list[dict] = []
    for name in sorted(logs):
        if not (name.startswith(_SPEC_PREFIX) and name.endswith(".json")):
            continue
        tag = name[len(_SPEC_PREFIX):-len(".json")]
        spec = _load(logs[name])
        steps = spec.get("steps") if isinstance(spec, dict) else None
        if not isinstance(steps, list) or not _decoded(_load(logs.get(f"{_RESULT_PREFIX}{tag}.json"))):
            continue
        for step in steps:
            custom = step.get("custom") if isinstance(step, dict) else None
            if isinstance(custom, dict) and isinstance(custom.get("source"), str):
                found.append({"name": custom.get("name"),
                              "source_sha256": source_sha256(custom["source"]),
                              "source": custom["source"], "params": custom.get("params"),
                              "spec": name})
    return found
