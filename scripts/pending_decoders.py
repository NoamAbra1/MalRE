"""List run-written decoders awaiting human review.

Reads only pulled host text files (`<case>/tool-logs/decode_spec_*.json` and
`decode_blob_*.json`); never touches the VM or the network and never prints
decoder source - open the listed spec file to read it.

    uv run python scripts/pending_decoders.py [cases_dir]

`cases_dir` defaults to `[paths] host_pull_dir` of the runner config
(MALWARE_ANALYZER_CONFIG, else config/runner.toml).
"""

from __future__ import annotations

import json
import os
import pathlib
import sys

from core.runner import custom_decoders
from core.runner.config import load_config

_PREFIXES = ("decode_spec_", "decode_blob_")


def _read_logs(logs_dir: pathlib.Path) -> dict[str, str]:
    logs: dict[str, str] = {}
    for path in sorted(logs_dir.glob("decode_*.json")):
        if not path.name.startswith(_PREFIXES):
            continue
        try:
            logs[path.name] = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
    return logs


def collect(cases_dir: pathlib.Path) -> list[dict]:
    cases_dir = pathlib.Path(cases_dir)
    if not cases_dir.is_dir():
        return []
    by_hash: dict[str, dict] = {}
    for case in sorted(p for p in cases_dir.iterdir() if p.is_dir()):
        logs_dir = case / "tool-logs"
        for found in custom_decoders.succeeded(_read_logs(logs_dir)):
            entry = by_hash.setdefault(found["source_sha256"], {
                "name": found["name"], "source_sha256": found["source_sha256"],
                "cases": [], "params": [], "spec_paths": [], "_names": []})
            if case.name not in entry["cases"]:
                entry["cases"].append(case.name)
            if found["name"] not in entry["_names"]:
                entry["_names"].append(found["name"])
            entry["params"].append(found["params"])
            spec_path = str(logs_dir / found["spec"])
            if spec_path not in entry["spec_paths"]:
                entry["spec_paths"].append(spec_path)
    entries = []
    for entry in by_hash.values():
        names = entry.pop("_names")
        if len(names) > 1:
            entry["names"] = names
        entries.append(entry)
    return sorted(entries, key=lambda e: str(e["name"]))


def main(argv: list[str]) -> int:
    if argv:
        cases_dir = pathlib.Path(argv[0])
    else:
        cfg = load_config(os.environ.get("MALWARE_ANALYZER_CONFIG", "config/runner.toml"))
        cases_dir = pathlib.Path(cfg.paths.host_pull_dir)
    entries = collect(cases_dir)
    if not entries:
        print(f"no run-written decoders found under {cases_dir}")
        return 0
    for entry in entries:
        names = f" (also named: {', '.join(entry['names'][1:])})" if "names" in entry else ""
        print(f"{entry['name']}{names}  sha256 {entry['source_sha256'][:12]}")
        print(f"  cases: {', '.join(entry['cases'])}")
        for params in entry["params"]:
            print(f"  params: {json.dumps(params, sort_keys=True, separators=(',', ':'))}")
        for path in entry["spec_paths"]:
            print(f"  read source in: {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
