"""Read-only access to the host's pulled case directories for the TUI."""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path

from pydantic import ValidationError

from core.runner.casedir import _CASE_RE
from core.runner.state import AnalysisState
from core.runner.transport import UNREADABLE_DIRS, case_relpath, contained_dst

CHUNK_MAX = 256 * 1024


class CaseNotFound(LookupError):
    pass


def resolve_case(root: Path, case: str) -> Path:
    if not isinstance(case, str) or not _CASE_RE.match(case):
        raise CaseNotFound(f"no case {case!r}")
    full = contained_dst(str(root), case)
    if full is None or os.path.dirname(full) != os.path.realpath(root) or not os.path.isdir(full):
        raise CaseNotFound(f"no case {case!r}")
    return Path(full)


def contained_text(case_dir: Path, rel: str) -> str | None:
    """Resolved path of *rel*, or None unless it lands on a readable text artifact in the case."""
    full = contained_dst(str(case_dir), rel)
    if full is None:
        return None
    try:
        case_relpath(os.path.relpath(full, os.path.realpath(case_dir)))
    except ValueError:
        return None
    return full


def read_state(case_dir: Path) -> dict:
    full = contained_text(case_dir, "CURRENT_STATE.json")
    if full is None or not os.path.isfile(full):
        return {"state_status": "missing"}
    text = Path(full).read_text(encoding="utf-8-sig", errors="replace")
    try:
        raw = json.loads(text, parse_constant=lambda _: None)
    except (json.JSONDecodeError, RecursionError) as exc:
        return {"state_status": "legacy", "raw": text, "errors": [f"not valid JSON: {exc}"]}
    try:
        state = AnalysisState.model_validate(raw)
    except ValidationError as exc:
        errors = [f"{'.'.join(str(p) for p in e['loc'])}: {e['msg']}" for e in exc.errors()]
        return {"state_status": "legacy", "raw": raw, "errors": errors}
    return {"state_status": "valid", "state": state.model_dump(mode="json")}


def list_cases(root: Path) -> list[dict]:
    found = []
    for entry in Path(root).iterdir():
        m = _CASE_RE.match(entry.name)
        if m:
            try:
                resolve_case(root, entry.name)
                found.append((int(m.group(1)), m.group(2), entry))
            except CaseNotFound:
                pass
    found.sort(key=lambda t: t[0], reverse=True)
    return [_row(entry, number, sha12) for number, sha12, entry in found]


def _row(case_dir: Path, number: int, sha12: str) -> dict:
    try:
        read = read_state(case_dir)
    except Exception:
        read = {"state_status": "legacy"}
    state = read.get("state") or {}
    meta = state.get("sample_metadata", {})
    verdict = state.get("verdict", {})
    lineage = state.get("lineage", {})
    full = contained_text(case_dir, "REPORT.md")
    has_report = full is not None and os.path.isfile(full)
    return {
        "case": case_dir.name,
        "number": number,
        "sha12": sha12,
        "sha256": meta.get("hashes", {}).get("sha256", ""),
        "filename": meta.get("filename", ""),
        "file_type": meta.get("file_type", ""),
        "packer": state.get("triage_results", {}).get("packer_detected", ""),
        "stage": state.get("current_stage", ""),
        "verdict": {"label": verdict.get("label", ""), "confidence": verdict.get("confidence", "")},
        "has_report": has_report,
        "parent": (lineage.get("parent") or {}).get("case", ""),
        "child_count": len(lineage.get("children", [])),
        "updated": _updated(case_dir),
        "state_status": read["state_status"],
    }


def _updated(case_dir: Path) -> str:
    times = []
    for name in ("CURRENT_STATE.json", "REPORT.md"):
        full = contained_text(case_dir, name)
        if full and os.path.isfile(full):
            times.append(os.stat(full).st_mtime)
    if not times:
        return ""
    return datetime.fromtimestamp(max(times), tz=timezone.utc).isoformat()


def read_report(case_dir: Path) -> str | None:
    full = contained_text(case_dir, "REPORT.md")
    if full is None or not os.path.isfile(full):
        return None
    return Path(full).read_text(encoding="utf-8-sig", errors="replace")


def list_artifacts(case_dir: Path) -> list[dict]:
    out = []
    for dirpath, dirnames, filenames in os.walk(case_dir):
        dirnames[:] = sorted(d for d in dirnames if d.casefold() not in UNREADABLE_DIRS)
        for name in sorted(filenames):
            rel = Path(dirpath, name).relative_to(case_dir).as_posix()
            try:
                case_relpath(rel)
            except ValueError:
                continue
            full = contained_text(case_dir, rel)
            if full is None or not os.path.isfile(full):
                continue
            out.append({"path": rel, "size": os.path.getsize(full)})
    return out


def read_artifact(case_dir: Path, path: str, offset: int = 0, length: int = CHUNK_MAX) -> dict:
    rel = case_relpath(path)
    if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
        raise ValueError(f"offset must be an integer >= 0, got {offset!r}")
    if isinstance(length, bool) or not isinstance(length, int) or length < 1:
        raise ValueError(f"length must be an integer >= 1, got {length!r}")
    full = contained_text(case_dir, rel)
    if full is None:
        raise ValueError(f"{path!r} does not resolve to a readable artifact inside the case")
    if not os.path.isfile(full):
        raise FileNotFoundError(f"no artifact {rel!r} in this case")
    size = os.path.getsize(full)
    with open(full, "rb") as fh:
        fh.seek(offset)
        data = fh.read(min(length, CHUNK_MAX))
    if offset + len(data) < size:
        data = data[:_utf8_cut(data)]
    end = offset + len(data)
    return {"path": rel, "text": data.decode("utf-8", errors="replace"), "offset": offset,
            "next_offset": end, "size": size, "eof": end >= size}


def _utf8_cut(data: bytes) -> int:
    i = len(data) - 1
    while i >= 0 and len(data) - i <= 4 and (data[i] & 0xC0) == 0x80:
        i -= 1
    if i <= 0:
        return len(data)
    lead = data[i]
    need = 2 if lead >> 5 == 0b110 else 3 if lead >> 4 == 0b1110 else 4 if lead >> 3 == 0b11110 else 1
    return i if len(data) - i < need else len(data)
