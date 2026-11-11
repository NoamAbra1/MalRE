"""Adopt a decoded or unpacked payload as a child sample. Runs ON THE VM.

The payload arrives as <parent case>/_incoming/<uuid>.tmp, written by
decode_blob.py --save or by upx -d. It never leaves the VM. `inspect` checks it
and names its sha256 so the host can create the child case; `place` moves it into
that case as a read-only <sha256>.bin - the same defanged shape as every sample.
Any refusal deletes the tmp, so _incoming/ never accumulates rejected payloads.

Usage:
  python child_helper.py inspect <_incoming/uuid.tmp> --format pe|sc32|sc64 --parent <sample>
  python child_helper.py place <_incoming/uuid.tmp> <case>/sample/<sha256>.bin --parent <sample>
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import json
import math
import os
import re
import stat

MAX_CHILD_BYTES = 64 * 1024 * 1024
FORMATS = ("pe", "sc32", "sc64")
_INCOMING_NAME = re.compile(r"[0-9a-fA-F]{32}\.tmp")


def _entropy(buf: bytes) -> float:
    if not buf:
        return 0.0
    result = 0.0
    for c in collections.Counter(buf).values():
        p = c / len(buf)
        result -= p * math.log2(p)
    return round(result, 4)


def _is_pe(data: bytes) -> bool:
    if data[:2] != b"MZ" or len(data) < 0x40:
        return False
    e_lfanew = int.from_bytes(data[0x3C:0x40], "little")
    return data[e_lfanew:e_lfanew + 4] == b"PE\x00\x00"


def _require_incoming(tmp: str) -> None:
    path = os.path.abspath(tmp)
    if (not _INCOMING_NAME.fullmatch(os.path.basename(path))
            or os.path.basename(os.path.dirname(path)).lower() != "_incoming"):
        raise ValueError(f"{tmp!r} is not an _incoming/<32 hex>.tmp payload")


def _discard(tmp: str) -> None:
    try:
        os.remove(tmp)
    except FileNotFoundError:
        pass


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def inspect(tmp: str, fmt: str, parent: str) -> dict:
    _require_incoming(tmp)
    try:
        if fmt not in FORMATS:
            raise ValueError(f"format must be one of {', '.join(FORMATS)}, got {fmt!r}")
        size = os.path.getsize(tmp)
        if size == 0:
            raise ValueError("the decoded payload is empty")
        if size > MAX_CHILD_BYTES:
            raise ValueError(f"the payload is {size} bytes, over the {MAX_CHILD_BYTES}-byte cap")
        with open(tmp, "rb") as fh:
            data = fh.read()
        if fmt == "pe" and not _is_pe(data):
            raise ValueError("format pe needs an MZ header and a PE signature at e_lfanew; "
                             "name sc32 or sc64 if this is shellcode")
        sha = hashlib.sha256(data).hexdigest()
        if sha == _sha256_file(parent):
            raise ValueError("the payload is the sample itself; the range or chain decoded "
                             "nothing")
    except Exception:
        _discard(tmp)
        raise
    return {"sha256": sha, "size": size, "entropy": _entropy(data),
            "starts_with_mz": data[:2] == b"MZ", "format": fmt}


def place(tmp: str, dest: str) -> dict:
    _require_incoming(tmp)
    try:
        size = os.path.getsize(tmp)
        if size > MAX_CHILD_BYTES:
            raise ValueError(f"the payload is {size} bytes, over the {MAX_CHILD_BYTES}-byte cap")
        sha = _sha256_file(tmp)
        if os.path.basename(dest).lower() != f"{sha}.bin":
            raise ValueError(f"dest {dest!r} does not match the payload's sha256 {sha}")
        reused = os.path.lexists(dest)
        if reused and not (os.path.isfile(dest) and _sha256_file(dest) == sha):
            raise ValueError(f"existing dest {dest!r} does not match the payload's sha256 {sha}")
    except Exception:
        _discard(tmp)
        raise
    if reused:
        _discard(tmp)
    else:
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        os.replace(tmp, dest)
    os.chmod(dest, stat.S_IREAD)
    return {"sha256": sha, "path": dest, "reused": reused}


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Adopt an _incoming payload as a child sample.",
                                allow_abbrev=False)
    sub = p.add_subparsers(dest="command", required=True)
    i = sub.add_parser("inspect", allow_abbrev=False)
    i.add_argument("tmp")
    i.add_argument("--format", required=True)
    i.add_argument("--parent", required=True)
    pl = sub.add_parser("place", allow_abbrev=False)
    pl.add_argument("tmp")
    pl.add_argument("dest")
    pl.add_argument("--parent", required=True)
    return p


def main() -> int:
    args = _build_parser().parse_args()
    try:
        if args.command == "inspect":
            out = inspect(args.tmp, args.format, args.parent)
        else:
            out = place(args.tmp, args.dest)
        print(json.dumps(out))
    except Exception as exc:  # surface failures as data, don't crash the pipeline
        print(json.dumps({"error": f"{type(exc).__name__}: {exc}"}))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
