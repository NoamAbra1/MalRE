"""Compute hashes + Shannon entropy of a file. Runs ON THE VM.

Reads the sample as DATA only — never imports or executes it. Hashes and entropy
are stdlib; the fuzzy hash needs ``ppdeep`` (requirements-vm.txt) and is omitted
rather than faked when it is missing.
Usage: python hash_helper.py <path>   ->  JSON on stdout
"""

from __future__ import annotations

import hashlib
import json
import math
import sys


def _fuzzy_hash(path: str) -> str | None:
    """Best-effort ssdeep-compatible fuzzy hash. Never raises.

    Tries pure-Python ``ppdeep`` first (installs cleanly on Windows without a
    C toolchain), then the ``ssdeep`` bindings. Returns None if neither
    library is installed or hashing otherwise fails.
    """
    try:
        import ppdeep

        return ppdeep.hash_from_file(path)
    except Exception:
        pass

    try:
        import ssdeep

        return ssdeep.hash_from_file(path)
    except Exception:
        return None


_SCN_MEM_EXECUTE = 0x20000000


def _code_entropy(path: str) -> float | None:
    """Highest entropy of any executable PE section with raw data. Never raises.

    None for non-PE input (a shellcode child) or when ``pefile`` is missing, so
    triage falls back to whole-file entropy rather than inventing a value.
    """
    try:
        import pefile

        pe = pefile.PE(path, fast_load=True)
        try:
            values = [
                s.get_entropy() for s in pe.sections
                if s.Characteristics & _SCN_MEM_EXECUTE and s.SizeOfRawData
            ]
        finally:
            pe.close()
    except Exception:
        return None
    return round(max(values), 4) if values else None


def compute(path: str) -> dict:
    md5, sha1, sha256 = hashlib.md5(), hashlib.sha1(), hashlib.sha256()
    counts = [0] * 256
    total = 0
    with open(path, "rb") as fh:
        while chunk := fh.read(1 << 20):
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
            for b in chunk:
                counts[b] += 1
            total += len(chunk)

    entropy = 0.0
    if total:
        for c in counts:
            if c:
                p = c / total
                entropy -= p * math.log2(p)

    result = {
        "md5": md5.hexdigest(),
        "sha1": sha1.hexdigest(),
        "sha256": sha256.hexdigest(),
        "size": total,
        "entropy": round(entropy, 4),
    }
    code_entropy = _code_entropy(path)
    if code_entropy is not None:
        result["code_entropy"] = code_entropy
    ssdeep_hash = _fuzzy_hash(path)
    if ssdeep_hash is not None:
        result["ssdeep"] = ssdeep_hash
    return result


def main() -> int:
    if len(sys.argv) != 2:
        print(json.dumps({"error": "usage: hash_helper.py <path>"}))
        return 2
    print(json.dumps(compute(sys.argv[1])))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
