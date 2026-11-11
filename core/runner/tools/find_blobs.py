"""Guarded blob discovery: propose where a payload might be hiding.

`decode_blob` had to be aimed by hand at an address the analyst guessed from a
hexdump. This wrapper runs the entropy scan that proposes candidates, through
the same guarded path - `runner.run_tool` -> `validate.assert_safe_command` -
because it reads sample bytes on the VM.

It reports offsets, lengths and entropies and never a sample byte, so unlike
`decode_blob` it needs no output cap: there is nothing in the report to
reassemble.

Wrapper contract (follows decode_blob.py):
  * ``build_argv`` / ``parse`` are pure
  * ``run`` orchestrates transport and returns {"ok", "error", "data",
    "warnings"} - this tool answers a question, it produces no state patch
"""

from __future__ import annotations

import json
import math

from .. import runner

_HELPER = "find_blobs.py"

# Entropy over one byte cannot exceed 8 bits, so a threshold above it can only
# ever return nothing - and an empty result reads as "the sample is clean".
_MAX_ENTROPY = 8.0

# How close to the ceiling a threshold may sit before the scan is effectively
# ciphertext-only. Chosen so the 4096/7.4 default stays quiet.
_CEILING_MARGIN = 0.5


def _entropy_ceiling(window: int) -> float:
    """The most entropy a window of this size can possibly score.

    Shannon entropy over N samples cannot exceed log2(N), and a byte carries at
    most 8 bits. Whichever binds first is the real ceiling: under a 256-byte
    window it is the window, at or above it the byte.
    """
    return min(_MAX_ENTROPY, math.log2(window))


def _require_int(name: str, value) -> int:
    # MCP arguments arrive from a model, so the type is not a given. bool is an
    # int subclass and would silently become 0/1.
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(f"{name} must be a positive integer, got {value!r}")
    if value < 1:
        raise ValueError(f"{name} must be a positive integer, got {value!r}")
    return value


def _require_entropy(value) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"min_entropy must be a number, got {value!r}")
    if not 0.0 <= value <= _MAX_ENTROPY:
        raise ValueError(
            f"min_entropy must be between 0 and {_MAX_ENTROPY}, got {value}: a "
            f"byte carries at most 8 bits of entropy, so a higher threshold "
            f"returns nothing and reads as a clean sample"
        )
    return value


def build_argv(
    cfg,
    sample_path: str,
    *,
    window: int | None = None,
    step: int | None = None,
    min_entropy: float | None = None,
    top: int | None = None,
    raw: bool = False,
) -> list[str]:
    """The scan command. Omitted parameters are left to the helper's defaults.

    Deliberately not re-defaulted here: two places to change one default is one
    too many, and a host default that drifted from the helper's would make the
    parameters the report echoes back a lie.
    """
    argv = [
        cfg.paths.tools.get("python", "python"),
        f"{cfg.paths.vm_helpers_dir}/{_HELPER}",
        sample_path,
    ]
    if window is not None:
        argv += ["--window", hex(_require_int("window", window))]
    if step is not None:
        argv += ["--step", hex(_require_int("step", step))]
    if min_entropy is not None:
        argv += ["--min-entropy", str(_require_entropy(min_entropy))]
    if top is not None:
        argv += ["--top", str(_require_int("top", top))]
    if window is not None and min_entropy is not None:
        ceiling = _entropy_ceiling(window)
        if min_entropy > ceiling:
            raise ValueError(
                f"min_entropy {min_entropy} exceeds the {ceiling} ceiling for a "
                f"{window}-byte window: entropy over N bytes cannot exceed "
                f"log2(N), so this scan matches nothing and reads as a clean "
                f"sample. Lower min_entropy, or widen the window."
            )
    if raw:
        argv += ["--raw"]
    return argv


def _fail(error: str) -> dict:
    return {"ok": False, "error": error, "data": None, "warnings": []}


def _warnings(data: dict) -> list[str]:
    """What the caller must not read past.

    An empty candidate list is the obvious dangerous case: it reads as "there
    is no embedded payload" when it means "nothing above this threshold, at
    this window size". Same shape as the FLOSS size-cap note.

    A threshold near the window's entropy ceiling is the subtler one, and is
    reported whatever the candidate count. Case 011 returned three candidates
    at 5.6 against a 6.0 ceiling, so the empty-list note above stayed silent
    while the scan could only ever match ciphertext - and the second stage,
    which was not ciphertext, was written up as not embedded.
    """
    out = [f"find_blobs parsed the sample only partially: {e}"
           for e in data.get("partial_errors") or []]

    window = data.get("window")
    threshold = data.get("min_entropy")
    if not data.get("candidates"):
        out.append(
            f"no blob candidates at min_entropy {threshold} with a "
            f"{hex(window) if isinstance(window, int) else window}-byte window "
            f"({window} bytes) - absence here is not evidence there is no "
            f"embedded payload. A config smaller than the window is averaged "
            f"away; re-scan with a smaller window and threshold before "
            f"concluding anything."
        )
    if isinstance(window, int) and not isinstance(window, bool) and window >= 1             and isinstance(threshold, (int, float))             and not isinstance(threshold, bool):
        ceiling = _entropy_ceiling(window)
        if threshold > ceiling - _CEILING_MARGIN:
            out.append(
                f"min_entropy {threshold} sits within {_CEILING_MARGIN} of the "
                f"{ceiling} ceiling for a {hex(window)} ({window} bytes) window "
                f"- entropy over N bytes cannot exceed log2(N). Only encrypted "
                f"or compressed data can clear a threshold this close to the "
                f"ceiling, so a payload stored raw scores far below it and is "
                f"reported as absent. Lower the threshold, or raise the window "
                f"to lift the ceiling, before concluding nothing is embedded."
            )
    if data.get("truncated"):
        out.append(
            "the candidate list was truncated - more regions matched than were "
            "returned; raise top to see the rest"
        )
    return out


def parse(stdout: str, returncode: int | None = None, stderr: str = "") -> dict:
    try:
        data = json.loads(stdout)
    except ValueError:  # json.JSONDecodeError subclasses ValueError
        msg = f"find_blobs returned unparseable output: {stdout[:200]!r}"
        if returncode is not None:
            msg += f" (return code {returncode}"
            if stderr:
                msg += f", stderr: {stderr[:500]!r}"
            msg += ")"
        return _fail(msg)
    if not isinstance(data, dict):
        return _fail(f"find_blobs returned a {type(data).__name__}, expected an object")
    if "error" in data:
        return _fail(str(data["error"]))
    if "candidates" not in data:
        return _fail(
            f"find_blobs returned an object that is not a find_blobs report: {data!r}"
        )
    return {"ok": True, "error": None, "data": data, "warnings": _warnings(data)}


def _log_tag(window: int | None, step: int | None, min_entropy: float | None,
             top: int | None, raw: bool = False) -> str:
    """A name per parameter set. Re-scanning with a smaller window to hunt a
    small config is the normal workflow, and a shared filename would overwrite
    the first scan's report."""
    parts = [
        f"w{window:x}" if window is not None else "",
        f"s{step:x}" if step is not None else "",
        f"e{min_entropy}" if min_entropy is not None else "",
        f"t{top}" if top is not None else "",
        "raw" if raw else "",
    ]
    tag = "_".join(p for p in parts if p)
    return f"_{tag}" if tag else ""


def run(
    cfg,
    transport,
    case,
    sample_path: str,
    *,
    window: int | None = None,
    step: int | None = None,
    min_entropy: float | None = None,
    top: int | None = None,
    raw: bool = False,
) -> dict:
    try:
        argv = build_argv(cfg, sample_path, window=window, step=step,
                          min_entropy=min_entropy, top=top, raw=raw)
    except ValueError as exc:
        return _fail(str(exc))

    # The "decode" logical tool, not a new one: this is the same class of
    # operation - read sample bytes as data through a python helper - and a new
    # ALLOWED_TOOLS member would widen two guardrail gates instead of one.
    res = runner.run_tool(cfg, transport, "decode", argv, sample_path)
    tag = _log_tag(window, step, min_entropy, top, raw)
    transport.write_text(f"{case.tool_logs}/find_blobs{tag}.json", res.stdout)
    return parse(res.stdout, res.returncode, res.stderr)
