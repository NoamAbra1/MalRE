"""Locate candidate embedded blobs by entropy. Runs ON THE VM.

Reads the sample as DATA only - never imports or executes it, and never reports
a single sample byte. The output is offsets, lengths and entropies: it exists to
AIM ``decode_blob``, which until now had to be pointed by hand at an address the
analyst guessed. Bytes cross to the host through ``decode_blob`` alone, which
caps its own hexdump.

Two kinds of candidate, because entropy alone misses half the problem:

  * **high entropy** - a sliding window over the file, adjacent hits merged.
    Finds packed, compressed and encrypted regions.
  * **overlay** - the bytes past the last section, reported unconditionally. A
    dropper's overlay payload is often plain text or base64, so its entropy is
    LOW and a threshold can never find it. This is also what makes the helper
    compose with the PE parse rather than duplicate it.

The reported bounds are window-granular, so they are candidates, not extents:
round a candidate to the real boundary (and to a 16-byte multiple for an AES
block mode) before passing it to ``decode_blob``.

Usage:
  python find_blobs.py <path> [--window 0x1000] [--step <window/2>]
                       [--min-entropy 7.4] [--top 20] [--raw]   ->  JSON on stdout
"""

from __future__ import annotations

import argparse
import json
import math
import os

# A window of 4 KiB with a 2 KiB step. Entropy is bounded by log2(window), so a
# smaller window pushes the achievable maximum down: 4 KiB of incompressible
# bytes measures ~7.95, but 256 bytes of the same data only reaches ~6.9. The
# threshold and the window therefore have to move together.
DEFAULT_WINDOW = 0x1000
DEFAULT_MIN_ENTROPY = 7.4
DEFAULT_TOP = 20

# ponytail: a config blob smaller than the window is averaged away and missed.
# Lower --window (and --min-entropy with it) when hunting a small config; the
# default is tuned for a packed section or an embedded PE.


def entropy(buf: bytes) -> float:
    if not buf:
        return 0.0
    counts = [0] * 256
    for b in buf:
        counts[b] += 1
    total = len(buf)
    result = 0.0
    for c in counts:
        if c:
            p = c / total
            result -= p * math.log2(p)
    return round(result, 4)


def scan(path: str, *, window: int = DEFAULT_WINDOW, step: int | None = None,
         min_entropy: float = DEFAULT_MIN_ENTROPY) -> list[dict]:
    """High-entropy runs, adjacent windows merged and each run re-measured.

    Merging matters: an 8 KiB payload trips five overlapping windows, and
    reporting each would hand the analyst five candidates for one blob. The
    merged run's entropy is computed over its own bytes rather than averaged
    from the windows, so the number describes the range it names.
    """
    if window <= 0:
        raise ValueError(f"window must be positive, got {window}")
    if step is None:
        step = max(1, window // 2)
    if step <= 0:
        raise ValueError(f"step must be positive, got {step}")
    if not 0.0 <= min_entropy <= 8.0:
        raise ValueError(f"min_entropy must be between 0 and 8, got {min_entropy}")

    with open(path, "rb") as fh:
        data = fh.read()

    if len(data) < window:
        return []

    spans: list[list[int]] = []
    for start in range(0, len(data) - window + 1, step):
        if entropy(data[start:start + window]) < min_entropy:
            continue
        end = start + window
        if spans and start <= spans[-1][1]:
            spans[-1][1] = max(spans[-1][1], end)
        else:
            spans.append([start, end])

    return [
        {
            "offset": start,
            "length": end - start,
            "entropy": entropy(data[start:end]),
        }
        for start, end in spans
    ]


def _sections(path: str) -> tuple[list[tuple[int, int, str]], int | None]:
    """(raw_start, raw_end, name) per section, plus the overlay offset.

    Imported inside the function so an entropy scan still works on a VM without
    pefile, and so a sample pefile cannot parse - shellcode, a raw blob, a
    corrupted PE - costs the section names rather than the whole scan.
    """
    import pefile

    pe = pefile.PE(path, fast_load=True)
    spans = [
        (
            s.PointerToRawData,
            s.PointerToRawData + s.SizeOfRawData,
            s.Name.rstrip(b"\x00").decode("utf-8", "replace"),
        )
        for s in pe.sections
        if s.SizeOfRawData
    ]
    return spans, pe.get_overlay_data_start_offset()


def _locate(offset: int, length: int, spans: list[tuple[int, int, str]]) -> str:
    """Every section the range touches, not just the one it starts in.

    A window-granular run routinely straddles a section boundary, and naming
    only the first section would report a payload in .rsrc as living in .text.
    Two names is also a finding in itself: a high-entropy run crossing a
    boundary means the reported extent is wider than the real blob.
    """
    touched = [
        name for start, end, name in spans
        if start < offset + length and offset < end
    ]
    return ", ".join(dict.fromkeys(touched))


def find_blobs(path: str, *, window: int = DEFAULT_WINDOW, step: int | None = None,
               min_entropy: float = DEFAULT_MIN_ENTROPY,
               top: int = DEFAULT_TOP, raw: bool = False) -> dict:
    runs = scan(path, window=window, step=step, min_entropy=min_entropy)

    errors: list[str] = []
    spans: list[tuple[int, int, str]] = []
    overlay_offset: int | None = None
    if not raw:
        try:
            spans, overlay_offset = _sections(path)
        except Exception as exc:
            # Named, not swallowed: without the section table every candidate loses
            # its location, and a silently blank location reads as "in no section".
            errors.append(f"sections: {type(exc).__name__}: {exc}")

    size = os.path.getsize(path)
    candidates = [
        {
            **run,
            "reason": "high entropy",
            "location": _locate(run["offset"], run["length"], spans),
        }
        for run in runs
    ]

    if overlay_offset is not None and size - overlay_offset > 0:
        with open(path, "rb") as fh:
            fh.seek(overlay_offset)
            overlay = fh.read()
        # An entropy run that lies inside the overlay is the SAME finding. Every
        # signed binary has a high-entropy authenticode blob there, so emitting
        # both would hand the analyst a duplicate to reconcile on every case.
        absorbed = [
            c for c in candidates
            if c["offset"] >= overlay_offset
            and c["offset"] + c["length"] <= overlay_offset + len(overlay)
        ]
        for c in absorbed:
            candidates.remove(c)
        reason = "overlay, high entropy" if absorbed else "overlay"
        candidates.append({
            "offset": overlay_offset,
            "length": len(overlay),
            "entropy": entropy(overlay),
            "reason": reason,
            "location": "overlay",
        })

    # Selected by weight so a cap keeps the strongest leads, then returned in
    # offset order so the list reads against a hexdump or a section table.
    truncated = len(candidates) > top
    if truncated:
        candidates = sorted(
            candidates, key=lambda c: (c["entropy"], c["length"]), reverse=True
        )[:top]
    candidates.sort(key=lambda c: c["offset"])

    return {
        "file_size": size,
        # Echoed because a candidate list means nothing without the threshold
        # that produced it, and "found nothing" means nothing without the window.
        "window": window,
        "step": step if step is not None else max(1, window // 2),
        "min_entropy": min_entropy,
        "candidates": candidates,
        "truncated": truncated,
        "partial_errors": errors,
    }


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Locate candidate embedded blobs by entropy, to aim decode_blob."
    )
    p.add_argument("path")
    p.add_argument("--window", type=lambda s: int(s, 0), default=DEFAULT_WINDOW)
    p.add_argument("--step", type=lambda s: int(s, 0), default=None)
    p.add_argument("--min-entropy", dest="min_entropy", type=float,
                   default=DEFAULT_MIN_ENTROPY)
    p.add_argument("--top", type=lambda s: int(s, 0), default=DEFAULT_TOP)
    p.add_argument("--raw", action="store_true", help="shellcode: no section table, no overlay")
    return p


def main() -> int:
    args = _build_parser().parse_args()
    try:
        print(json.dumps(find_blobs(
            args.path, window=args.window, step=args.step,
            min_entropy=args.min_entropy, top=args.top, raw=args.raw,
        )))
    except Exception as exc:  # surface failures as data, don't crash the pipeline
        print(json.dumps({"error": f"{type(exc).__name__}: {exc}"}))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
