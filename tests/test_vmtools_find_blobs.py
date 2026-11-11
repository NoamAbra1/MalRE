"""Tests for the find_blobs VM helper (core/runner/vmtools/find_blobs.py).

`pefile` is a VM-only dependency, so `_locate` imports it inside the function
body and these tests inject a fake into sys.modules - the same trick
tests/test_vmtools_peinfo.py and tests/test_vmtools_decode_blob.py use.

The point of this helper is to propose candidates for `decode_blob`, which
until now had to be aimed entirely by hand. So the tests are about whether a
real blob is FOUND and whether a plain code section is left alone: a scanner
that reports everything is exactly as useless as one that reports nothing.
"""

from __future__ import annotations

import os
import sys
import types

import pytest

from core.runner.vmtools.find_blobs import entropy, find_blobs, scan


class _FakeSection:
    def __init__(self, name, va, vsize, raw_offset, raw_size):
        self.Name = name
        self.VirtualAddress = va
        self.Misc_VirtualSize = vsize
        self.PointerToRawData = raw_offset
        self.SizeOfRawData = raw_size


class _FakePE:
    """A three-section PE: header, .text, .rsrc, then overlay past 0x9000."""

    def __init__(self, path, fast_load=False):
        self.sections = [
            _FakeSection(b".text\x00\x00\x00", 0x1000, 0x4000, 0x400, 0x4000),
            _FakeSection(b".rsrc\x00\x00\x00", 0x6000, 0x5000, 0x4400, 0x4C00),
        ]

    def get_overlay_data_start_offset(self):
        return 0x9000


@pytest.fixture
def fake_pefile(monkeypatch):
    monkeypatch.setitem(sys.modules, "pefile", types.SimpleNamespace(PE=_FakePE))


@pytest.fixture
def blob_sample(tmp_path):
    """Low-entropy code-like body with one high-entropy region inside .rsrc.

    Built here, never committed: a binary fixture would match .gitignore.
    """
    import random

    rng = random.Random(1337)
    body = bytearray()
    # 0x0000-0x4400: repetitive, code-like. Entropy well under the threshold.
    body += (b"\x55\x8b\xec\x83\xec\x20\x33\xc0" * (0x4400 // 8))
    # 0x4400-0x6400: 8 KiB of incompressible bytes - the planted "payload".
    body += bytes(rng.randrange(256) for _ in range(0x2000))
    # 0x6400-0x9000: back to repetitive filler.
    body += b"\x00" * (0x9000 - len(body))
    # 0x9000+: a low-entropy overlay, which entropy alone can never find.
    body += b"config=plain text overlay payload;" * 30
    path = tmp_path / "sample.bin"
    path.write_bytes(bytes(body))
    return str(path)


# --- entropy ---------------------------------------------------------------- #

def test_entropy_of_uniform_bytes_is_zero():
    assert entropy(b"\x00" * 4096) == 0.0


def test_entropy_of_an_empty_buffer_is_zero():
    assert entropy(b"") == 0.0


def test_entropy_of_two_equally_common_bytes_is_one_bit():
    assert entropy(b"\x00\xff" * 100) == pytest.approx(1.0)


def test_entropy_of_every_byte_once_is_eight_bits():
    assert entropy(bytes(range(256))) == pytest.approx(8.0)


def test_entropy_rises_with_randomness():
    import random

    rng = random.Random(7)
    noisy = bytes(rng.randrange(256) for _ in range(4096))
    assert entropy(noisy) > 7.8


# --- scan: the sliding window ----------------------------------------------- #

def test_scan_finds_the_planted_high_entropy_region(blob_sample):
    runs = scan(blob_sample, window=0x1000, step=0x800, min_entropy=7.0)
    assert runs, "the planted 8 KiB of random bytes must be found"
    hit = max(runs, key=lambda r: r["length"])
    # The run brackets the planted region; window granularity means the reported
    # bounds are approximate, which is why they are candidates, not extents.
    assert hit["offset"] <= 0x4400 + 0x800
    assert hit["offset"] + hit["length"] >= 0x6400 - 0x800


def test_scan_leaves_a_repetitive_code_region_alone(blob_sample):
    runs = scan(blob_sample, window=0x1000, step=0x800, min_entropy=7.0)
    # Nothing in the first 0x4000 bytes: it is an 8-byte pattern repeated, and a
    # scanner that flags it would bury the real finding.
    assert not [r for r in runs if r["offset"] + r["length"] <= 0x4000]


def test_adjacent_windows_merge_into_one_run(blob_sample):
    # 8 KiB with a 4 KiB window and 2 KiB step trips several windows. Reporting
    # each separately would hand the analyst five candidates for one blob.
    runs = scan(blob_sample, window=0x1000, step=0x800, min_entropy=7.0)
    assert len(runs) == 1, runs


def test_a_merged_run_reports_entropy_over_its_own_bytes(blob_sample):
    # Not the mean of the window entropies: the merged range is re-measured, so
    # the number in the report describes the bytes it names.
    run = scan(blob_sample, window=0x1000, step=0x800, min_entropy=7.0)[0]
    with open(blob_sample, "rb") as fh:
        fh.seek(run["offset"])
        assert run["entropy"] == entropy(fh.read(run["length"]))


def test_a_higher_threshold_finds_nothing_in_a_benign_file(blob_sample):
    assert scan(blob_sample, window=0x1000, step=0x800, min_entropy=7.99) == []


def test_a_window_larger_than_the_file_is_not_an_error(tmp_path):
    path = tmp_path / "tiny.bin"
    path.write_bytes(b"\x00" * 16)
    assert scan(str(path), window=0x1000, step=0x800, min_entropy=7.0) == []


@pytest.mark.parametrize(
    "kwargs",
    [
        {"window": 0},
        {"window": -1},
        {"step": 0},
        {"step": -4},
        {"min_entropy": -0.5},
        {"min_entropy": 8.5},
    ],
)
def test_nonsense_scan_parameters_are_errors(blob_sample, kwargs):
    params = {"window": 0x1000, "step": 0x800, "min_entropy": 7.0}
    params.update(kwargs)
    with pytest.raises(ValueError):
        scan(blob_sample, **params)


# --- find_blobs: the reported reports --------------------------------------- #

def test_the_report_names_the_section_a_candidate_lives_in(fake_pefile, blob_sample):
    out = find_blobs(blob_sample, window=0x1000, step=0x800, min_entropy=7.0)
    entropy_hits = [c for c in out["candidates"] if c["reason"] == "high entropy"]
    assert entropy_hits
    # "offset 0x4400, entropy 7.9" is a number; "in .rsrc" is a lead.
    assert ".rsrc" in entropy_hits[0]["location"]


def test_a_run_that_straddles_a_boundary_names_both_sections(fake_pefile, blob_sample):
    # Window granularity makes this the common case, not an edge one: the run
    # starts inside .text and ends inside .rsrc. Naming only the first section
    # would report the payload as living in the code section, and the pair is
    # itself a signal that the reported extent is wider than the real blob.
    out = find_blobs(blob_sample, window=0x1000, step=0x800, min_entropy=7.0)
    hit = next(c for c in out["candidates"] if c["reason"] == "high entropy")
    assert hit["location"] == ".text, .rsrc"


def test_the_overlay_is_always_a_candidate_even_at_low_entropy(fake_pefile, blob_sample):
    # The planted overlay is plain ASCII, so entropy can never find it - and the
    # overlay is where droppers stash payloads. Reporting it unconditionally is
    # what makes this compose with the PE parse rather than duplicate it.
    out = find_blobs(blob_sample, window=0x1000, step=0x800, min_entropy=7.0)
    overlay = [c for c in out["candidates"] if c["reason"] == "overlay"]
    assert len(overlay) == 1
    assert overlay[0]["offset"] == 0x9000
    assert overlay[0]["entropy"] < 7.0


def test_candidates_come_back_in_offset_order(fake_pefile, blob_sample):
    out = find_blobs(blob_sample, window=0x1000, step=0x800, min_entropy=7.0)
    offsets = [c["offset"] for c in out["candidates"]]
    assert offsets == sorted(offsets)


def test_the_report_echoes_the_parameters_it_scanned_with(fake_pefile, blob_sample):
    # A candidate list means nothing without the threshold that produced it, and
    # "found nothing" means nothing without the window size.
    out = find_blobs(blob_sample, window=0x1000, step=0x800, min_entropy=7.25)
    assert out["window"] == 0x1000
    assert out["step"] == 0x800
    assert out["min_entropy"] == 7.25
    assert out["file_size"] == os.path.getsize(blob_sample)


def test_a_non_pe_file_still_yields_entropy_candidates(blob_sample, monkeypatch):
    def boom(path, fast_load=False):
        raise ValueError("not a PE")

    monkeypatch.setitem(sys.modules, "pefile", types.SimpleNamespace(PE=boom))
    out = find_blobs(blob_sample, window=0x1000, step=0x800, min_entropy=7.0)

    # Shellcode and raw blobs are not PEs, and losing the entropy scan because
    # the section table could not be read would be the wrong trade.
    assert [c for c in out["candidates"] if c["reason"] == "high entropy"]
    assert out["candidates"][0]["location"] == ""
    assert any("not a PE" in note for note in out["partial_errors"])


def test_a_clean_scan_reports_no_partial_errors(fake_pefile, blob_sample):
    out = find_blobs(blob_sample, window=0x1000, step=0x800, min_entropy=7.0)
    assert out["partial_errors"] == []


def test_the_candidate_list_is_capped_and_says_when_it_truncated(fake_pefile,
                                                                 blob_sample):
    out = find_blobs(blob_sample, window=0x1000, step=0x800, min_entropy=7.0, top=1)
    assert len(out["candidates"]) == 1
    assert out["truncated"] is True


def test_an_untruncated_report_says_so(fake_pefile, blob_sample):
    out = find_blobs(blob_sample, window=0x1000, step=0x800, min_entropy=7.0, top=50)
    assert out["truncated"] is False


def test_find_blobs_never_writes_anything(fake_pefile, blob_sample, tmp_path):
    before = sorted(p.name for p in tmp_path.iterdir())
    find_blobs(blob_sample, window=0x1000, step=0x800, min_entropy=7.0)
    assert sorted(p.name for p in tmp_path.iterdir()) == before


def test_the_report_carries_no_sample_bytes(fake_pefile, blob_sample):
    """Offsets and entropies cross to the host; bytes never do.

    find_blobs runs over a live sample and its output is pulled to the clean
    host, so a hexdump field here would be a host-clean violation by design -
    decode_blob is the one path that reports bytes, and it caps its own.
    """
    out = find_blobs(blob_sample, window=0x1000, step=0x800, min_entropy=7.0)
    flat = repr(out)
    for banned in ("hexdump", "bytes", "data", "preview"):
        assert banned not in flat


def test_a_high_entropy_overlay_is_one_candidate_not_two(tmp_path, monkeypatch):
    """An entropy run inside the overlay is the same finding, reported once.

    Observed on real kernel32.dll: its authenticode signature is both the
    overlay and high-entropy, so the scan returned two candidates naming the
    same bytes - and every signed binary would carry that duplicate for the
    analyst to reconcile.
    """
    import random

    class _OverlayPE:
        def __init__(self, path, fast_load=False):
            self.sections = [_FakeSection(b".text", 0x1000, 0x1000, 0x400, 0x1000)]

        def get_overlay_data_start_offset(self):
            return 0x1400

    monkeypatch.setitem(sys.modules, "pefile",
                        types.SimpleNamespace(PE=_OverlayPE))
    rng = random.Random(99)
    path = tmp_path / "signed.bin"
    path.write_bytes(b"\x00" * 0x1400
                     + bytes(rng.randrange(256) for _ in range(0x3000)))

    out = find_blobs(str(path), window=0x1000, step=0x800, min_entropy=7.0)

    assert len(out["candidates"]) == 1
    only = out["candidates"][0]
    assert only["offset"] == 0x1400
    assert "overlay" in only["reason"]
    assert "high entropy" in only["reason"]
    # The entropy the entropy scan would have reported is still there.
    assert only["entropy"] > 7.0


def test_an_entropy_run_outside_the_overlay_is_kept_separate(fake_pefile, blob_sample):
    # Only a run INSIDE the overlay is absorbed. The planted .rsrc payload and
    # the overlay are two different findings and must stay two candidates.
    out = find_blobs(blob_sample, window=0x1000, step=0x800, min_entropy=7.0)
    reasons = sorted(c["reason"] for c in out["candidates"])
    assert reasons == ["high entropy", "overlay"]


def test_raw_mode_reports_no_sections_and_no_parse_error(tmp_path):
    from core.runner.vmtools import find_blobs as fb
    p = tmp_path / "sc.bin"
    p.write_bytes(bytes(range(256)) * 32)
    out = fb.find_blobs(str(p), window=0x100, min_entropy=7.0, raw=True)
    assert out["partial_errors"] == []
    assert all(c["location"] == "" for c in out["candidates"])
