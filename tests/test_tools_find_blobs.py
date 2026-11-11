"""Tests for the find_blobs wrapper (core/runner/tools/find_blobs.py).

build_argv and parse are pure; run is orchestration over FakeTransport, so
these stay offline: no VM, no sample, no network.

find_blobs answers a question rather than producing a state patch, so it
follows the ghidra_query/decode_blob {"ok", "error", "data"} shape.
"""

from __future__ import annotations

import json

import pytest

from core.runner.tools import find_blobs
from core.runner.validate import assert_safe_command

from conftest import SAMPLE

_HELPER = "find_blobs.py"

_GOOD = json.dumps({
    "file_size": 0xA000,
    "window": 0x1000,
    "step": 0x800,
    "min_entropy": 7.4,
    "candidates": [
        {"offset": 0x4000, "length": 0x2800, "entropy": 7.98,
         "reason": "high entropy", "location": ".text, .rsrc"},
        {"offset": 0x9000, "length": 0x1000, "entropy": 4.1,
         "reason": "overlay", "location": "overlay"},
    ],
    "truncated": False,
    "partial_errors": [],
})


# --- build_argv ------------------------------------------------------------- #

def test_build_argv_structure(cfg):
    argv = find_blobs.build_argv(cfg, SAMPLE)
    assert argv[0] == "python"
    assert argv[1] == f"C:/agent-helpers/{_HELPER}"
    assert argv[2] == SAMPLE


def test_build_argv_passes_the_guardrail(cfg):
    assert_safe_command("decode", find_blobs.build_argv(cfg, SAMPLE), SAMPLE)


def test_build_argv_with_every_parameter_passes_the_guardrail(cfg):
    argv = find_blobs.build_argv(cfg, SAMPLE, window=0x400, step=0x100,
                                 min_entropy=6.5, top=5)
    assert_safe_command("decode", argv, SAMPLE)


def test_defaults_are_left_to_the_helper(cfg):
    # Not restated here: two places to change one default is one place too many,
    # and a host-side default that drifts from the helper's makes the echoed
    # parameters in the report a lie.
    argv = find_blobs.build_argv(cfg, SAMPLE)
    for flag in ("--window", "--step", "--min-entropy", "--top"):
        assert flag not in argv


def test_explicit_parameters_are_passed_as_hex_or_number(cfg):
    argv = find_blobs.build_argv(cfg, SAMPLE, window=0x400, step=0x100,
                                 min_entropy=6.5, top=5)
    assert argv[argv.index("--window") + 1] == "0x400"
    assert argv[argv.index("--step") + 1] == "0x100"
    assert argv[argv.index("--min-entropy") + 1] == "6.5"
    assert argv[argv.index("--top") + 1] == "5"


@pytest.mark.parametrize("bad", [0, -1, "0x1000", 1.5, True, None])
def test_build_argv_rejects_a_bad_window(cfg, bad):
    if bad is None:
        return  # None means "use the helper default"
    with pytest.raises(ValueError):
        find_blobs.build_argv(cfg, SAMPLE, window=bad)


@pytest.mark.parametrize("bad", [0, -1, "0x100", 1.5, True])
def test_build_argv_rejects_a_bad_step(cfg, bad):
    with pytest.raises(ValueError):
        find_blobs.build_argv(cfg, SAMPLE, step=bad)


@pytest.mark.parametrize("bad", [-0.5, 8.5, 9, "7.4", True])
def test_build_argv_rejects_an_out_of_range_min_entropy(cfg, bad):
    # Entropy over one byte cannot exceed 8 bits, so a threshold above it can
    # only ever return nothing - and would read as "the sample is clean".
    with pytest.raises(ValueError):
        find_blobs.build_argv(cfg, SAMPLE, min_entropy=bad)


@pytest.mark.parametrize("good", [0.0, 7.4, 8.0])
def test_build_argv_accepts_min_entropy_at_the_bounds(cfg, good):
    argv = find_blobs.build_argv(cfg, SAMPLE, min_entropy=good)
    assert argv[argv.index("--min-entropy") + 1] == str(good)


@pytest.mark.parametrize("bad", [0, -1, 1.5, "5", True])
def test_build_argv_rejects_a_bad_top(cfg, bad):
    with pytest.raises(ValueError):
        find_blobs.build_argv(cfg, SAMPLE, top=bad)


@pytest.mark.parametrize("window,ceiling", [
    (1, 0.0),      # a one-byte window carries no entropy at all
    (32, 5.0),
    (64, 6.0),     # case 011's window
    (256, 8.0),    # at 256 the per-byte 8-bit cap starts binding instead
    (4096, 8.0),
])
def test_the_entropy_ceiling_is_the_lower_of_log2_window_and_eight(window, ceiling):
    assert find_blobs._entropy_ceiling(window) == ceiling


def test_build_argv_rejects_a_min_entropy_above_the_window_ceiling(cfg):
    # Entropy over N samples cannot exceed log2(N). A 32-byte window tops out
    # at 5.0, so 6.0 is the same guaranteed-empty scan the 8.0 bound rejects.
    with pytest.raises(ValueError):
        find_blobs.build_argv(cfg, SAMPLE, window=32, min_entropy=6.0)


def test_build_argv_accepts_a_min_entropy_exactly_at_the_window_ceiling(cfg):
    # 64 distinct bytes in a 64-byte window score exactly 6.0, so this is
    # matchable - unlike anything above it.
    argv = find_blobs.build_argv(cfg, SAMPLE, window=64, min_entropy=6.0)
    assert argv[argv.index("--min-entropy") + 1] == "6.0"


def test_a_min_entropy_alone_is_not_checked_against_a_window_it_cannot_know(cfg):
    # build_argv deliberately does not re-default window, so with window
    # omitted there is no ceiling to check against - the helper's default
    # applies and only the echoed-back report can be judged.
    find_blobs.build_argv(cfg, SAMPLE, min_entropy=6.0)



# --- parse ------------------------------------------------------------------ #

def test_parse_wraps_a_successful_report():
    out = find_blobs.parse(_GOOD)
    assert out["ok"] is True
    assert out["error"] is None
    assert len(out["data"]["candidates"]) == 2


def test_parse_surfaces_a_helper_error():
    out = find_blobs.parse(json.dumps({"error": "OSError: no such file"}))
    assert out["ok"] is False
    assert "no such file" in out["error"]


@pytest.mark.parametrize("stdout", ["", "not json", "<html>", "{", "[]", "null"])
def test_parse_never_raises_on_junk(stdout):
    out = find_blobs.parse(stdout)
    assert out["ok"] is False
    assert out["data"] is None


def test_parse_rejects_an_object_that_is_not_a_find_blobs_report():
    out = find_blobs.parse(json.dumps({"sha256": "a" * 64}))
    assert out["ok"] is False


def test_parse_includes_returncode_and_stderr_when_output_is_unparseable():
    out = find_blobs.parse("", returncode=1, stderr="Traceback ...")
    assert "return code 1" in out["error"]
    assert "Traceback" in out["error"]


def test_a_partial_scan_is_surfaced_as_a_warning_not_a_success():
    # The section table failing costs every candidate its location. Reporting
    # ok=True with blank locations would read as "in no section".
    report = json.loads(_GOOD)
    report["partial_errors"] = ["sections: ValueError: not a PE"]
    out = find_blobs.parse(json.dumps(report))

    assert out["ok"] is True  # the entropy scan still succeeded
    assert "not a PE" in " ".join(out["warnings"])


def test_a_clean_scan_carries_no_warnings():
    assert find_blobs.parse(_GOOD)["warnings"] == []


def test_a_truncated_candidate_list_warns():
    # "twenty candidates" without "and there were more" invites treating the
    # list as exhaustive.
    report = json.loads(_GOOD)
    report["truncated"] = True
    out = find_blobs.parse(json.dumps(report))
    assert any("truncated" in w or "more" in w for w in out["warnings"])


def test_an_empty_candidate_list_says_absence_is_not_evidence():
    # The failure mode this pipeline exists to avoid: no candidates reading as
    # "there is no embedded payload" rather than "none above this threshold".
    report = json.loads(_GOOD)
    report["candidates"] = []
    out = find_blobs.parse(json.dumps(report))

    assert out["ok"] is True
    warning = " ".join(out["warnings"])
    assert "7.4" in warning, "the threshold that found nothing must be stated"
    assert "0x1000" in warning or "4096" in warning, "so must the window"
    assert "not evidence" in warning


def test_a_threshold_near_the_ceiling_warns_even_when_candidates_were_found():
    # Case 011: window 64 (ceiling 6.0) at min_entropy 5.6 returned three
    # candidates, so the empty-list warning stayed silent - while the scan
    # could only ever match ciphertext. A payload stored raw was reported
    # absent and the analyst concluded it was not embedded.
    report = json.loads(_GOOD)
    report["window"] = 64
    report["min_entropy"] = 5.6
    out = find_blobs.parse(json.dumps(report))

    assert out["ok"] is True
    assert report["candidates"], "the point of this test is a non-empty list"
    warning = " ".join(out["warnings"])
    assert "5.6" in warning, "the saturating threshold must be stated"
    assert "6.0" in warning, "so must the ceiling it is up against"


def test_a_threshold_clear_of_the_ceiling_does_not_warn():
    # The MCP default: window 4096, min_entropy 7.4, ceiling 8.0. Must stay
    # quiet or the warning is noise on every ordinary scan.
    assert find_blobs.parse(_GOOD)["warnings"] == []


def test_a_non_numeric_window_in_the_report_does_not_crash_the_ceiling_check():
    report = json.loads(_GOOD)
    report["window"] = None
    find_blobs.parse(json.dumps(report))



# --- run -------------------------------------------------------------------- #

def test_run_logs_the_raw_report_and_returns_the_parse(cfg, case, transport_factory):
    transport = transport_factory({_HELPER: _GOOD})
    out = find_blobs.run(cfg, transport, case, SAMPLE)

    assert out["ok"] is True
    logged = f"{case.tool_logs}/find_blobs.json"
    assert json.loads(transport.written[logged])["file_size"] == 0xA000


def test_run_logs_a_rescan_under_its_own_name(cfg, case, transport_factory):
    # Re-scanning with a smaller window to hunt a small config is the normal
    # workflow, and a shared filename would overwrite the first scan's report.
    transport = transport_factory({_HELPER: _GOOD})
    find_blobs.run(cfg, transport, case, SAMPLE)
    find_blobs.run(cfg, transport, case, SAMPLE, window=0x100, min_entropy=6.0)

    assert len(transport.written) == 2


def test_run_returns_the_error_without_calling_the_transport(cfg, case,
                                                             transport_factory):
    transport = transport_factory({_HELPER: _GOOD})
    out = find_blobs.run(cfg, transport, case, SAMPLE, window=0)

    assert out["ok"] is False
    assert transport.ran == []
    assert transport.written == {}


def test_run_never_writes_sample_bytes(cfg, case, transport_factory):
    transport = transport_factory({_HELPER: _GOOD})
    find_blobs.run(cfg, transport, case, SAMPLE)
    for body in transport.written.values():
        assert "hexdump" not in body
