"""Tests for pairing custom decode specs with their results (core/runner/custom_decoders.py)."""

from __future__ import annotations

import json

import pytest

from core.runner import custom_decoders
from core.runner.vmtools.custom_step import source_sha256

_SRC = "def decode(data, params):\n    return data\n"
_STEP = {"custom": {"name": "unfold", "source": _SRC, "params": {"k": 1}}}
_OK = {"sha256": "ab" * 32}


def _spec(*steps):
    return json.dumps({"steps": list(steps), "ranges": [{"length": 4}]})


def _logs(spec, result, tag="0123456789abcdef"):
    logs = {f"decode_spec_{tag}.json": spec}
    if result is not None:
        logs[f"decode_blob_{tag}.json"] = result if isinstance(result, str) else json.dumps(result)
    return logs


@pytest.mark.parametrize("logs,count", [
    (_logs(_spec(_STEP), _OK), 1),
    (_logs(_spec(_STEP), {"error": "boom"}), 0),
    (_logs(_spec(_STEP), None), 0),
    (_logs(_spec(_STEP), "not json"), 0),
    (_logs(_spec(_STEP), {"results": [{"error": "x"}, _OK]}), 1),
    (_logs(_spec(_STEP), {"results": [{"error": "x"}]}), 0),
    (_logs(_spec({"xor": "ff"}), _OK), 0),
    ({**_logs(_spec(_STEP), _OK, "aaaaaaaaaaaaaaaa"), **_logs(_spec(_STEP), _OK, "bbbbbbbbbbbbbbbb")}, 2),
], ids=["success", "top-level-error", "no-result", "unparseable-result", "batch-one-ok",
        "batch-all-error", "no-custom-step", "same-source-twice"])
def test_succeeded_pairs_spec_with_result(logs, count):
    assert len(custom_decoders.succeeded(logs)) == count


def test_succeeded_describes_the_step():
    [found] = custom_decoders.succeeded(_logs(_spec(_STEP), _OK))

    assert found == {"name": "unfold", "source_sha256": source_sha256(_SRC), "source": _SRC,
                     "params": {"k": 1}, "spec": "decode_spec_0123456789abcdef.json"}


@pytest.mark.parametrize("spec", ["{", "[]", '{"steps": 3}', '{"steps": [3, {"custom": 4}]}'])
def test_succeeded_skips_a_malformed_spec(spec):
    assert custom_decoders.succeeded(_logs(spec, _OK)) == []
