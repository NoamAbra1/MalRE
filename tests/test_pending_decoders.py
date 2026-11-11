"""Tests for the host review queue of run-written decoders (scripts/pending_decoders.py)."""

from __future__ import annotations

import json

from scripts import pending_decoders

_SRC = "def decode(data, params):\n    return data\n"
_OK = {"sha256": "ab" * 32}


def _spec(*steps):
    return json.dumps({"steps": list(steps), "ranges": [{"length": 4}]})


def _step(name="unfold", src=_SRC, params=None):
    return {"custom": {"name": name, "source": src, "params": params or {}}}


def _pull(root, case, spec, result, tag="0123456789abcdef"):
    logs = root / case / "tool-logs"
    logs.mkdir(parents=True)
    (logs / f"decode_spec_{tag}.json").write_text(spec)
    if result is not None:
        (logs / f"decode_blob_{tag}.json").write_text(json.dumps(result))


def test_collect_dedupes_by_source_hash(tmp_path):
    _pull(tmp_path, "case-a", _spec(_step(params={"k": 1})), _OK)
    _pull(tmp_path, "case-b", _spec(_step(params={"k": 2})), _OK)
    (entry,) = pending_decoders.collect(tmp_path)
    assert entry["name"] == "unfold"
    assert entry["cases"] == ["case-a", "case-b"]
    assert entry["params"] == [{"k": 1}, {"k": 2}]
    assert [p.split("/")[-3] for p in entry["spec_paths"]] == ["case-a", "case-b"]
    assert "source" not in entry


def test_collect_skips_failed_and_non_custom(tmp_path):
    _pull(tmp_path, "failed", _spec(_step()), {"error": "boom"})
    _pull(tmp_path, "builtin", _spec({"builtin": "xor"}), _OK)
    _pull(tmp_path, "no-result", _spec(_step()), None)
    assert pending_decoders.collect(tmp_path) == []


def test_collect_skips_non_utf8_files(tmp_path):
    _pull(tmp_path, "case-a", _spec(_step()), _OK)
    (tmp_path / "case-a" / "tool-logs" / "decode_spec_bad.json").write_bytes(b"\xff\xfe\x00")
    assert len(pending_decoders.collect(tmp_path)) == 1


def test_collect_lists_all_names_for_one_hash(tmp_path):
    _pull(tmp_path, "case-a", _spec(_step(name="first")), _OK)
    _pull(tmp_path, "case-b", _spec(_step(name="second")), _OK)
    (entry,) = pending_decoders.collect(tmp_path)
    assert entry["name"] == "first"
    assert entry["names"] == ["first", "second"]


def test_main_prints_decoder_without_source(tmp_path, capsys):
    _pull(tmp_path, "case-a", _spec(_step()), _OK)
    assert pending_decoders.main([str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "unfold" in out and "case-a" in out and "def decode" not in out


def test_main_exits_zero_with_no_cases(tmp_path, capsys):
    assert pending_decoders.main([str(tmp_path)]) == 0
    assert pending_decoders.main([str(tmp_path / "missing")]) == 0
    assert "no run-written decoders found" in capsys.readouterr().out


def test_main_prints_each_uses_params_as_compact_sorted_json(tmp_path, capsys):
    _pull(tmp_path, "case-a", _spec(_step(params={"nonce": "00", "key": "ab"})), _OK)
    _pull(tmp_path, "case-b", _spec(_step(params={"key": "cd"})), _OK)
    pending_decoders.main([str(tmp_path)])
    lines = capsys.readouterr().out.splitlines()
    assert [line for line in lines if line.startswith("  params: ")] == [
        '  params: {"key":"ab","nonce":"00"}', '  params: {"key":"cd"}']
