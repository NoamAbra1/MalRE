"""The TUI's read side: what a case looks like from the host's pulled copy."""

import json
import os

import pytest

from core.runner.state import AnalysisState
from tui import cases

CASE = "012-" + "e" * 12


def _state(**over) -> str:
    return AnalysisState.model_validate(over).model_dump_json()


@pytest.fixture
def root(tmp_path):
    r = tmp_path / "cases"
    (r / CASE / "tool-logs").mkdir(parents=True)
    return r


def _write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode("utf-8") if isinstance(text, str) else text)


def test_a_valid_state_comes_back_validated(root):
    _write(root / CASE / "CURRENT_STATE.json", _state(current_stage="TRIAGE"))
    out = cases.read_state(root / CASE)
    assert out["state_status"] == "valid" and out["state"]["current_stage"] == "TRIAGE"


def test_a_state_with_a_utf8_bom_is_still_valid(root):
    _write(root / CASE / "CURRENT_STATE.json", b"\xef\xbb\xbf" + _state().encode())
    assert cases.read_state(root / CASE)["state_status"] == "valid"


def test_an_unparseable_state_is_legacy_with_the_parse_error(root):
    _write(root / CASE / "CURRENT_STATE.json", '{"current_stage": ')
    out = cases.read_state(root / CASE)
    assert out["state_status"] == "legacy"
    assert out["raw"] == '{"current_stage": '
    assert out["errors"][0].startswith("not valid JSON")


def test_a_schema_invalid_state_is_legacy_with_the_validation_errors(root):
    _write(root / CASE / "CURRENT_STATE.json", json.dumps({"current_stage": "NOPE"}))
    out = cases.read_state(root / CASE)
    assert out["state_status"] == "legacy"
    assert out["raw"] == {"current_stage": "NOPE"}
    assert any(e.startswith("current_stage:") for e in out["errors"])


def test_a_missing_state_is_reported_missing(root):
    assert cases.read_state(root / CASE) == {"state_status": "missing"}


def test_the_list_skips_strays_and_orders_by_case_number(root):
    (root / "notes").mkdir()
    (root / ("013-" + "E" * 12)).mkdir()
    _write(root / ("014-" + "f" * 12), "a file, not a case dir")
    (root / ("999-" + "b" * 12)).mkdir()
    (root / ("1000-" + "a" * 12)).mkdir()
    rows = cases.list_cases(root)
    assert [r["case"] for r in rows] == ["1000-" + "a" * 12, "999-" + "b" * 12, CASE]


def test_a_row_carries_state_fields_and_never_infers_a_verdict(root):
    _write(root / CASE / "CURRENT_STATE.json", _state(
        sample_metadata={"filename": "x.exe", "file_type": "PE32", "hashes": {"sha256": "e" * 64}},
        triage_results={"packer_detected": "UPX"},
        lineage={"children": [{"sha256": "c" * 64, "case": "013-cccccccccccc",
                               "format": "pe", "method": "decode"}]},
    ))
    _write(root / CASE / "REPORT.md", "**Verdict: MALICIOUS.**")
    (row,) = cases.list_cases(root)
    assert row["sha256"] == "e" * 64 and row["filename"] == "x.exe" and row["packer"] == "UPX"
    assert row["verdict"] == {"label": "", "confidence": ""}
    assert row["has_report"] is True and row["child_count"] == 1
    assert row["state_status"] == "valid" and row["updated"]


def test_a_report_is_read_when_present_and_none_when_absent(root):
    assert cases.read_report(root / CASE) is None
    _write(root / CASE / "REPORT.md", "# R\n")
    assert cases.read_report(root / CASE) == "# R\n"


def test_listing_skips_excluded_dirs_and_non_text_files(root):
    for rel in ("tool-logs/a.json", "sample/s.json", "ghidra_proj/g.txt", "_incoming/i.txt",
                "tool-logs/a.bin", "decompilation/decompiled/f.c"):
        _write(root / CASE / rel, "x")
    paths = [a["path"] for a in cases.list_artifacts(root / CASE)]
    assert sorted(paths) == ["decompilation/decompiled/f.c", "tool-logs/a.json"]


def test_listing_skips_a_symlink_that_leaves_the_case(root, tmp_path):
    _write(tmp_path / "outside.json", "{}")
    try:
        os.symlink(tmp_path / "outside.json", root / CASE / "tool-logs" / "link.json")
    except (OSError, NotImplementedError):
        pytest.skip("this OS user cannot create symlinks")
    assert cases.list_artifacts(root / CASE) == []


def test_a_case_dir_that_is_a_symlink_out_of_the_root_is_not_found(root, tmp_path):
    (tmp_path / "elsewhere").mkdir()
    try:
        os.symlink(tmp_path / "elsewhere", root / ("015-" + "d" * 12), target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("this OS user cannot create symlinks")
    with pytest.raises(cases.CaseNotFound):
        cases.resolve_case(root, "015-" + "d" * 12)


@pytest.mark.parametrize("case", ["12-" + "e" * 12, "012-" + "E" * 12, "../" + CASE, "013-" + "e" * 12])
def test_a_malformed_or_absent_case_is_not_found(root, case):
    with pytest.raises(cases.CaseNotFound):
        cases.resolve_case(root, case)


def test_a_chunk_never_splits_a_multibyte_character(root):
    _write(root / CASE / "tool-logs" / "u.txt", "a" * 10 + "é" + "z")
    first = cases.read_artifact(root / CASE, "tool-logs/u.txt", 0, 11)
    assert first["text"] == "a" * 10 and first["next_offset"] == 10 and first["eof"] is False
    rest = cases.read_artifact(root / CASE, "tool-logs/u.txt", 10, 100)
    assert rest["text"] == "éz" and rest["eof"] is True


def test_a_one_byte_read_on_a_multibyte_character_still_advances(root):
    _write(root / CASE / "tool-logs" / "u.txt", "éé")
    out = cases.read_artifact(root / CASE, "tool-logs/u.txt", 0, 1)
    assert out["next_offset"] == 1


def test_invalid_utf8_is_replaced_not_raised(root):
    _write(root / CASE / "tool-logs" / "b.txt", b"ok\xff\xfeok")
    assert "�" in cases.read_artifact(root / CASE, "tool-logs/b.txt")["text"]


def test_a_big_file_is_read_one_chunk_at_a_time(root):
    _write(root / CASE / "tool-logs" / "big.txt", "a" * (600 * 1024))
    out = cases.read_artifact(root / CASE, "tool-logs/big.txt", 0, 10**9)
    assert len(out["text"]) == cases.CHUNK_MAX
    assert out["next_offset"] == cases.CHUNK_MAX and out["size"] == 600 * 1024 and out["eof"] is False


def test_a_read_at_the_end_is_empty_and_eof(root):
    _write(root / CASE / "tool-logs" / "s.txt", "abc")
    out = cases.read_artifact(root / CASE, "tool-logs/s.txt", 3)
    assert out["text"] == "" and out["eof"] is True


@pytest.mark.parametrize("offset,length", [(-1, 10), (0, 0), (True, 10), (0, "5")])
def test_a_bad_offset_or_length_is_refused(root, offset, length):
    _write(root / CASE / "tool-logs" / "s.txt", "abc")
    with pytest.raises(ValueError):
        cases.read_artifact(root / CASE, "tool-logs/s.txt", offset, length)


def test_a_missing_artifact_is_file_not_found(root):
    with pytest.raises(FileNotFoundError):
        cases.read_artifact(root / CASE, "tool-logs/none.json")


@pytest.mark.parametrize("path", [
    "../x.json", "sample/s.json", "ghidra_proj/g.txt", "_incoming/i.txt",
    "tool-logs/a.bin", "C:/x.txt", "tool-logs/a.json:ads", "GHIDRA~1/x.json", ""
])
def test_read_artifact_refuses_dangerous_paths(root, path):
    for rel in ("../x.json", "sample/s.json", "ghidra_proj/g.txt", "_incoming/i.txt",
                "tool-logs/a.bin", "C:/x.txt", "tool-logs/a.json:ads", "GHIDRA~1/x.json"):
        if rel != "C:/x.txt":
            _write(root / CASE / rel, "x")
    with pytest.raises(ValueError):
        cases.read_artifact(root / CASE, path)


def test_read_artifact_refuses_a_symlink_that_leaves_the_case(root, tmp_path):
    _write(tmp_path / "outside.txt", "x")
    try:
        os.symlink(tmp_path / "outside.txt", root / CASE / "tool-logs" / "link.txt")
    except (OSError, NotImplementedError):
        pytest.skip("this OS user cannot create symlinks")
    with pytest.raises(ValueError):
        cases.read_artifact(root / CASE, "tool-logs/link.txt")


def test_a_symlinked_case_dir_outside_the_root_is_not_listed(root, tmp_path):
    (tmp_path / "elsewhere").mkdir()
    try:
        os.symlink(tmp_path / "elsewhere", root / ("015-" + "d" * 12), target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("this OS user cannot create symlinks")
    rows = cases.list_cases(root)
    assert [r["case"] for r in rows] == [CASE]


def test_a_symlinked_state_outside_the_case_reads_as_missing(root, tmp_path):
    _write(tmp_path / "state.json", _state(current_stage="TRIAGE"))
    try:
        os.symlink(tmp_path / "state.json", root / CASE / "CURRENT_STATE.json")
    except (OSError, NotImplementedError):
        pytest.skip("this OS user cannot create symlinks")
    out = cases.read_state(root / CASE)
    assert out == {"state_status": "missing"}


def test_a_symlinked_report_outside_the_case_reads_as_none(root, tmp_path):
    _write(tmp_path / "report.md", "# Outside\n")
    try:
        os.symlink(tmp_path / "report.md", root / CASE / "REPORT.md")
    except (OSError, NotImplementedError):
        pytest.skip("this OS user cannot create symlinks")
    assert cases.read_report(root / CASE) is None


SHA = "a" * 64


def _link(target, link, **kw):
    try:
        os.symlink(target, link, **kw)
    except (OSError, NotImplementedError):
        pytest.skip("this OS user cannot create symlinks")


@pytest.fixture
def sample_bin(root):
    p = root / CASE / "sample" / f"{SHA}.bin"
    _write(p, b"MZ\x90\x00SAMPLEBYTES")
    return p


def test_listing_skips_a_symlink_onto_a_sample_inside_the_case(root, sample_bin):
    _link(sample_bin, root / CASE / "tool-logs" / "x.txt")
    assert cases.list_artifacts(root / CASE) == []


def test_read_artifact_refuses_a_symlink_onto_a_sample_inside_the_case(root, sample_bin):
    _link(sample_bin, root / CASE / "tool-logs" / "x.txt")
    with pytest.raises(ValueError):
        cases.read_artifact(root / CASE, "tool-logs/x.txt")


def test_read_artifact_refuses_a_txt_symlink_onto_a_bin_elsewhere_in_the_case(root):
    _write(root / CASE / "tool-logs" / "dump.bin", b"MZ")
    _link(root / CASE / "tool-logs" / "dump.bin", root / CASE / "tool-logs" / "x.txt")
    with pytest.raises(ValueError):
        cases.read_artifact(root / CASE, "tool-logs/x.txt")


def test_listing_skips_a_txt_symlink_onto_a_bin_elsewhere_in_the_case(root):
    _write(root / CASE / "tool-logs" / "dump.bin", b"MZ")
    _link(root / CASE / "tool-logs" / "dump.bin", root / CASE / "tool-logs" / "x.txt")
    assert cases.list_artifacts(root / CASE) == []


def test_a_report_symlinked_onto_a_sample_reads_as_none(root, sample_bin):
    _link(sample_bin, root / CASE / "REPORT.md")
    assert cases.read_report(root / CASE) is None


def test_a_report_symlinked_onto_a_sample_is_not_a_report_in_the_row(root, sample_bin):
    _link(sample_bin, root / CASE / "REPORT.md")
    assert cases.list_cases(root)[0]["has_report"] is False


def test_a_state_symlinked_onto_a_sample_reads_as_missing(root, sample_bin):
    _link(sample_bin, root / CASE / "CURRENT_STATE.json")
    assert cases.read_state(root / CASE) == {"state_status": "missing"}


def test_a_symlinked_state_and_report_do_not_set_updated(root, sample_bin):
    _link(sample_bin, root / CASE / "CURRENT_STATE.json")
    _link(sample_bin, root / CASE / "REPORT.md")
    assert cases.list_cases(root)[0]["updated"] == ""


def test_a_state_nested_past_the_recursion_limit_is_legacy(root):
    _write(root / CASE / "CURRENT_STATE.json", "[" * 200_000 + "]" * 200_000)
    out = cases.read_state(root / CASE)
    assert out["state_status"] == "legacy" and out["errors"][0].startswith("not valid JSON")


def test_one_deeply_nested_state_does_not_break_the_list(root):
    _write(root / CASE / "CURRENT_STATE.json", "[" * 200_000 + "]" * 200_000)
    _write(root / ("013-" + "f" * 12) / "CURRENT_STATE.json", _state(current_stage="TRIAGE"))
    rows = {r["case"]: r["state_status"] for r in cases.list_cases(root)}
    assert rows == {CASE: "legacy", "013-" + "f" * 12: "valid"}


def test_an_unexpected_error_on_one_case_makes_only_that_row_legacy(root, monkeypatch):
    other = "013-" + "f" * 12
    _write(root / other / "CURRENT_STATE.json", _state(current_stage="TRIAGE"))
    real = cases.read_state

    def flaky(case_dir):
        if case_dir.name == CASE:
            raise OSError("locked")
        return real(case_dir)

    monkeypatch.setattr(cases, "read_state", flaky)
    rows = {r["case"]: r["state_status"] for r in cases.list_cases(root)}
    assert rows == {CASE: "legacy", other: "valid"}


def test_a_state_carrying_nan_reads_without_a_non_finite_float(root):
    st = json.loads(_state())
    st["triage_results"]["entropy"] = float("nan")
    _write(root / CASE / "CURRENT_STATE.json", json.dumps(st))
    out = cases.read_state(root / CASE)
    json.dumps(out, allow_nan=False)
    assert out["state_status"] == "valid"
