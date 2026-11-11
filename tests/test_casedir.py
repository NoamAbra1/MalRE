from pathlib import Path

from core.runner.casedir import CaseDir, CaseManager, case_dirname
from core.runner.transport import LocalTransport

SHA_A = "a1b2c3d4e5f6" + "0" * 52  # 64 hex chars
SHA_B = "f6e5d4c3b2a1" + "0" * 52


def test_case_dirname_format():
    assert case_dirname(1, SHA_A) == "001-a1b2c3d4e5f6"
    assert case_dirname(42, SHA_B) == "042-f6e5d4c3b2a1"


def test_create_then_reuse_same_sample(tmp_path):
    mgr = CaseManager(LocalTransport(), str(tmp_path))
    first = mgr.resolve_or_create(SHA_A)
    assert first.root.endswith("001-a1b2c3d4e5f6")
    assert (tmp_path / "001-a1b2c3d4e5f6" / "tool-logs").is_dir()
    assert (tmp_path / "001-a1b2c3d4e5f6" / "decompilation").is_dir()
    assert first.sample_path.endswith(f"sample/{SHA_A}.bin")

    # Same sample, no --new: reuse the exact same case dir.
    again = mgr.resolve_or_create(SHA_A)
    assert again.root == first.root
    assert sorted(p.name for p in tmp_path.iterdir()) == ["001-a1b2c3d4e5f6"]


def test_new_flag_increments(tmp_path):
    mgr = CaseManager(LocalTransport(), str(tmp_path))
    mgr.resolve_or_create(SHA_A)
    forced = mgr.resolve_or_create(SHA_A, new=True)
    assert forced.root.endswith("002-a1b2c3d4e5f6")


def test_distinct_samples_get_distinct_numbers(tmp_path):
    mgr = CaseManager(LocalTransport(), str(tmp_path))
    a = mgr.resolve_or_create(SHA_A)
    b = mgr.resolve_or_create(SHA_B)
    assert a.root.endswith("001-a1b2c3d4e5f6")
    assert b.root.endswith("002-f6e5d4c3b2a1")


# --- DC2/DC3/DC4: the case layout carries only what something writes ------- #

def test_the_case_layout_is_exactly_what_the_pipeline_writes(tmp_path):
    # Every subdir here has a producer: sample/ holds the defanged .bin,
    # tool-logs/ every raw tool output, decompilation/ the Ghidra index and
    # .c files. xrefs/ and disassembly/ were created for every case and never
    # written to - Ghidra's xrefs land in decompilation/xrefs.json.
    mgr = CaseManager(LocalTransport(), str(tmp_path))
    case = mgr.resolve_or_create(SHA_A)

    made = sorted(p.name for p in Path(case.root).iterdir() if p.is_dir())
    assert made == ["decompilation", "sample", "tool-logs"]


def test_there_is_no_disassembly_property():
    # Referenced only by a test double, and nothing ever produced a
    # disassembly artifact.
    assert not hasattr(CaseDir(root="r", sha256=SHA_A), "disassembly")


def test_there_is_no_index_md_property():
    # Nothing ever created or wrote INDEX.md, while the module docstring listed
    # it in the layout as though it existed.
    assert not hasattr(CaseDir(root="r", sha256=SHA_A), "index_md")


def test_the_properties_that_do_have_producers_are_intact():
    case = CaseDir(root="C:/cases/001-aaaaaaaaaaaa", sha256=SHA_A)
    assert case.sample_dir.endswith("/sample")
    assert case.tool_logs.endswith("/tool-logs")
    assert case.decompilation.endswith("/decompilation")
    assert case.state_json.endswith("/CURRENT_STATE.json")
    assert case.sample_path.endswith(f"/sample/{SHA_A}.bin")


def test_the_report_has_a_path_in_the_case():
    # The report was the one deliverable with no path: it lived in chat output,
    # and three of five real cases finished with none on disk.
    case = CaseDir(root="C:/cases/001-a1b2c3d4e5f6", sha256=SHA_A)
    assert case.report_md == "C:/cases/001-a1b2c3d4e5f6/REPORT.md"
