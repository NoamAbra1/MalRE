"""Ghidra's script and loader flags are pinned to the values the wrappers use."""

import pytest

from core.runner.validate import UnsafeCommandError, assert_safe_command

H = "a" * 64
ROOT = f"C:/cases/001-{'a' * 12}"
SAMPLE = f"{ROOT}/sample/{H}.bin"
GH = "C:/ghidra/support/analyzeHeadless.bat"


def _raw(processor="x86:LE:64:default", pre="RawEntry.java", loader="BinaryLoader",
         base="0", post="GhidraExport.java"):
    return [GH, f"{ROOT}/ghidra_proj", "proj", "-import", SAMPLE,
            "-loader", loader, "-loader-baseAddr", base, "-processor", processor,
            "-scriptPath", "C:/agent-helpers", "-preScript", pre, "0x10",
            "-postScript", post, f"{ROOT}/decompilation", f"{ROOT}/hi_sev_apis.txt"]


@pytest.mark.parametrize("processor", ["x86:LE:32:default", "x86:LE:64:default"])
def test_the_raw_shellcode_import_passes(processor):
    assert_safe_command("ghidra", _raw(processor=processor), SAMPLE)


REFUSED = {
    "other pre-script": {"pre": "Evil.java"},
    "pre-script by path": {"pre": "C:/evil/RawEntry.java"},
    "other post-script": {"post": "Evil.java"},
    "other loader": {"loader": "PeLoader"},
    "arm processor": {"processor": "ARM:LE:32:v8"},
    "base not hex": {"base": "zz"},
}


@pytest.mark.parametrize("kw", REFUSED.values(), ids=REFUSED)
def test_any_other_flag_value_is_refused(kw):
    with pytest.raises(UnsafeCommandError):
        assert_safe_command("ghidra", _raw(**kw), SAMPLE)


def test_a_flag_with_no_value_is_refused():
    argv = _raw()[:-4] + ["-postScript"]
    with pytest.raises(UnsafeCommandError):
        assert_safe_command("ghidra", argv, SAMPLE)


def test_analyzeheadless_is_checked_under_any_tool_name():
    with pytest.raises(UnsafeCommandError):
        assert_safe_command("strings", _raw(post="Evil.java"), SAMPLE)


@pytest.mark.parametrize("quoted", ['"-postScript"', "'-postScript'", " -postScript "])
def test_a_quoted_or_padded_flag_token_is_still_checked(quoted):
    argv = [quoted if t == "-postScript" else t for t in _raw(post="Evil.java")]
    with pytest.raises(UnsafeCommandError):
        assert_safe_command("ghidra", argv, SAMPLE)
