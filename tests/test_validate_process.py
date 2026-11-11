"""Adversarial tests for the -process form of the sample-as-data guardrail.

A Ghidra query addresses the program by its NAME inside the retained project,
not by its path, so the argv carries no sample path. Ghidra names an imported
program after its file basename, which for us is the already-defanged
<sha256>.bin - so the defang check still applies, to that token instead.

The POINT of this file is rejection. A green run is a safety claim.
"""

import pytest

from core.runner.validate import UnsafeCommandError, assert_safe_command

HASH = "a" * 64
SAMPLE = f"C:/cases/001-{'a'*12}/sample/{HASH}.bin"
PROJ = "C:/cases/001-aaaaaaaaaaaa/ghidra_proj"
HEADLESS = "C:/ghidra/support/analyzeHeadless.bat"


def _query_argv(process_value, *extra):
    return [
        HEADLESS, PROJ, "proj",
        "-process", process_value,
        "-noanalysis",
        "-scriptPath", "C:/agent-helpers",
        "-postScript", "GhidraQuery.java", "xrefs",
        "C:/cases/001-aaaaaaaaaaaa/queries", *extra,
    ]


def test_the_canonical_query_is_allowed():
    assert_safe_command("ghidra", _query_argv(f"{HASH}.bin"), SAMPLE)


UNSAFE = {
    "undefanged exe name": f"{HASH}.exe",
    "generic exe name": "payload.exe",
    "generic bin name": "sample.bin",
    "double extension": f"{HASH}.bin.exe",
    "short hash": "aaaa.bin",
    "non-hex hash": f"{'z' * 64}.bin",
    "path component forward": f"C:/evil/{HASH}.bin",
    "path component back": f"C:\\evil\\{HASH}.bin",
    "traversal": f"../../{HASH}.bin",
    "dot-slash prefix": f"./{HASH}.bin",
}


@pytest.mark.parametrize("value", UNSAFE.values(), ids=UNSAFE)
def test_bad_process_targets_are_refused(value):
    with pytest.raises(UnsafeCommandError):
        assert_safe_command("ghidra", _query_argv(value), SAMPLE)


def test_argv_with_neither_sample_nor_process_is_refused():
    argv = [HEADLESS, PROJ, "proj", "-noanalysis", "-postScript", "GhidraQuery.java"]
    with pytest.raises(UnsafeCommandError):
        assert_safe_command("ghidra", argv, SAMPLE)


def test_sample_as_argv0_still_refused_even_with_a_valid_process_token():
    argv = [SAMPLE, PROJ, "proj", "-process", f"{HASH}.bin"]
    with pytest.raises(UnsafeCommandError):
        assert_safe_command("ghidra", argv, SAMPLE)


EXEC_AND_NET = {
    "exec verb": "cmd",
    "powershell": "powershell",
    "network verb": "curl",
    "certutil": "certutil",
}


@pytest.mark.parametrize("token", EXEC_AND_NET.values(), ids=EXEC_AND_NET)
def test_exec_and_network_verbs_still_refused_in_a_process_argv(token):
    with pytest.raises(UnsafeCommandError):
        assert_safe_command("ghidra", _query_argv(f"{HASH}.bin", token), SAMPLE)


METACHARS = {"chain": "a&b", "pipe": "a|b", "subshell": "$(x)", "newline": "a\nb"}


@pytest.mark.parametrize("token", METACHARS.values(), ids=METACHARS)
def test_metacharacters_still_refused_in_a_process_argv(token):
    with pytest.raises(UnsafeCommandError):
        assert_safe_command("ghidra", _query_argv(f"{HASH}.bin", token), SAMPLE)


def test_process_flag_without_a_value_is_refused():
    argv = [HEADLESS, PROJ, "proj", "-process"]
    with pytest.raises(UnsafeCommandError):
        assert_safe_command("ghidra", argv, SAMPLE)


def test_a_non_ghidra_tool_cannot_use_the_process_form():
    # The -process escape exists for Ghidra project queries only. Letting any
    # tool omit the sample path would hand every wrapper a way around the check.
    argv = ["strings.exe", "-process", f"{HASH}.bin"]
    with pytest.raises(UnsafeCommandError):
        assert_safe_command("strings", argv, SAMPLE)


def test_duplicate_process_flag_is_refused():
    # Only the first occurrence would be validated; Ghidra's own option parsing
    # of which one wins is not ours to assume, so any duplicate is refused.
    argv = _query_argv(f"{HASH}.bin") + ["-process", "C:/evil/x.exe"]
    with pytest.raises(UnsafeCommandError):
        assert_safe_command("ghidra", argv, SAMPLE)


def test_process_naming_a_different_sample_is_refused():
    other_hash = "b" * 64
    with pytest.raises(UnsafeCommandError):
        assert_safe_command("ghidra", _query_argv(f"{other_hash}.bin"), SAMPLE)


@pytest.mark.parametrize("flag", ["-Process", "-PROCESS"])
def test_process_flag_case_variants_are_refused(flag):
    # argv.index is case-sensitive while Ghidra's own option parser is not; this
    # pins the fail-closed direction of that asymmetry.
    argv = [HEADLESS, PROJ, "proj", flag, f"{HASH}.bin"]
    with pytest.raises(UnsafeCommandError):
        assert_safe_command("ghidra", argv, SAMPLE)


def test_process_form_requires_analyzeheadless_as_argv0():
    argv = ["strings.exe", PROJ, "proj", "-process", f"{HASH}.bin"]
    with pytest.raises(UnsafeCommandError):
        assert_safe_command("ghidra", argv, SAMPLE)
