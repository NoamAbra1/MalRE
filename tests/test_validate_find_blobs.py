"""Adversarial tests for the find_blobs guardrail surface.

`find_blobs.py` is the fourth entry ever added to `validate._KNOWN_HELPERS`,
which is a closed set precisely so that "ends in .py" is never enough. Widening
that set is a guardrail change, so these tests exist before the widening: the
point of them is REJECTION, and a failure here is a security incident rather
than a flaky test.

The new attack surface is the three agent-supplied scan parameters
(`--window`, `--step`, `--min-entropy`), each probed independently.
"""

import pytest

from core.runner.validate import (
    ALLOWED_TOOLS,
    UnsafeCommandError,
    assert_safe_command,
)

HASH = "a" * 64
SAMPLE = f"C:/cases/001-{'a' * 12}/sample/{HASH}.bin"
HELPER = "C:/agent-helpers/find_blobs.py"

# find_blobs reuses the "decode" logical tool rather than adding a member to
# ALLOWED_TOOLS: it is the same class of operation - read sample bytes as data
# through a python helper - and a new tool name would widen two gates instead
# of one.
TOOL = "decode"


def test_the_canonical_find_blobs_call_passes():
    assert_safe_command(
        TOOL,
        ["python", HELPER, SAMPLE, "--window", "0x1000", "--step", "0x800",
         "--min-entropy", "7.5"],
        SAMPLE,
    )


def test_find_blobs_needs_no_new_entry_in_the_tool_allow_list():
    assert TOOL in ALLOWED_TOOLS
    assert "find_blobs" not in ALLOWED_TOOLS
    assert "blobs" not in ALLOWED_TOOLS


# --- the helper allowlist stays a closed set, not a suffix check ------------- #
LOOKALIKE_HELPERS = [
    "C:/agent-helpers/find_blobs_evil.py",
    "C:/agent-helpers/find_blobs.py.exe",
    "C:/agent-helpers/evil_find_blobs.py",
    "C:/cases/001-aaaaaaaaaaaa/find_blobs.pyw",
    "C:/agent-helpers/find_blobs",
    "C:/agent-helpers/find_blob.py",
    "C:/agent-helpers/findblobs.py",
    "C:/agent-helpers/find_blobs.bat",
]


@pytest.mark.parametrize("helper", LOOKALIKE_HELPERS)
def test_lookalike_helper_names_blocked(helper):
    with pytest.raises(UnsafeCommandError):
        assert_safe_command(TOOL, ["python", helper, SAMPLE], SAMPLE)


# --- the sample is data, never a program ------------------------------------ #
SAMPLE_AS_PROGRAM_CASES = [
    ["python", SAMPLE],                                  # sample as the script
    [SAMPLE, "--window", "0x1000"],                      # sample as argv[0]
    ["python", HELPER],                                  # sample referenced nowhere
    ["python", HELPER, "--window", "0x1000"],            # still no sample
    ["python", SAMPLE, HELPER],                          # sample first, helper as data
]


@pytest.mark.parametrize("argv", SAMPLE_AS_PROGRAM_CASES)
def test_sample_must_appear_only_as_a_data_argument(argv):
    with pytest.raises(UnsafeCommandError):
        assert_safe_command(TOOL, argv, SAMPLE)


# --- verbs and metacharacters smuggled through the NEW value positions ------- #
SMUGGLED_TOKENS = [
    "cmd.exe",
    "CMD.EXE",
    "powershell",
    "PowerShell",
    "pwsh",
    "Invoke-Item",
    "Start-Process calc",
    "start calc",
    # The `./` and `.\` prefixes the audit named as untested: _normalize strips
    # them, so a prefixed verb must not slip past the deny-list.
    "./cmd.exe",
    ".\\cmd.exe",
    "./powershell",
    ".\\pwsh",
    "./rundll32",
    ".\\curl",
    "curl",
    "CURL",
    "wget",
    "certutil",
    "bitsadmin",
    "Invoke-WebRequest",
    "&& calc.exe",
    "; calc",
    "| sh",
    "$(calc)",
    "${calc}",
    "`calc`",
    "7.5 > out.bin",
    "7.5 < in.bin",
    "%comspec% /c calc",
    "%cmd%",
    "rundll32",
    "regsvr32",
    "wscript",
    "mshta",
]


@pytest.mark.parametrize("token", SMUGGLED_TOKENS)
@pytest.mark.parametrize("flag", ["--window", "--step", "--min-entropy", "--top"])
def test_verbs_and_metachars_in_the_scan_parameters_blocked(flag, token):
    with pytest.raises(UnsafeCommandError):
        assert_safe_command(
            TOOL, ["python", HELPER, SAMPLE, flag, token], SAMPLE
        )


@pytest.mark.parametrize("token", SMUGGLED_TOKENS)
def test_verbs_and_metachars_in_the_helper_path_blocked(token):
    with pytest.raises(UnsafeCommandError):
        assert_safe_command(TOOL, ["python", token, SAMPLE], SAMPLE)


@pytest.mark.parametrize("token", SMUGGLED_TOKENS)
def test_a_smuggled_token_appended_after_a_valid_call_is_blocked(token):
    # The whole argv is scanned, not just the positions we expect to matter.
    with pytest.raises(UnsafeCommandError):
        assert_safe_command(
            TOOL,
            ["python", HELPER, SAMPLE, "--window", "0x1000", token],
            SAMPLE,
        )


# --- case and quoting variants of the real helper are the SAME helper -------- #
QUOTING_VARIANTS = [
    "C:/agent-helpers/FIND_BLOBS.PY",
    '"C:/agent-helpers/find_blobs.py"',
    "'C:/agent-helpers/find_blobs.py'",
    "./find_blobs.py",
    ".\\find_blobs.py",
    "C:\\agent-helpers\\find_blobs.py",
]


@pytest.mark.parametrize("helper", QUOTING_VARIANTS)
def test_case_and_quoting_variants_of_the_known_helper_are_accepted(helper):
    # The allowlist is matched on a normalized, casefolded basename, so these are
    # the SAME helper. Asserting it keeps a future "tighten" from silently
    # breaking a legitimate call, and documents that the check is not textual.
    assert_safe_command(TOOL, ["python", helper, SAMPLE], SAMPLE)


def test_a_non_defanged_sample_ref_is_refused():
    bad = "C:/cases/001/sample/payload.exe"
    with pytest.raises(UnsafeCommandError):
        assert_safe_command(TOOL, ["python", HELPER, bad], bad)


def test_find_blobs_cannot_be_launched_by_a_non_python_binary():
    for arg0 in ("calc.exe", "cmd.exe", "powershell.exe", "curl.exe"):
        with pytest.raises(UnsafeCommandError):
            assert_safe_command(TOOL, [arg0, HELPER, SAMPLE], SAMPLE)


def test_a_python_flag_before_the_helper_is_refused():
    # -c would turn the helper path into inline code.
    for flag in ("-c", "-m", "-X", "--version"):
        with pytest.raises(UnsafeCommandError):
            assert_safe_command(TOOL, ["python", flag, HELPER, SAMPLE], SAMPLE)


@pytest.mark.parametrize("token", ["calc.exe", "./calc.exe", "notepad.exe"])
def test_a_non_verb_executable_name_is_allowed_as_a_flag_value(token):
    """The deny-list covers execute and network VERBS, not every .exe name.

    Asserted rather than left implicit, because it looks like a hole and is not:
    a flag value never becomes argv[0] (that is gated by the _KNOWN_BINARIES
    allow-list), the transport runs with shell=False, and every metacharacter
    that could start a second command is refused separately. This token reaches
    argparse as a malformed --window and the helper errors out.

    Tightening it to "any name ending .exe" would refuse legitimate values
    without closing a path. If that ever changes, change it deliberately.
    """
    assert_safe_command(TOOL, ["python", HELPER, SAMPLE, "--window", token], SAMPLE)


def test_widening_the_helper_set_did_not_open_it_to_anything_else():
    # The regression this file exists to prevent: an addition made by relaxing
    # the check rather than by naming one more helper.
    from core.runner.validate import _KNOWN_HELPERS

    assert _KNOWN_HELPERS == frozenset(
        {"hash_helper.py", "peinfo_helper.py", "decode_blob.py", "find_blobs.py",
         "child_helper.py"}
    )
