"""Adversarial tests for the decode_blob guardrail surface.

decode_blob is the first wrapper that exists to read raw sample BYTES, so it is
the most attractive target for turning an analysis command into execution. The
point of these tests is rejection. A failure here is a security incident, not a
flaky test.
"""

import pytest

from core.runner.validate import (
    ALLOWED_TOOLS,
    UnsafeCommandError,
    assert_safe_command,
)

HASH = "a" * 64
SAMPLE = f"C:/cases/001-{'a' * 12}/sample/{HASH}.bin"
HELPER = "C:/agent-helpers/decode_blob.py"


def test_the_canonical_decode_call_passes():
    assert_safe_command(
        "decode",
        ["python", HELPER, SAMPLE, "--va", "0x412000", "--len", "0x983", "--xor", "ff"],
        SAMPLE,
    )


def test_decode_is_in_the_allow_list():
    assert "decode" in ALLOWED_TOOLS


# --- the helper allowlist is a closed set, not a suffix check ---------------- #
LOOKALIKE_HELPERS = [
    "C:/agent-helpers/decode_blob_evil.py",
    "C:/agent-helpers/decode_blob.py.exe",
    "C:/agent-helpers/evil_decode_blob.py",
    "C:/cases/001-aaaaaaaaaaaa/decode_blob.pyw",
    "C:/agent-helpers/decode_blob",
]


@pytest.mark.parametrize("helper", LOOKALIKE_HELPERS)
def test_lookalike_helper_names_blocked(helper):
    with pytest.raises(UnsafeCommandError):
        assert_safe_command("decode", ["python", helper, SAMPLE, "--len", "0x10"], SAMPLE)


# --- the sample is data, never a program ------------------------------------ #
SAMPLE_AS_PROGRAM_CASES = [
    ["python", SAMPLE, "--len", "0x10"],                    # sample as the script
    [SAMPLE, "--len", "0x10"],                              # sample as argv[0]
    ["python", HELPER, "--len", "0x10"],                    # sample referenced nowhere
    ["python", HELPER, "--va", "0x412000", "--len", "0x983"],  # still no sample
]


@pytest.mark.parametrize("argv", SAMPLE_AS_PROGRAM_CASES)
def test_sample_must_appear_only_as_a_data_argument(argv):
    with pytest.raises(UnsafeCommandError):
        assert_safe_command("decode", argv, SAMPLE)


# --- verbs and metacharacters smuggled through the NEW value positions ------- #
# --xor, --len and --va are agent-supplied. They are the fresh attack surface
# this tool introduces, so each is probed independently.
SMUGGLED_TOKENS = [
    "cmd.exe",
    "powershell",
    "Invoke-Item",
    "Start-Process calc",
    "curl",
    "certutil",
    "&& calc.exe",
    "; calc",
    "| sh",
    "$(calc)",
    "`calc`",
    "ff > out.bin",
]


@pytest.mark.parametrize("token", SMUGGLED_TOKENS)
@pytest.mark.parametrize("flag", ["--xor", "--len", "--va", "--head",
                                  "--aes-key", "--aes-iv", "--aes-mode",
                                  "--chacha20-key", "--chacha20-nonce", "--chacha20-counter"])
def test_verbs_and_metachars_in_value_positions_blocked(flag, token):
    with pytest.raises(UnsafeCommandError):
        assert_safe_command(
            "decode",
            ["python", HELPER, SAMPLE, "--len", "0x10", flag, token],
            SAMPLE,
        )


@pytest.mark.parametrize("token", SMUGGLED_TOKENS)
def test_verbs_and_metachars_in_the_helper_path_blocked(token):
    with pytest.raises(UnsafeCommandError):
        assert_safe_command("decode", ["python", token, SAMPLE, "--len", "0x10"], SAMPLE)


# --- case and quoting variants ---------------------------------------------- #
QUOTING_VARIANTS = [
    "C:/agent-helpers/DECODE_BLOB.PY",
    '"C:/agent-helpers/decode_blob.py"',
    "./decode_blob.py",
    ".\\decode_blob.py",
]


@pytest.mark.parametrize("helper", QUOTING_VARIANTS)
def test_case_and_quoting_variants_of_the_known_helper_are_accepted(helper):
    # The allowlist is matched on a normalized, casefolded basename, so these are
    # the SAME helper. Asserting it keeps a future "tighten" from silently
    # breaking a legitimate call, and documents that the check is not textual.
    assert_safe_command("decode", ["python", helper, SAMPLE, "--len", "0x10"], SAMPLE)


def test_a_non_defanged_sample_ref_is_still_refused():
    bad = "C:/cases/001/sample/payload.exe"
    with pytest.raises(UnsafeCommandError):
        assert_safe_command("decode", ["python", HELPER, bad, "--len", "0x10"], bad)


def test_decode_cannot_launch_a_non_python_binary():
    with pytest.raises(UnsafeCommandError):
        assert_safe_command("decode", ["calc.exe", SAMPLE, "--len", "0x10"], SAMPLE)


CHACHA20_ARGV = ["python", HELPER, SAMPLE, "--va", "0x140033550", "--len", "0x330",
                 "--chacha20-key", "00" * 32, "--chacha20-nonce", "00" * 8,
                 "--chacha20-counter", "0"]


def test_the_chacha20_flags_pass_in_their_exact_spelling():
    assert_safe_command("decode", CHACHA20_ARGV, SAMPLE)


# argparse would accept --flag=value and unique prefixes, which would carry a
# value past the per-flag checks; only the exact spelling is allowed.
@pytest.mark.parametrize("token", [
    "--chacha20-key=" + "00" * 32,
    "--chacha20",
    "--chacha",
    "--chacha20-Key",
    "--chacha20-iv",
    "--chacha20-rounds",
])
def test_near_miss_chacha20_flags_are_refused(token):
    with pytest.raises(UnsafeCommandError):
        assert_safe_command("decode", ["python", HELPER, SAMPLE, "--len", "0x40", token, "0"],
                            SAMPLE)


def test_custom_step_module_is_not_a_runnable_helper():
    with pytest.raises(UnsafeCommandError):
        assert_safe_command("decode", ["python", "C:/agent-helpers/custom_step.py", SAMPLE], SAMPLE)
