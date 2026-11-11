"""Adversarial tests for the child-payload argv shapes. Written before the code.

The rules: a decoded payload may be written only as an _incoming/<uuid>.tmp; a
spec file only from tool-logs/; child_helper.py only in its two exact shapes,
always naming the analyzed sample as --parent. Every such path must also lie in
the analyzed sample's own case (a place destination in a sibling case).
"""

import pytest

from core.runner.validate import UnsafeCommandError, assert_safe_command

H = "a" * 64
ROOT = f"C:/cases/001-{'a' * 12}"
SAMPLE = f"{ROOT}/sample/{H}.bin"
TMP = f"{ROOT}/_incoming/{'0' * 32}.tmp"
SPEC = f"{ROOT}/tool-logs/decode_spec_{'1' * 16}.json"
CHILD = f"C:/cases/002-{'b' * 12}/sample/{'b' * 64}.bin"
OTHER_TMP = f"C:/cases/002-{'b' * 12}/_incoming/{'0' * 32}.tmp"
OTHER_SPEC = f"C:/cases/002-{'b' * 12}/tool-logs/decode_spec_{'1' * 16}.json"
PY = "python"
DECODE = "C:/agent-helpers/decode_blob.py"
CHILDH = "C:/agent-helpers/child_helper.py"

ALLOWED = {
    "spec": [PY, DECODE, SAMPLE, "--spec", SPEC],
    "spec and save": [PY, DECODE, SAMPLE, "--spec", SPEC, "--save", TMP],
    "inspect pe": [PY, CHILDH, "inspect", TMP, "--format", "pe", "--parent", SAMPLE],
    "inspect sc64": [PY, CHILDH, "inspect", TMP, "--format", "sc64", "--parent", SAMPLE],
    "place": [PY, CHILDH, "place", TMP, CHILD, "--parent", SAMPLE],
}


@pytest.mark.parametrize("argv", ALLOWED.values(), ids=ALLOWED)
def test_the_child_shapes_pass(argv):
    assert_safe_command("decode", argv, SAMPLE)


def _win(p: str) -> str:
    return p.replace("/", "\\")


def test_the_same_paths_spelled_with_backslashes_and_case_still_pass():
    sample = _win(SAMPLE)
    assert_safe_command("decode", [PY, DECODE, sample, "--spec", _win(SPEC).upper().replace(
        "DECODE_SPEC", "decode_spec"), "--save", _win(TMP).upper()], sample)
    assert_safe_command("decode", [PY, CHILDH, "place", _win(TMP), _win(CHILD).upper(),
                                   "--parent", sample], sample)


REFUSED = {
    "save outside _incoming": [PY, DECODE, SAMPLE, "--spec", SPEC, "--save", f"{ROOT}/x.tmp"],
    "save as exe": [PY, DECODE, SAMPLE, "--spec", SPEC, "--save", f"{ROOT}/_incoming/{'0'*32}.exe"],
    "save over the sample": [PY, DECODE, SAMPLE, "--spec", SPEC, "--save", SAMPLE],
    "save non-uuid name": [PY, DECODE, SAMPLE, "--spec", SPEC, "--save", f"{ROOT}/_incoming/payload.tmp"],
    "save twice": [PY, DECODE, SAMPLE, "--spec", SPEC, "--save", TMP, "--save", TMP],
    "save with no value": [PY, DECODE, SAMPLE, "--spec", SPEC, "--save"],
    "spec outside tool-logs": [PY, DECODE, SAMPLE, "--spec", f"{ROOT}/decode_spec_{'1'*16}.json"],
    "spec other name": [PY, DECODE, SAMPLE, "--spec", f"{ROOT}/tool-logs/evil.json"],
    "unknown subcommand": [PY, CHILDH, "exec", TMP, "--parent", SAMPLE],
    "no subcommand": [PY, CHILDH, TMP, "--parent", SAMPLE],
    "inspect bad format": [PY, CHILDH, "inspect", TMP, "--format", "elf", "--parent", SAMPLE],
    "inspect tmp outside": [PY, CHILDH, "inspect", f"{ROOT}/x.tmp", "--format", "pe", "--parent", SAMPLE],
    "inspect extra arg": [PY, CHILDH, "inspect", TMP, "--format", "pe", "--parent", SAMPLE, "-x"],
    "inspect wrong parent": [PY, CHILDH, "inspect", TMP, "--format", "pe", "--parent", CHILD, SAMPLE],
    "place dest not a sample path": [PY, CHILDH, "place", TMP, f"{ROOT}/tool-logs/{'b'*64}.bin", "--parent", SAMPLE],
    "place dest exe": [PY, CHILDH, "place", TMP, f"{ROOT}/sample/{'b'*64}.exe", "--parent", SAMPLE],
    "place dest is the parent": [PY, CHILDH, "place", TMP, SAMPLE, "--parent", SAMPLE],
    "place parent elsewhere": [PY, CHILDH, "place", TMP, CHILD, "--parent", CHILD, SAMPLE],
    "save in a system _incoming": [PY, DECODE, SAMPLE, "--spec", SPEC, "--save",
                                   f"C:/Windows/_incoming/{'0'*32}.tmp"],
    "save with a .. hop": [PY, DECODE, SAMPLE, "--spec", SPEC, "--save",
                           f"{ROOT}/../../Windows/_incoming/{'0'*32}.tmp"],
    "save with a . segment": [PY, DECODE, SAMPLE, "--spec", SPEC, "--save",
                              f"{ROOT}/./_incoming/{'0'*32}.tmp"],
    "save into another case": [PY, DECODE, SAMPLE, "--spec", SPEC, "--save", OTHER_TMP],
    "save in a nested dir": [PY, DECODE, SAMPLE, "--spec", SPEC, "--save",
                             f"{ROOT}/x/_incoming/{'0'*32}.tmp"],
    "spec in another case": [PY, DECODE, SAMPLE, "--spec", OTHER_SPEC],
    "spec with a .. hop": [PY, DECODE, SAMPLE, "--spec",
                           f"{ROOT}/sample/../tool-logs/decode_spec_{'1'*16}.json"],
    "inspect tmp in another case": [PY, CHILDH, "inspect", OTHER_TMP, "--format", "pe",
                                    "--parent", SAMPLE],
    "inspect tmp with a .. hop": [PY, CHILDH, "inspect",
                                  f"{ROOT}/sample/../_incoming/{'0'*32}.tmp", "--format", "pe",
                                  "--parent", SAMPLE],
    "place tmp in another case": [PY, CHILDH, "place", OTHER_TMP, CHILD, "--parent", SAMPLE],
    "place dest outside the cases dir": [PY, CHILDH, "place", TMP, f"C:/Windows/sample/{'b'*64}.bin",
                                         "--parent", SAMPLE],
    "place dest with a .. hop": [PY, CHILDH, "place", TMP,
                                 f"C:/cases/002-{'b'*12}/../../Windows/x/sample/{'b'*64}.bin",
                                 "--parent", SAMPLE],
    "place dest nested too deep": [PY, CHILDH, "place", TMP,
                                   f"C:/cases/002-{'b'*12}/x/sample/{'b'*64}.bin", "--parent", SAMPLE],
    "place dest is the parent spelled differently": [
        PY, CHILDH, "place", TMP, _win(SAMPLE).upper(), "--parent", SAMPLE],
    "save= form": [PY, DECODE, SAMPLE, "--spec", SPEC, f"--save={TMP}"],
    "save= form outside": [PY, DECODE, SAMPLE, "--spec", SPEC, "--save=C:/Windows/evil.exe"],
    "save abbreviated": [PY, DECODE, SAMPLE, "--spec", SPEC, "--sav", "C:/Windows/evil.exe"],
    "spec= form": [PY, DECODE, SAMPLE, f"--spec={SPEC}"],
    "spec= form outside": [PY, DECODE, SAMPLE, "--spec=C:/x/evil.json"],
    "spec abbreviated": [PY, DECODE, SAMPLE, "--sp", SPEC],
    "legacy flag in = form": [PY, DECODE, SAMPLE, "--offset", "0", "--len", "8", "--xor=ff"],
    "legacy flag abbreviated": [PY, DECODE, SAMPLE, "--offset", "0", "--le", "8"],
    "unknown flag": [PY, DECODE, SAMPLE, "--spec", SPEC, "--out", TMP],
    "save equals the spec path": [PY, DECODE, SAMPLE, "--spec", SPEC, "--save", SPEC],
}


@pytest.mark.parametrize("argv", REFUSED.values(), ids=REFUSED)
def test_every_other_shape_is_refused(argv):
    with pytest.raises(UnsafeCommandError):
        assert_safe_command("decode", argv, SAMPLE)


def test_the_old_decode_flags_still_pass():
    assert_safe_command("decode", [PY, DECODE, SAMPLE, "--offset", "0x10", "--len", "0x20",
                                   "--xor", "ff", "--head", "256"], SAMPLE)


@pytest.mark.parametrize("sample", [f"{H}.bin", f"sample/{H}.bin"])
def test_a_sample_ref_with_no_case_root_refuses_child_paths(sample):
    with pytest.raises(UnsafeCommandError):
        assert_safe_command("decode", [PY, DECODE, sample, "--save", f"/_incoming/{'0'*32}.tmp"],
                            sample)


UPX = "C:/tools/upx/upx.exe"

UPX_OK = {
    "unpack": [UPX, "-d", "-o", TMP, SAMPLE],
    "upper-case binary": ["C:/Tools/UPX/UPX.EXE", "-d", "-o", TMP, SAMPLE],
}


@pytest.mark.parametrize("argv", UPX_OK.values(), ids=UPX_OK)
def test_upx_decompress_to_incoming_passes(argv):
    assert_safe_command("unpack", argv, SAMPLE)


UPX_REFUSED = {
    "packing": [UPX, "-9", "-o", TMP, SAMPLE],
    "no -d": [UPX, "-o", TMP, SAMPLE],
    "in place, no -o": [UPX, "-d", SAMPLE],
    "output is the sample": [UPX, "-d", "-o", SAMPLE, SAMPLE],
    "output outside _incoming": [UPX, "-d", "-o", f"{ROOT}/x.tmp", SAMPLE],
    "output exe": [UPX, "-d", "-o", f"{ROOT}/_incoming/{'0'*32}.exe", SAMPLE],
    "extra flag": [UPX, "-d", "--force", "-o", TMP, SAMPLE],
    "two outputs": [UPX, "-d", "-o", TMP, "-o", TMP, SAMPLE],
    "sample not last": [UPX, "-d", SAMPLE, "-o", TMP],
    "output in a foreign _incoming": [
        UPX, "-d", "-o", f"C:/Windows/_incoming/{'0'*32}.tmp", SAMPLE],
    "output in another case's _incoming": [UPX, "-d", "-o", OTHER_TMP, SAMPLE],
    "output with a .. hop": [
        UPX, "-d", "-o", f"{ROOT}/tool-logs/../_incoming/{'0'*32}.tmp", SAMPLE],
    "flag-glued -o": [UPX, "-d", f"-o{TMP}", SAMPLE],
}


@pytest.mark.parametrize("argv", UPX_REFUSED.values(), ids=UPX_REFUSED)
def test_every_other_upx_shape_is_refused(argv):
    with pytest.raises(UnsafeCommandError):
        assert_safe_command("unpack", argv, SAMPLE)


def test_upx_only_runs_as_the_unpack_tool_and_unpack_only_runs_upx():
    with pytest.raises(UnsafeCommandError):
        assert_safe_command("decode", [UPX, "-d", "-o", TMP, SAMPLE], SAMPLE)
    with pytest.raises(UnsafeCommandError):
        assert_safe_command("unpack", [PY, DECODE, SAMPLE, "--spec", SPEC], SAMPLE)
