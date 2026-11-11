"""Adversarial tests for the benign-corpus YARA scan.

It is the only command allowed to run without naming the sample as a data
argument, so the exception is pinned to one exact shape: the yara binary, this
case's candidate rule, and the fixed corpus directory - nothing else. The point
of these tests is REJECTION; a failure here is a security incident rather than a
flaky test.
"""

import pytest

from core.runner.validate import (
    BENIGN_CORPUS_DIR,
    UnsafeCommandError,
    _is_benign_corpus_scan,
    assert_safe_command,
)

HASH = "a" * 64
CASE = f"C:/cases/001-{'a' * 12}"
SAMPLE = f"{CASE}/sample/{HASH}.bin"
YARA = "C:/tools/yara/yara64.exe"
RULE = f"{CASE}/tool-logs/candidate_{'0123456789abcdef'}.yar"


def test_the_canonical_corpus_scan_passes():
    assert_safe_command("yara", [YARA, RULE, BENIGN_CORPUS_DIR], SAMPLE)


@pytest.mark.parametrize("corpus", ["c:/benign-corpus", "C:\\benign-corpus"])
def test_the_corpus_dir_matches_across_case_and_separators(corpus):
    assert_safe_command("yara", [YARA, RULE, corpus], SAMPLE)


BAD_CORPUS_SCANS = {
    "other tool": ("capa", [YARA, RULE, BENIGN_CORPUS_DIR]),
    "python argv0": ("yara", ["python", RULE, BENIGN_CORPUS_DIR]),
    "recursive flag": ("yara", [YARA, "-r", RULE, BENIGN_CORPUS_DIR]),
    "scan-list flag": ("yara", [YARA, "--scan-list", RULE, BENIGN_CORPUS_DIR]),
    "external var": ("yara", [YARA, "-d", "x=1", RULE, BENIGN_CORPUS_DIR]),
    "trailing extra": ("yara", [YARA, RULE, BENIGN_CORPUS_DIR, "C:/"]),
    "two corpora": ("yara", [YARA, RULE, BENIGN_CORPUS_DIR, BENIGN_CORPUS_DIR]),
    "drive root": ("yara", [YARA, RULE, "C:/"]),
    "cases root": ("yara", [YARA, RULE, "C:/cases"]),
    "corpus subdir": ("yara", [YARA, RULE, f"{BENIGN_CORPUS_DIR}/sub"]),
    "corpus parent hop": ("yara", [YARA, RULE, f"{BENIGN_CORPUS_DIR}/.."]),
    "lookalike corpus": ("yara", [YARA, RULE, f"{BENIGN_CORPUS_DIR}-evil"]),
    "rule in another case": ("yara", [YARA, RULE.replace("001-", "002-"), BENIGN_CORPUS_DIR]),
    "rule outside tool-logs": ("yara", [YARA, f"{CASE}/candidate_0123456789abcdef.yar",
                                        BENIGN_CORPUS_DIR]),
    "rule dot-dot hop": ("yara", [YARA, f"{CASE}/tool-logs/../candidate_0123456789abcdef.yar",
                                  BENIGN_CORPUS_DIR]),
    "bundled index rule": ("yara", [YARA, "C:/agent-helpers/yara/index.yar", BENIGN_CORPUS_DIR]),
    "rule not hash-named": ("yara", [YARA, f"{CASE}/tool-logs/evil.yar", BENIGN_CORPUS_DIR]),
    "rule wrong extension": ("yara", [YARA, f"{CASE}/tool-logs/candidate_0123456789abcdef.exe",
                                      BENIGN_CORPUS_DIR]),
    "metachar in corpus": ("yara", [YARA, RULE, f"{BENIGN_CORPUS_DIR}&calc"]),
}


@pytest.mark.parametrize("tool, argv", BAD_CORPUS_SCANS.values(), ids=BAD_CORPUS_SCANS)
def test_any_other_shape_without_the_sample_is_refused(tool, argv):
    with pytest.raises(UnsafeCommandError):
        assert_safe_command(tool, argv, SAMPLE)


def test_the_sample_as_the_rule_is_not_a_corpus_scan():
    # It still passes assert_safe_command, through the older rule that any yara argv
    # naming the sample is a scan of it; the corpus exception itself must not accept it.
    assert not _is_benign_corpus_scan("yara", [YARA, SAMPLE, BENIGN_CORPUS_DIR], SAMPLE)


def test_the_corpus_scan_still_needs_a_defanged_sample_ref():
    with pytest.raises(UnsafeCommandError):
        assert_safe_command("yara", [YARA, RULE, BENIGN_CORPUS_DIR], f"{CASE}/sample/x.exe")
