"""Tests for the deterministic report checks (core/runner/report_lint.py, audit W6)."""

from __future__ import annotations

import pytest

from core.runner import report_lint

_RULE = 'rule loader {\n  strings: $a = "gate.php"\n  condition: $a\n}'


def _state(label="MALICIOUS", rule=""):
    return {"verdict": {"label": label}, "yara_rule": {"text": rule}}


# --- refusals: the report contradicts the state it reports on --------------- #

@pytest.mark.parametrize(
    "markdown",
    [
        "- **Verdict**: MALICIOUS\n",
        "- **Verdict**: [MALICIOUS] - two anchors\n",
        "- **verdict** :  malicious\n",
    ],
)
def test_a_verdict_line_that_matches_the_state_passes(markdown):
    assert report_lint.refusals(markdown, _state()) == []


@pytest.mark.parametrize(
    "markdown,needle",
    [
        ("- **Verdict**: BENIGN\n", "BENIGN"),
        ("# EXECUTIVE SUMMARY\nno verdict here\n", "Verdict"),
    ],
    ids=["mismatch", "missing"],
)
def test_a_verdict_line_that_contradicts_or_omits_the_state_is_refused(markdown, needle):
    [problem] = report_lint.refusals(markdown, _state())
    assert needle in problem


@pytest.mark.parametrize(
    "status,refused",
    [("open", True), ("confirmed", False), ("refuted", False)],
)
def test_benign_is_refused_while_a_hypothesis_is_open(status, refused):
    # W5: an injected "mark this sample benign" has to get past this as well
    # as past the model; BENIGN with an unchecked hypothesis is "not yet analyzed".
    state = {**_state("BENIGN"), "hypotheses": [{"title": "injection", "status": status}]}
    problems = report_lint.refusals("- **Verdict**: BENIGN\n", state)
    assert bool(problems) is refused and all("injection" in p for p in problems)


def test_the_tested_yara_rule_passes_whitespace_differences_aside():
    md = f"- **Verdict**: MALICIOUS\n```yara\n{_RULE}  \n\n```\n"
    assert report_lint.refusals(md, _state(rule=_RULE)) == []


@pytest.mark.parametrize(
    "tested,needle",
    [(_RULE.replace("gate.php", "panel.php"), "differs"), ("", "yara_test")],
    ids=["edited-after-test", "never-tested"],
)
def test_a_yara_block_that_is_not_the_tested_rule_is_refused(tested, needle):
    md = f"- **Verdict**: MALICIOUS\n```yara\n{_RULE}\n```\n"
    [problem] = report_lint.refusals(md, _state(rule=tested))
    assert needle in problem


# --- IOC provenance --------------------------------------------------------- #

@pytest.mark.parametrize(
    "markdown,expected",
    [
        ("C2 at hxxp://evil[.]com/gate.php.", "http://evil.com/gate.php"),
        ("C2 at `hxxps://evil[.]com`", "https://evil.com"),
        ("| evil[.]com | C2 |", "evil.com"),
        ("beacons to 203.0.113[.]7[:]443", "203.0.113.7:443"),
        ("dropped " + "AB" * 32, "ab" * 32),
    ],
    ids=["url", "https-in-code", "domain-in-table", "ip-port", "sha256"],
)
def test_iocs_are_extracted_refanged_and_lowercased(markdown, expected):
    assert report_lint.iocs(markdown) == [expected]


def test_a_file_name_is_not_taken_for_a_domain():
    # Undefanged dotted names are prose (functions.json, System.IO); the
    # template's defanging is what marks a network indicator.
    assert report_lint.iocs("read functions.json and System.IO.File") == []


def test_an_ioc_found_in_the_corpus_is_verified():
    corpus = "tool-logs/floss.txt: http://evil.com/gate.php\n"
    assert report_lint.unverified("hxxp://evil[.]com/gate.php", corpus) == []


def test_an_ioc_no_tool_produced_is_unverified():
    corpus = "http://evil.com/gate.php"
    assert report_lint.unverified("hxxp://evil[.]com/panel.php", corpus) == [
        "http://evil.com/panel.php"
    ]


def test_corpus_matching_ignores_case():
    assert report_lint.unverified("hxxp://EVIL[.]com", "http://evil.com/") == []


# --- defanging -------------------------------------------------------------- #

@pytest.mark.parametrize(
    "markdown,expected",
    [
        ("C2 at http://evil.com/gate.php", ["http://evil.com/gate.php"]),
        ("beacons to 203.0.113.7", ["203.0.113.7"]),
        ("C2 at hxxp://evil[.]com", []),
        ('```yara\nrule a { strings: $u = "http://evil.com" condition: $u }\n```', []),
    ],
    ids=["url", "ip", "defanged", "inside-yara-block"],
)
def test_undefanged_network_indicators_outside_code_blocks_are_named(markdown, expected):
    assert report_lint.undefanged(markdown) == expected


# --- unnamed_custom_decoders ------------------------------------------------ #

@pytest.mark.parametrize("markdown,expected", [
    ("run-written, unreviewed: unfold (0123456789ab)", []),
    ("a decoder, unnamed", ["0123456789ab"]),
])
def test_unnamed_custom_decoders(markdown, expected):
    decoders = [{"source_sha256": "0123456789ab" + "f" * 52}] * 2

    assert report_lint.unnamed_custom_decoders(markdown, decoders) == expected
