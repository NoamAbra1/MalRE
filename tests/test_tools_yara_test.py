"""Tests for yara_test (core/runner/tools/yara_test.py).

The rule TEXT is a new trust boundary, and an unusual one: it does not travel
through argv, so `validate.assert_safe_command` never sees it. It is written to
a file on the VM and handed to the YARA compiler. The agent authoring it has
been reading strings out of a live malware sample, so it is prompt-injection
reachable and is treated as untrusted input.

Two failure modes drive these tests:

  * **`include`** pulls another rules file into the compile. Verified live: an
    `include` of the bundled index compiled the entire vendored third-party
    corpus, whose matches would then be reported as the candidate rule's.
  * **A rule that does not compile prints nothing to stdout and exits 1**, which
    is byte-identical to "compiled fine, matched nothing" unless the return code
    is read. An agent shipping a detection rule it believes was tested and found
    clean is the worst outcome this tool could produce.
"""

from __future__ import annotations

import json

import pytest

from core.runner.tools import yara_test
from core.runner.validate import assert_safe_command

from conftest import SAMPLE

GOOD_RULE = """
rule Finds_MZ {
    meta:
        severity = "high"
    strings:
        $mz = { 4D 5A }
    condition:
        $mz at 0
}
"""

# The exact shapes the real yara CLI produces, captured from the VM.
MATCH_STDOUT = (
    'Finds_MZ [severity="high"] C:/cases/001-aaaaaaaaaaaa/sample/'
    + "a" * 64 + ".bin\n0x0:$mz: 4D 5A\n"
)
COMPILE_ERROR_STDERR = (
    'error: rule "Broken" in C:/cases/001-aaaaaaaaaaaa/tool-logs/'
    'candidate_ab.yar(1): syntax error, unexpected identifier\n'
)


# ---------------------------------------------------------------------------
# validate_rule - the trust boundary
# ---------------------------------------------------------------------------

def test_a_plain_rule_is_accepted():
    assert yara_test.validate_rule(GOOD_RULE) == GOOD_RULE


@pytest.mark.parametrize(
    "text",
    [
        'include "index.yar"\nrule R { condition: true }',
        'include "C:/agent-helpers/yara/index.yar"\nrule R { condition: true }',
        '  include "other.yar"\nrule R { condition: true }',
        '\tinclude "other.yar"\nrule R { condition: true }',
        'rule R { condition: true }\ninclude "other.yar"',
        'INCLUDE "other.yar"\nrule R { condition: true }',
        'Include "other.yar"\nrule R { condition: true }',
        'rule R { condition: true }\n\n\ninclude   "x.yar"',
        'include"noquotespace.yar"\nrule R { condition: true }',
        'include "../../../windows/system32/config/sam"\nrule R { condition: true }',
        'rule R { condition: true } include "other.yar"',
        '/* c */ include "other.yar"\nrule R { condition: true }',
        'rule R { condition: true }\rinclude "other.yar"',
        'rule R { condition: true } // x\r\ninclude "other.yar"',
        'include "other.yar"\nrule R { condition: true }',
    ],
)
def test_an_include_is_refused(text):
    # Verified live: an include of the bundled index compiled the whole vendored
    # corpus, and its matches would have been reported as this rule's. It is
    # also a read primitive for arbitrary VM paths.
    with pytest.raises(ValueError, match="include"):
        yara_test.validate_rule(text)


def test_the_word_include_inside_a_string_is_not_an_include_statement():
    # A rule hunting the literal text "include" is legitimate, and a substring
    # check would refuse it. The gate is on an include STATEMENT.
    text = 'rule R { strings: $a = "include me" condition: $a }'
    assert yara_test.validate_rule(text) == text


@pytest.mark.parametrize(
    "text",
    [
        '// this rule does not include the bundled set\nrule R { condition: true }',
        '/* include "x.yar" */\nrule R { condition: true }',
        'rule R { strings: $a = "a \\" include \\"x\\"" condition: $a }',
        'rule include_marker { condition: true }',
        'rule R { strings: $include = "x" condition: $include }',
    ],
)
def test_the_word_include_outside_a_statement_is_not_an_include(text):
    assert yara_test.validate_rule(text) == text


@pytest.mark.parametrize(
    "text",
    [
        'rule a { strings: $r = /"/ condition: $r } include "C:/x.yar" //"',
        'rule a { strings: $r = /a"b/ condition: $r } include "x.yar" //"',
        'rule a { strings: $r = /\\/"/ condition: $r } include "x.yar" //"',
        'rule a { strings: $r = /"/i condition: $r } import "console" //"',
        'rule a { strings: $r = /"/ condition: $r } import "cuckoo" //"',
    ],
)
def test_a_quote_inside_a_regex_literal_does_not_hide_a_statement(text):
    # YARA lexes /"/ as a whole regex, so the statement after it is compiled.
    # Reading the quote as the start of a string would swallow the statement.
    with pytest.raises(ValueError, match="include|import"):
        yara_test.validate_rule(text)


@pytest.mark.parametrize(
    "text",
    [
        'rule R { strings: $r = /include "x"/ condition: $r }',
        'rule R { strings: $r = /import\\/"pe"/ condition: $r }',
        'rule R { strings: $r = /"[^"]+"/ nocase condition: $r }',
        'rule R { strings: $r = /a\\/b/ condition: $r and filesize \\ 2 > 1 }',
    ],
)
def test_include_or_import_text_inside_a_regex_literal_is_not_a_statement(text):
    assert yara_test.validate_rule(text) == text


@pytest.mark.parametrize("module", ["pe", "math", "hash", "elf", "dotnet", "time"])
def test_a_useful_module_import_is_accepted(module):
    text = f'import "{module}"\nrule R {{ condition: true }}'
    assert yara_test.validate_rule(text) == text


def test_the_console_module_is_refused():
    # console.log writes to stdout, which is exactly where match records are
    # read from - a rule importing it would corrupt the parse rather than
    # anything worse.
    with pytest.raises(ValueError, match="console"):
        yara_test.validate_rule('import "console"\nrule R { condition: true }')


@pytest.mark.parametrize("module", ["cuckoo", "magic_but_wrong", "vt"])
def test_an_unknown_module_import_is_refused(module):
    with pytest.raises(ValueError, match="import"):
        yara_test.validate_rule(f'import "{module}"\nrule R {{ condition: true }}')


@pytest.mark.parametrize(
    "text",
    [
        'rule R { condition: true } import "console"',
        '/* c */ import "console"\nrule R { condition: true }',
        'import "pe"\rimport "console"\nrule R { condition: true }',
        'import "pe" import "cuckoo"\nrule R { condition: true }',
    ],
)
def test_a_disallowed_import_is_refused_wherever_it_sits(text):
    with pytest.raises(ValueError, match="import"):
        yara_test.validate_rule(text)


@pytest.mark.parametrize("text", ["", "   ", "\n\n", None, 42, b"rule R {}", True])
def test_a_rule_that_is_not_text_is_refused(text):
    with pytest.raises(ValueError):
        yara_test.validate_rule(text)


@pytest.mark.parametrize(
    "text",
    [
        "this is just prose",
        "strings: $a = \"x\" condition: $a",   # a rule body with no declaration
        "// only a comment",
        "meta: author = \"me\"",
    ],
)
def test_text_with_no_rule_declaration_is_refused(text):
    # Caught here rather than by the compiler so the agent gets "you did not
    # write a rule" instead of a parser diagnostic about line 1.
    with pytest.raises(ValueError, match="rule"):
        yara_test.validate_rule(text)


def test_a_rule_at_the_size_cap_is_accepted():
    body = 'rule R {\n  strings:\n'
    filler = '    $a = "' + "x" * 200 + '"\n'
    text = body + filler * 200 + '  condition:\n    $a\n}\n'
    assert len(text.encode()) < yara_test.MAX_RULE_BYTES
    assert yara_test.validate_rule(text) == text


def test_an_oversized_rule_is_refused():
    text = 'rule R { strings: $a = "' + "x" * yara_test.MAX_RULE_BYTES + '" condition: $a }'
    with pytest.raises(ValueError, match="bytes"):
        yara_test.validate_rule(text)


# ---------------------------------------------------------------------------
# the rule file is named by us, never by the caller
# ---------------------------------------------------------------------------

def test_the_rule_filename_is_derived_from_the_rule_content():
    name = yara_test.rule_filename(GOOD_RULE)
    assert name.startswith("candidate_")
    assert name.endswith(".yar")
    # Hex only: nothing from the rule text reaches the path, so there is no
    # traversal or metacharacter to smuggle through a filename.
    stem = name[len("candidate_"):-len(".yar")]
    assert all(c in "0123456789abcdef" for c in stem)


def test_the_same_rule_gets_the_same_filename():
    assert yara_test.rule_filename(GOOD_RULE) == yara_test.rule_filename(GOOD_RULE)


def test_a_different_rule_gets_a_different_filename():
    other = GOOD_RULE.replace("Finds_MZ", "Finds_MZ2")
    assert yara_test.rule_filename(GOOD_RULE) != yara_test.rule_filename(other)


def test_the_yar_extension_lets_the_tested_text_reach_the_host():
    # .yar is on the host-crossing whitelist, so the report's suggested
    # detection is provably the text that was tested rather than a retype.
    from core.runner.transport import is_text_artifact

    assert is_text_artifact(yara_test.rule_filename(GOOD_RULE))


# ---------------------------------------------------------------------------
# build_argv
# ---------------------------------------------------------------------------

def test_build_argv_passes_the_guardrail(cfg, case):
    rule_path = f"{case.tool_logs}/{yara_test.rule_filename(GOOD_RULE)}"
    argv = yara_test.build_argv(cfg, SAMPLE, rule_path)
    assert_safe_command("yara", argv, SAMPLE)


def test_build_argv_scans_the_candidate_rule_and_not_the_bundled_index(cfg, case):
    rule_path = f"{case.tool_logs}/{yara_test.rule_filename(GOOD_RULE)}"
    argv = yara_test.build_argv(cfg, SAMPLE, rule_path)

    assert argv[0].endswith("yara64.exe")
    assert rule_path in argv
    assert "index.yar" not in " ".join(argv)
    assert argv[-1] == SAMPLE


def test_build_argv_keeps_the_flags_the_parser_needs(cfg, case):
    # -s for offsets and -m for the rule's declared severity: without both, a
    # match is a bare rule name and parse_yara has nothing to read.
    rule_path = f"{case.tool_logs}/x.yar"
    argv = yara_test.build_argv(cfg, SAMPLE, rule_path)
    assert "-s" in argv and "-m" in argv


# ---------------------------------------------------------------------------
# parse - the compile-error/no-match distinction
# ---------------------------------------------------------------------------

def test_a_matching_rule_is_reported_with_its_offsets():
    out = yara_test.parse(MATCH_STDOUT, 0, "")
    assert out["ok"] is True
    assert out["data"]["compiled"] is True
    assert out["data"]["matched"] is True
    assert out["data"]["matches"][0]["rule"] == "Finds_MZ"
    assert out["data"]["matches"][0]["offsets"] == [0]
    assert out["data"]["matches"][0]["severity"] == "high"


def test_a_rule_that_compiles_but_does_not_match_is_not_an_error():
    out = yara_test.parse("", 0, "")
    assert out["ok"] is True
    assert out["data"]["compiled"] is True
    assert out["data"]["matched"] is False
    assert out["data"]["matches"] == []


def test_a_rule_that_does_not_match_its_own_sample_warns_loudly():
    # This is the finding, not a null result: a rule written from this sample
    # that does not fire on this sample is broken, and shipping it as a
    # detection would be worse than shipping none.
    out = yara_test.parse("", 0, "")
    warning = " ".join(out["warnings"])
    assert "does not match" in warning
    assert "broken" in warning or "wrong" in warning


def test_a_rule_that_does_not_compile_is_not_reported_as_a_clean_scan():
    # The failure this tool exists to prevent. yara prints nothing to stdout and
    # exits 1, which is byte-identical to "compiled fine, matched nothing".
    out = yara_test.parse("", 1, COMPILE_ERROR_STDERR)

    assert out["ok"] is False
    assert out["data"]["compiled"] is False
    assert out["data"]["matched"] is False
    assert "syntax error" in out["error"]


def test_the_compiler_diagnostics_are_handed_back_verbatim():
    # The agent has to be able to fix the rule, which needs the compiler's own
    # message and line number, not a paraphrase.
    out = yara_test.parse("", 1, COMPILE_ERROR_STDERR)
    assert "unexpected identifier" in " ".join(out["data"]["compile_errors"])


def test_a_warning_on_a_successful_compile_is_not_a_failure():
    # yara warns about slow strings on stderr with rc 0. Treating stderr as a
    # compile failure would refuse a working rule.
    stderr = 'warning: rule "R" in x.yar(3): string "$c0" may slow down scanning\n'
    out = yara_test.parse(MATCH_STDOUT, 0, stderr)

    assert out["ok"] is True
    assert out["data"]["compiled"] is True
    assert any("slow down" in w for w in out["warnings"])


def test_the_report_says_a_match_proves_firing_and_not_specificity():
    # The rule was tested against exactly one file - the sample it came from.
    # A rule matching it can still be wildly over-broad, and the report template
    # demands an honest indicator tier.
    out = yara_test.parse(MATCH_STDOUT, 0, "")
    warning = " ".join(out["warnings"])
    assert "false positive" in warning or "specific" in warning


# ---------------------------------------------------------------------------
# run
# ---------------------------------------------------------------------------

def test_run_writes_the_rule_then_scans_with_it(cfg, case, transport_factory):
    transport = transport_factory({"yara64.exe": MATCH_STDOUT})
    out = yara_test.run(cfg, transport, case, SAMPLE, GOOD_RULE)

    rule_path = f"{case.tool_logs}/{yara_test.rule_filename(GOOD_RULE)}"
    assert transport.written[rule_path] == GOOD_RULE
    assert out["data"]["matched"] is True
    assert rule_path in " ".join(transport.ran[0])


def test_run_records_which_rule_produced_the_result(cfg, case, transport_factory):
    transport = transport_factory({"yara64.exe": MATCH_STDOUT})
    out = yara_test.run(cfg, transport, case, SAMPLE, GOOD_RULE)
    assert out["data"]["rule_file"].endswith(".yar")


def test_run_logs_the_result_beside_the_rule(cfg, case, transport_factory):
    transport = transport_factory({"yara64.exe": MATCH_STDOUT})
    yara_test.run(cfg, transport, case, SAMPLE, GOOD_RULE)

    stem = yara_test.rule_filename(GOOD_RULE)[:-len(".yar")]
    assert f"{case.tool_logs}/{stem}_result.json" in transport.written


def test_run_refuses_a_bad_rule_without_touching_the_transport(cfg, case,
                                                               transport_factory):
    transport = transport_factory({"yara64.exe": MATCH_STDOUT})
    out = yara_test.run(cfg, transport, case, SAMPLE,
                        'include "index.yar"\nrule R { condition: true }')

    assert out["ok"] is False
    assert "include" in out["error"]
    # Nothing written and nothing run: a refused rule never reaches the VM.
    assert transport.written == {}
    assert transport.ran == []


def test_run_surfaces_a_compile_failure(cfg, case, transport_factory):
    transport = transport_factory(
        {"yara64.exe": ""},
        failures={"yara64.exe": (1, COMPILE_ERROR_STDERR)},
    )
    out = yara_test.run(cfg, transport, case, SAMPLE, GOOD_RULE)

    assert out["ok"] is False
    assert out["data"]["compiled"] is False


def test_the_result_log_is_json(cfg, case, transport_factory):
    transport = transport_factory({"yara64.exe": MATCH_STDOUT})
    yara_test.run(cfg, transport, case, SAMPLE, GOOD_RULE)

    stem = yara_test.rule_filename(GOOD_RULE)[:-len(".yar")]
    body = transport.written[f"{case.tool_logs}/{stem}_result.json"]
    assert json.loads(body)["matched"] is True


def test_a_missing_yara_binary_is_not_reported_as_a_broken_rule():
    # With allow_failure on, a tool that never ran arrives at parse() looking
    # exactly like a compile failure. Blaming the analyst's rule for a broken VM
    # would send them rewriting a rule that was fine.
    out = yara_test.parse(
        "", 1, "'yara64.exe' is not recognized as an internal or external command"
    )
    assert out["ok"] is False
    assert out["data"]["compiled"] is False
    assert "did not compile" not in out["error"]
    assert "could not run" in out["error"]


def test_an_empty_stderr_on_a_nonzero_exit_is_a_tool_failure_not_a_rule_failure():
    out = yara_test.parse("", 3, "")
    assert out["ok"] is False
    assert "could not run" in out["error"]


@pytest.mark.parametrize(
    "stderr",
    [
        'error: rule "R" in x.yar(1): syntax error, unexpected identifier',
        'x.yar(2): error: unterminated regular expression',
        'error: could not open file: x.yar',
    ],
)
def test_a_yara_compiler_diagnostic_is_reported_as_a_rule_failure(stderr):
    out = yara_test.parse("", 1, stderr)
    assert "did not compile" in out["error"]


# ---------------------------------------------------------------------------
# benign corpus
# ---------------------------------------------------------------------------

CORPUS = "C:/benign-corpus"
CORPUS_FILES = ["kernel32.dll", "notepad.exe", "user32.dll"]


def _corpus_transport(transport_factory, corpus_stdout="", failures=None):
    # The corpus key first: FakeTransport answers with the first key found in the
    # command, and both scans contain "yara64.exe".
    return transport_factory({"benign-corpus": corpus_stdout, "yara64.exe": MATCH_STDOUT},
                             listing={CORPUS: CORPUS_FILES}, failures=failures)


def test_the_corpus_scan_is_the_guardrail_shape_after_a_match(cfg, case, transport_factory):
    transport = _corpus_transport(transport_factory)
    yara_test.run(cfg, transport, case, SAMPLE, GOOD_RULE, benign_corpus=True)

    rule_path = f"{case.tool_logs}/{yara_test.rule_filename(GOOD_RULE)}"
    assert transport.ran[1] == [cfg.paths.tools["yara"], rule_path, CORPUS]


def test_a_clean_corpus_scan_reports_what_was_scanned(cfg, case, transport_factory):
    out = yara_test.run(cfg, _corpus_transport(transport_factory), case, SAMPLE, GOOD_RULE,
                        benign_corpus=True)
    assert out["data"]["benign"] == {"corpus": CORPUS, "scanned": 3,
                                     "false_positive_count": 0, "false_positives": []}


def test_corpus_hits_are_named_and_called_false_positives(cfg, case, transport_factory):
    hits = f"Finds_MZ {CORPUS}\\notepad.exe\nFinds_MZ {CORPUS}\\user32.dll\n"
    out = yara_test.run(cfg, _corpus_transport(transport_factory, hits), case, SAMPLE,
                        GOOD_RULE, benign_corpus=True)

    assert out["data"]["benign"]["false_positives"] == [f"{CORPUS}\\notepad.exe",
                                                        f"{CORPUS}\\user32.dll"]
    assert "NOT specific" in " ".join(out["warnings"])


def test_an_empty_corpus_claims_no_false_positive_rate(cfg, case, transport_factory):
    transport = transport_factory({"yara64.exe": MATCH_STDOUT})
    out = yara_test.run(cfg, transport, case, SAMPLE, GOOD_RULE, benign_corpus=True)

    assert "false_positive_count" not in out["data"]["benign"]
    assert "empty" in out["data"]["benign"]["error"]
    assert len(transport.ran) == 1


def test_a_failed_corpus_scan_claims_no_false_positive_rate(cfg, case, transport_factory):
    transport = _corpus_transport(transport_factory,
                                  failures={"benign-corpus": (1, "error: could not open")})
    out = yara_test.run(cfg, transport, case, SAMPLE, GOOD_RULE, benign_corpus=True)

    assert "false_positive_count" not in out["data"]["benign"]
    assert "could not open" in out["data"]["benign"]["error"]


def test_a_rule_that_misses_its_sample_is_not_scanned_against_the_corpus(cfg, case,
                                                                         transport_factory):
    transport = transport_factory({"benign-corpus": "", "yara64.exe": ""},
                                  listing={CORPUS: CORPUS_FILES})
    out = yara_test.run(cfg, transport, case, SAMPLE, GOOD_RULE, benign_corpus=True)

    assert "benign" not in out["data"]
    assert len(transport.ran) == 1


def test_the_corpus_result_is_logged_beside_the_rule(cfg, case, transport_factory):
    transport = _corpus_transport(transport_factory)
    yara_test.run(cfg, transport, case, SAMPLE, GOOD_RULE, benign_corpus=True)

    stem = yara_test.rule_filename(GOOD_RULE)[:-len(".yar")]
    body = json.loads(transport.written[f"{case.tool_logs}/{stem}_result.json"])
    assert body["benign"]["scanned"] == 3


def test_an_overbroad_rule_lists_a_capped_sample_of_its_false_positives(cfg, case,
                                                                        transport_factory):
    files = [f"f{i:04}.dll" for i in range(300)]
    hits = "".join(f"Finds_MZ {CORPUS}\\{f}\n" for f in files)
    transport = transport_factory({"benign-corpus": hits, "yara64.exe": MATCH_STDOUT},
                                  listing={CORPUS: files})
    out = yara_test.run(cfg, transport, case, SAMPLE, GOOD_RULE, benign_corpus=True)

    benign = out["data"]["benign"]
    assert benign["false_positive_count"] == 300
    assert len(benign["false_positives"]) == yara_test.MAX_FALSE_POSITIVES_LISTED
