"""Test a candidate YARA rule against the sample it was written from.

The report must supply a suggested detection rule, and until now the agent wrote
that detection logic blind. Every piece of infrastructure this needs already
existed - `yara` is on the VM and in `validate.ALLOWED_TOOLS`, and `.yar` is a
whitelisted host-crossing extension, so the exact text that was tested comes
back with the report rather than being retyped into it.

The rule TEXT is a trust boundary, and an unusual one: it never travels through
argv, so `validate.assert_safe_command` never sees it. It is written to a file
on the VM and fed to the YARA compiler, and the agent that authored it has been
reading strings out of live malware. `validate_rule` is therefore the gate, and
the filename is derived from a hash of the content so that nothing from the rule
text reaches a path.

Two behaviours of the real yara CLI shape this wrapper, both verified on the VM:

  * A rule that fails to compile prints NOTHING to stdout and exits 1. That is
    byte-identical to "compiled fine, matched nothing" unless the return code is
    read, and an agent shipping a detection rule it believes was tested and
    found clean is the worst thing this tool could produce.
  * `include` works. An `include` of the bundled index compiled the entire
    vendored third-party corpus, whose matches would then be reported as the
    candidate rule's.

Wrapper contract (follows decode_blob.py):
  * ``validate_rule`` / ``rule_filename`` / ``build_argv`` / ``parse`` are pure
  * ``run`` orchestrates transport and returns {"ok", "error", "data",
    "warnings"} - it answers a question, it produces no state patch
"""

from __future__ import annotations

import hashlib
import json
import re

from .. import runner
from ..validate import BENIGN_CORPUS_DIR
from .capa_yara import parse_yara

# A candidate rule is a few dozen lines. The cap is a VM and artifact bound, not
# a judgement about rule complexity.
MAX_RULE_BYTES = 64 * 1024

# The `include` and `import` keywords outside string literals and comments. Not
# anchored to a line start: YARA accepts `rule a {...} include "x"` on one line,
# and a `\r`-only line ending is not a line to `^`. A string or comment is
# consumed first, so the keyword inside one never matches - a rule hunting the
# literal text "include" is legitimate. `$include` and `include_x` are
# identifiers, not the keyword. A regex literal is consumed too: YARA divides
# with `\`, so outside a string `/` only opens a comment or a regex, and a `"`
# inside /.../ read as a string opener would swallow the statement after it.
_STATEMENT_RE = re.compile(
    r"\"(?:\\.|[^\"\\\r\n])*\""
    r"|//[^\r\n]*"
    r"|/\*.*?\*/"
    r"|/(?:\\.|[^/\\\r\n])+/"
    r"|(?<![\w$#@!])(?P<kw>include|import)(?!\w)",
    re.IGNORECASE | re.DOTALL,
)
_MODULE_RE = re.compile(r"\s*\"([^\"]*)\"")


def _statements(rule_text: str) -> list[tuple[str, str | None]]:
    """(keyword, module-or-None) for every include/import statement."""
    found = []
    for m in _STATEMENT_RE.finditer(rule_text):
        if m.group("kw"):
            module = _MODULE_RE.match(rule_text, m.end())
            found.append((m.group("kw").lower(), module.group(1) if module else None))
    return found

# Modules worth having in a detection rule. `console` is excluded on purpose:
# console.log writes to stdout, which is where match records are read from, so a
# rule importing it corrupts the parse. `cuckoo` needs a behaviour report that
# does not exist in a static pipeline.
_ALLOWED_IMPORTS = frozenset({"pe", "elf", "math", "hash", "time", "magic", "dotnet"})

_RULE_DECL_RE = re.compile(r"^[ \t]*(?:private[ \t]+|global[ \t]+)*rule[ \t]+\w",
                           re.MULTILINE)

# A YARA compiler diagnostic, as opposed to a shell or OS message. With
# allow_failure on, a tool that never ran reaches parse() looking exactly like a
# rule that would not compile, and blaming the analyst's rule for a broken VM
# would send them rewriting a rule that was fine.
_YARA_DIAGNOSTIC_RE = re.compile(r"(?:^|\s)error:", re.MULTILINE)


def validate_rule(rule_text) -> str:
    """The rule text, or raise ValueError saying what is wrong with it.

    Rejection is the point. Everything here is either a safety gate or a
    diagnostic the agent gets instead of a compiler message about line 1.
    """
    if not isinstance(rule_text, str) or isinstance(rule_text, bool):
        raise ValueError(f"rule_text must be a string, got {type(rule_text).__name__}")
    if not rule_text.strip():
        raise ValueError("rule_text is empty")

    size = len(rule_text.encode("utf-8", "surrogatepass"))
    if size > MAX_RULE_BYTES:
        raise ValueError(
            f"rule_text is {size} bytes, over the {MAX_RULE_BYTES}-byte cap"
        )

    statements = _statements(rule_text)
    if any(kw == "include" for kw, _ in statements):
        raise ValueError(
            "an include statement is not allowed: it compiles another rules file "
            "into this test, so the bundled corpus's matches would be reported as "
            "this rule's, and it reads an arbitrary VM path. Test the rule alone; "
            "capa_yara_scan already runs the bundled set."
        )

    for module in (mod for kw, mod in statements if kw == "import"):
        if module not in _ALLOWED_IMPORTS:
            reason = (
                "console.log writes to the stdout the match records are read from"
                if module == "console"
                else f"only {', '.join(sorted(_ALLOWED_IMPORTS))} are available"
            )
            raise ValueError(f"import {module!r} is not allowed: {reason}")

    if not _RULE_DECL_RE.search(rule_text):
        raise ValueError(
            "rule_text contains no rule declaration - it needs a `rule <Name> "
            "{ ... }` block, not just a body"
        )

    return rule_text


def rule_filename(rule_text: str) -> str:
    """`candidate_<sha256[:16]>.yar`.

    Named from a hash of the content, so nothing the caller supplied reaches a
    path, and re-testing an unchanged rule reuses one file instead of
    accumulating copies. `.yar` is on the host-crossing whitelist, which is what
    makes the report's suggested detection provably the text that was tested.
    """
    digest = hashlib.sha256(rule_text.encode("utf-8", "surrogatepass")).hexdigest()
    return f"candidate_{digest[:16]}.yar"


def build_argv(cfg, sample_path: str, rule_path: str) -> list[str]:
    # -s for match offsets and -m for the rule's declared severity: without both
    # a match is a bare rule name and parse_yara has nothing to read. The
    # candidate rule alone - never index.yar, whose matches are not this rule's.
    return [cfg.paths.tools["yara"], "-s", "-m", rule_path, sample_path]


def _fail(error: str, data: dict | None = None) -> dict:
    return {"ok": False, "error": error, "data": data, "warnings": []}


def parse(stdout: str, returncode: int | None, stderr: str = "",
          rule_file: str = "") -> dict:
    """Split the three outcomes yara collapses into one shape.

    rc != 0 means the rule did not compile. rc 0 with empty stdout means it
    compiled and matched nothing. Both print nothing to stdout, which is why the
    return code cannot be ignored here.
    """
    diagnostics = [line.strip() for line in stderr.splitlines() if line.strip()]

    if returncode not in (0, None):
        data = {
            "compiled": False,
            "matched": False,
            "matches": [],
            "compile_errors": diagnostics,
            "rule_file": rule_file,
        }
        # ok=False as well as compiled=False: a caller skimming `ok` must not
        # read a rule that never compiled as a tested one.
        if _YARA_DIAGNOSTIC_RE.search(stderr):
            return _fail(
                "the candidate rule did not compile: " + "; ".join(diagnostics),
                data,
            )
        return _fail(
            f"yara could not run (exit {returncode}) - a VM or tool problem, NOT "
            f"a problem with the rule: "
            + ("; ".join(diagnostics) or "no diagnostics on stderr"),
            data,
        )

    matches = parse_yara(stdout)
    warnings = [d for d in diagnostics if d]

    if matches:
        warnings.append(
            "the rule fired on the sample it was written from, which proves it "
            "MATCHES and says nothing about whether it is specific - it was "
            "tested against exactly one file. Tier it honestly and expect false "
            "positives until it is run against a benign corpus."
        )
    else:
        warnings.append(
            "the rule COMPILED but does not match the sample it was written "
            "from, so it is wrong: a detection that misses its own source "
            "sample is broken. Fix the strings or the condition before "
            "reporting it."
        )

    return {
        "ok": True,
        "error": None,
        "data": {
            "compiled": True,
            "matched": bool(matches),
            "matches": matches,
            "compile_errors": [],
            "rule_file": rule_file,
        },
        "warnings": warnings,
    }


_SINGLE_FILE_WARNING = "tested against exactly one file"

# An over-broad rule matches most of the corpus; the full list would flood the
# agent's context, and the count already carries the finding.
MAX_FALSE_POSITIVES_LISTED = 50


def scan_benign(cfg, transport, sample_path: str, rule_path: str) -> dict:
    """Scan the staged clean corpus with the candidate rule; any hit is a false positive.

    An empty or missing corpus, or a scan that failed, returns an error and no
    count: "0 false positives" over nothing scanned would read as a clean bill.
    """
    try:
        scanned = len(transport.listdir(BENIGN_CORPUS_DIR))
    except OSError as exc:
        scanned, missing = 0, f" ({exc})"
    else:
        missing = ""
    if not scanned:
        return {"corpus": BENIGN_CORPUS_DIR,
                "error": f"the benign corpus is missing or empty{missing}; stage clean files "
                         f"per docs/SETUP-VM.md - no false-positive rate is claimed"}
    argv = [cfg.paths.tools["yara"], rule_path, BENIGN_CORPUS_DIR]
    res = runner.run_tool(cfg, transport, "yara", argv, sample_path, allow_failure=True)
    if res.returncode not in (0, None):
        return {"corpus": BENIGN_CORPUS_DIR,
                "error": f"yara could not scan the benign corpus (exit {res.returncode}): "
                         f"{res.stderr.strip() or 'no stderr'} - no false-positive rate is claimed"}
    hits = sorted({line.split(" ", 1)[1].strip() for line in res.stdout.splitlines()
                   if " " in line.strip()})
    return {"corpus": BENIGN_CORPUS_DIR, "scanned": scanned,
            "false_positive_count": len(hits),
            "false_positives": hits[:MAX_FALSE_POSITIVES_LISTED]}


def _benign_warning(benign: dict) -> str:
    if "error" in benign:
        return benign["error"]
    n, fp = benign["scanned"], benign["false_positive_count"]
    if fp:
        return (f"the rule matched {fp} of {n} clean files in {benign['corpus']}, so it is NOT "
                f"specific: tighten the strings or the condition before reporting it")
    return (f"the rule matched none of {n} clean files in {benign['corpus']}. That corpus is "
            f"what was staged on the VM; specificity against software outside it is untested")


def run(cfg, transport, case, sample_path: str, rule_text: str, *,
        benign_corpus: bool = False) -> dict:
    try:
        validated = validate_rule(rule_text)
    except ValueError as exc:
        # Nothing written and nothing run: a refused rule never reaches the VM.
        return _fail(str(exc))

    name = rule_filename(validated)
    rule_path = f"{case.tool_logs}/{name}"
    transport.write_text(rule_path, validated)

    argv = build_argv(cfg, sample_path, rule_path)
    # allow_failure: a rule that does not compile exits 1 with an empty stdout,
    # which run_tool otherwise raises on. Here the exit code and the stderr ARE
    # the answer, and parse() tells a compiler diagnostic from a tool failure.
    res = runner.run_tool(cfg, transport, "yara", argv, sample_path,
                          allow_failure=True)
    out = parse(res.stdout, res.returncode, res.stderr, rule_file=rule_path)
    if benign_corpus and out["ok"] and out["data"]["matched"]:
        benign = scan_benign(cfg, transport, sample_path, rule_path)
        out["data"]["benign"] = benign
        out["warnings"] = [w for w in out["warnings"] if _SINGLE_FILE_WARNING not in w
                           or "error" in benign] + [_benign_warning(benign)]

    stem = name[: -len(".yar")]
    transport.write_text(
        f"{case.tool_logs}/{stem}_result.json",
        json.dumps(out["data"] or {"error": out["error"]}, indent=2),
    )
    return out
