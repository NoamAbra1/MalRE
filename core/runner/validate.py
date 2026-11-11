"""The sample-as-data guardrail — the single most important safety check.

Every command that the runner is about to execute on the VM passes through
``assert_safe_command`` first, the single guarded entry point called by
``runner.run_tool`` (``core/runner/runner.py``), through which every tool wrapper
and the MCP server funnel. It enforces, on the *structured* argv list:

  * the logical tool is in a fixed allow-list;
  * argv[0] is a known, safe analysis binary (never the sample, never a shell);
  * the sample is referenced only as a DATA argument (never argv[0]);
  * no token is an execute verb, network verb, or shell metacharacter;
  * ``python`` may only run a ``.py`` helper, never inline code or the sample;
  * the sample reference is a properly-defanged ``<sha256>.bin``.

This is enforcement in code, not prose: even if the model is convinced by a
prompt-injected string inside a sample, it cannot construct a command that runs
it. See docs/SAFETY.md.
"""

from __future__ import annotations

import posixpath
import re

ALLOWED_TOOLS: frozenset[str] = frozenset(
    {"triage", "strings", "floss", "peinfo", "capa", "yara", "ghidra", "dotnet", "decode", "unpack"}
)

# Basenames (casefolded) of binaries the runner is permitted to invoke as argv[0].
# Deliberately excludes every shell / script host / network tool.
_KNOWN_BINARIES: frozenset[str] = frozenset(
    {
        "analyzeheadless.bat", "analyzeheadless",
        "diec.exe", "diec",
        "capa.exe", "capa",
        "floss.exe", "floss",
        "sigcheck.exe", "sigcheck",
        "strings.exe", "strings",
        "yara64.exe", "yara.exe", "yara",
        "ilspycmd.exe", "ilspycmd",
        "upx.exe", "upx",
        "python.exe", "python", "python3.exe", "python3",
    }
)

_PYTHON_BINARIES = {"python.exe", "python", "python3.exe", "python3"}

# Basenames (casefolded) of the only helper scripts the runner invokes via python.
# They live in core/runner/vmtools/; anything else is refused even if it ends in .py.
_KNOWN_HELPERS: frozenset[str] = frozenset(
    {"hash_helper.py", "peinfo_helper.py", "decode_blob.py", "find_blobs.py",
     "child_helper.py"}
)

# Execute verbs / interpreters / script hosts. Matched as a whole normalized token.
_EXEC_VERBS = frozenset(
    {
        "cmd", "cmd.exe", "command.com", "%comspec%",
        "powershell", "powershell.exe", "pwsh", "pwsh.exe",
        "sh", "bash", "zsh", "dash", "ksh", "csh",
        "rundll32", "rundll32.exe", "regsvr32", "regsvr32.exe",
        "wscript", "wscript.exe", "cscript", "cscript.exe",
        "mshta", "mshta.exe", "hh", "hh.exe",
        "start", "explorer", "explorer.exe",
        "invoke-item", "invoke-expression", "iex", "invoke-command",
    }
)

# Network egress verbs.
_NET_VERBS = frozenset(
    {
        "curl", "curl.exe", "wget", "wget.exe",
        "invoke-webrequest", "iwr", "invoke-restmethod", "irm",
        "bitsadmin", "bitsadmin.exe", "certutil", "certutil.exe",
        "nc", "ncat", "netcat", "telnet", "ftp", "tftp",
    }
)

# Prefixes for compound verbs that carry an argument in the same token.
_EXEC_PREFIXES = ("start-process", "start ", "invoke-", "iex ")

# Shell metacharacters that enable chaining / redirection / substitution.
# If any token contains one of these, we refuse — our commands never need them.
_METACHARS = ("&", ";", "|", "`", "\n", "\r", "$(", "${", "<", ">", "%comspec%", "%cmd%")

_SAMPLE_BASENAME_RE = re.compile(r"\A[0-9a-f]{64}\.bin\Z", re.IGNORECASE)

# Where a decoded or unpacked payload may be written, and the only file names it
# may have there. Adopting it as a child sample is child_helper.py's job.
_INCOMING_TMP_RE = re.compile(r"[\\/]_incoming[\\/][0-9a-f]{32}\.tmp\Z", re.IGNORECASE)
_DECODE_SPEC_RE = re.compile(r"[\\/]tool-logs[\\/]decode_spec_[0-9a-f]{16}\.json\Z",
                             re.IGNORECASE)
_CHILD_DEST_RE = re.compile(r"[\\/]sample[\\/][0-9a-f]{64}\.bin\Z", re.IGNORECASE)
_CHILD_FORMATS = frozenset({"pe", "sc32", "sc64"})

# The one directory a candidate rule may be scanned against without naming the
# sample: clean files staged on the VM (docs/SETUP-VM.md). A constant, not config,
# so no caller can point a scan anywhere else.
BENIGN_CORPUS_DIR = "C:/benign-corpus"
_YARA_BINARIES = frozenset({"yara64.exe", "yara.exe", "yara"})
_CANDIDATE_RULE_RE = re.compile(r"\Acandidate_[0-9a-f]{16}\.yar\Z", re.IGNORECASE)
# Exact spellings only: argparse accepts --flag=value and unique prefixes, which
# would slip a path past the per-flag checks below.
_DECODE_FLAGS = frozenset(
    {"--va", "--offset", "--len", "--xor", "--rc4", "--add", "--rol", "--base64", "--inflate",
     "--aes-key", "--aes-iv", "--aes-tag", "--aes-mode",
     "--chacha20-key", "--chacha20-nonce", "--chacha20-counter",
     "--head", "--spec", "--save"}
)


def _canon(path: str) -> str:
    return path.replace("\\", "/").casefold()


def _case_root(sample_ref: str) -> str:
    root = posixpath.dirname(posixpath.dirname(_canon(sample_ref)))
    if not root:
        raise UnsafeCommandError(f"sample path has no case root: {sample_ref!r}")
    return root


def _require_in(path: str, directory: str, what: str) -> None:
    """The regexes pin only the tail; this pins the directory, so a `..` hop or
    another case's folder cannot ride on a valid-looking file name."""
    canon = _canon(path)
    if {".", ".."} & set(canon.split("/")) or posixpath.dirname(canon) != directory:
        raise UnsafeCommandError(f"{what} must lie directly in {directory!r}, got {path!r}")


def _flag_values(argv: list[str], flag: str) -> list[str]:
    return [argv[i + 1] if i + 1 < len(argv) else "" for i, t in enumerate(argv) if t == flag]


def _check_decode_helper(argv: list[str], sample_ref: str) -> None:
    root = _case_root(sample_ref)
    for token in argv[2:]:
        if token.startswith("--") and token not in _DECODE_FLAGS:
            raise UnsafeCommandError(f"decode_blob.py flag not allowed: {token!r}")
    for flag, pattern, what, folder in (
        ("--save", _INCOMING_TMP_RE, "an _incoming/<uuid>.tmp", "_incoming"),
        ("--spec", _DECODE_SPEC_RE, "a tool-logs/decode_spec_<hash>.json", "tool-logs"),
    ):
        values = _flag_values(argv, flag)
        if len(values) > 1:
            raise UnsafeCommandError(f"{flag} given more than once")
        if values:
            if not pattern.search(values[0]):
                raise UnsafeCommandError(f"{flag} must name {what}, got {values[0]!r}")
            _require_in(values[0], f"{root}/{folder}", flag)


def _check_child_helper(argv: list[str], sample_ref: str) -> None:
    rest = argv[2:]
    root = _case_root(sample_ref)
    if (
        rest[:1] == ["inspect"] and len(rest) == 6
        and rest[2] == "--format" and rest[4] == "--parent"
    ):
        tmp, parent = rest[1], rest[5]
        if rest[3] not in _CHILD_FORMATS:
            raise UnsafeCommandError(f"--format must be one of {sorted(_CHILD_FORMATS)}")
    elif rest[:1] == ["place"] and len(rest) == 5 and rest[3] == "--parent":
        tmp, dest, parent = rest[1], rest[2], rest[4]
        if not _CHILD_DEST_RE.search(dest) or _canon(dest) == _canon(sample_ref):
            raise UnsafeCommandError(f"place must target another case's sample/<sha256>.bin, "
                                     f"got {dest!r}")
        child_root = posixpath.dirname(posixpath.dirname(_canon(dest)))
        _require_in(child_root, posixpath.dirname(root), "place destination's case")
        if child_root == root:
            raise UnsafeCommandError("place must target another case, not the analyzed one")
        if {".", ".."} & set(_canon(dest).split("/")):
            raise UnsafeCommandError(f"place destination has a dot segment: {dest!r}")
    else:
        raise UnsafeCommandError(
            "child_helper.py takes exactly `inspect <tmp> --format <f> --parent <sample>` "
            "or `place <tmp> <dest> --parent <sample>`"
        )
    if not _INCOMING_TMP_RE.search(tmp):
        raise UnsafeCommandError(f"child_helper.py reads only an _incoming/<uuid>.tmp, got {tmp!r}")
    _require_in(tmp, f"{root}/_incoming", "the tmp")
    if parent != sample_ref:
        raise UnsafeCommandError("--parent must be the sample this command analyzes")


class UnsafeCommandError(Exception):
    """Raised when a command would violate a safety invariant."""


_UPX_BINARIES = frozenset({"upx.exe", "upx"})


def _check_upx(tool: str, argv: list[str], sample_ref: str) -> None:
    """upx only decompresses the sample into an _incoming tmp. Nothing else."""
    if tool != "unpack" or _basename(argv[0]).casefold() not in _UPX_BINARIES:
        raise UnsafeCommandError("upx runs only as the unpack tool, and unpack runs only upx")
    rest = argv[1:]
    if len(rest) != 4 or rest[:2] != ["-d", "-o"] or rest[3] != sample_ref:
        raise UnsafeCommandError(
            f"upx must be exactly `upx -d -o <_incoming tmp> <sample>`, got {rest!r}")
    if not _INCOMING_TMP_RE.search(rest[2]):
        raise UnsafeCommandError(f"upx output must be an _incoming/<uuid>.tmp, got {rest[2]!r}")
    _require_in(rest[2], f"{_case_root(sample_ref)}/_incoming", "upx -o")


def _basename(path: str) -> str:
    cleaned = path.strip().strip('"').strip("'")
    return re.split(r"[\\/]", cleaned)[-1]


def _normalize(token: str) -> str:
    """Strip quoting and execute-style relative prefixes, then casefold."""
    t = token.strip().strip('"').strip("'")
    while t[:2] in ("./", ".\\"):
        t = t[2:]
    return t.casefold()


def _references_imported_program(tool: str, argv: list[str], sample_ref: str) -> bool:
    """True for a single `-process <sha256>.bin` naming *sample_ref* on analyzeHeadless.

    Restricted to the ghidra tool with analyzeHeadless as argv[0] on purpose: this
    is the only wrapper that addresses an already-imported program, and letting
    any tool omit the sample path would turn the check into an opt-out. Ghidra
    names an imported program after its file basename, which is why comparing
    against the (already-defanged) sample basename is the right check. A
    duplicate `-process` is refused outright rather than validating one
    occurrence, since Ghidra's own parsing of which one wins is not ours to
    assume.
    """
    if (
        tool != "ghidra"
        or not argv
        or not _basename(argv[0]).casefold().startswith("analyzeheadless")
        or argv.count("-process") != 1
    ):
        return False
    i = argv.index("-process")
    return i + 1 < len(argv) and argv[i + 1].casefold() == _basename(sample_ref).casefold()


# The only values the wrappers ever pass. A script flag with any other value
# would run code the project does not ship.
_GHIDRA_FLAG_VALUES = {
    "-prescript": frozenset({"rawentry.java"}),
    "-postscript": frozenset({"ghidraexport.java", "ghidraquery.java"}),
    "-loader": frozenset({"binaryloader"}),
    "-processor": frozenset({"x86:le:32:default", "x86:le:64:default"}),
}
_HEX_RE = re.compile(r"\A(?:0x)?[0-9a-f]+\Z", re.IGNORECASE)


def _check_ghidra_flags(argv: list[str]) -> None:
    for i, tok in enumerate(argv):
        flag = _normalize(tok)
        value = argv[i + 1] if i + 1 < len(argv) else ""
        allowed = _GHIDRA_FLAG_VALUES.get(flag)
        if allowed is not None and value.casefold() not in allowed:
            raise UnsafeCommandError(f"{tok} {value!r} is not allowed; ghidra runs only "
                                     f"{sorted(allowed)}")
        if flag == "-loader-baseaddr" and not _HEX_RE.match(value):
            raise UnsafeCommandError(f"-loader-baseAddr takes a hex address, got {value!r}")


def _is_benign_corpus_scan(tool: str, argv: list[str], sample_ref: str) -> bool:
    """Exactly `yara <case>/tool-logs/candidate_<16hex>.yar BENIGN_CORPUS_DIR`, no flags."""
    if tool != "yara" or len(argv) != 3 or _basename(argv[0]).casefold() not in _YARA_BINARIES:
        return False
    rule, corpus = argv[1], argv[2]
    if _canon(corpus) != _canon(BENIGN_CORPUS_DIR) or not _CANDIDATE_RULE_RE.match(_basename(rule)):
        return False
    _require_in(rule, f"{_case_root(sample_ref)}/tool-logs", "candidate rule")
    return True


def assert_safe_command(tool: str, argv: list[str], sample_ref: str) -> None:
    """Raise ``UnsafeCommandError`` unless *argv* is a safe way to analyze *sample_ref*.

    Returns ``None`` on success. *tool* is the logical analysis step (informational
    + allow-list gate); *argv* is the exact command to run on the VM; *sample_ref*
    is the canonical on-VM sample path.
    """
    if tool not in ALLOWED_TOOLS:
        raise UnsafeCommandError(f"unknown tool: {tool!r}")

    if not argv:
        raise UnsafeCommandError("empty command")

    # The sample must be properly defanged: <sha256>.bin.
    if not _SAMPLE_BASENAME_RE.search(_basename(sample_ref)):
        raise UnsafeCommandError(f"sample is not a defanged <sha256>.bin: {sample_ref!r}")

    sample_base = _basename(sample_ref).casefold()

    # argv[0] must be a known-safe analysis binary, and never the sample itself.
    arg0_base = _basename(argv[0]).casefold()
    if arg0_base == sample_base or _normalize(argv[0]) == _normalize(sample_ref):
        raise UnsafeCommandError("refusing to execute the sample as a program")
    if arg0_base not in _KNOWN_BINARIES:
        raise UnsafeCommandError(f"argv[0] is not an allowed analysis binary: {argv[0]!r}")
    if tool == "unpack" or arg0_base in _UPX_BINARIES:
        _check_upx(tool, argv, sample_ref)

    # Every token: no execute verb, network verb, or shell metacharacter.
    for token in argv:
        low = token.casefold()
        for mc in _METACHARS:
            if mc in low:
                raise UnsafeCommandError(f"shell metacharacter {mc!r} in token {token!r}")
        norm = _normalize(token)
        first_word = norm.split(" ", 1)[0] if norm else norm
        if norm in _EXEC_VERBS or first_word in _EXEC_VERBS:
            raise UnsafeCommandError(f"execute verb in token {token!r}")
        if norm in _NET_VERBS or first_word in _NET_VERBS:
            raise UnsafeCommandError(f"network verb in token {token!r}")
        for prefix in _EXEC_PREFIXES:
            if norm.startswith(prefix):
                raise UnsafeCommandError(f"execute verb in token {token!r}")

    if tool == "ghidra" or arg0_base.startswith("analyzeheadless"):
        _check_ghidra_flags(argv)

    # The command must actually reference the sample it claims to analyze, either
    # as a data argument or - for a Ghidra query against an already-imported
    # project - as the program's name inside that project. Ghidra names a program
    # after its file basename, so the defang check applies unchanged to that token.
    if (sample_ref not in argv[1:] and not _references_imported_program(tool, argv, sample_ref)
            and not _is_benign_corpus_scan(tool, argv, sample_ref)):
        raise UnsafeCommandError("command does not reference the sample as a data argument")

    # python may ONLY run a .py helper script — never inline code, never the sample.
    if arg0_base in _PYTHON_BINARIES:
        if len(argv) < 2:
            raise UnsafeCommandError("python invoked without a helper script")
        script = argv[1]
        if script.startswith("-"):
            raise UnsafeCommandError(f"python flag {script!r} not allowed; only a .py helper")
        if not _basename(script).casefold().endswith(".py"):
            raise UnsafeCommandError(f"python must run a .py helper, got {script!r}")
        if _basename(script).casefold() == sample_base:
            raise UnsafeCommandError("refusing to run the sample as a python script")
        if _basename(script).casefold() not in _KNOWN_HELPERS:
            raise UnsafeCommandError(f"python must run a known helper, got {script!r}")

        helper = _basename(script).casefold()
        if helper == "decode_blob.py":
            _check_decode_helper(argv, sample_ref)
        elif helper == "child_helper.py":
            _check_child_helper(argv, sample_ref)
