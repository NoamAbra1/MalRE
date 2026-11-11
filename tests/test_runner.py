import types

import pytest

from core.runner import runner
from core.runner.runner import ToolExecutionError
from core.runner.transport import Result
from core.runner.validate import UnsafeCommandError

from conftest import FakeTransport

HASH = "a" * 64
SAMPLE = f"C:/cases/001-{'a'*12}/sample/{HASH}.bin"


class RecordingTransport:
    def __init__(self):
        self.ran = None

    def run(self, argv, *, timeout=None):
        self.ran = argv
        return Result(0, "ok", "")


def _cfg(backend="native"):
    return types.SimpleNamespace(backend=types.SimpleNamespace(kind=backend))


def test_safe_command_reaches_transport():
    t = RecordingTransport()
    res = runner.run_tool(_cfg(), t, "strings", ["strings.exe", SAMPLE], SAMPLE)
    assert res.returncode == 0
    assert t.ran == ["strings.exe", SAMPLE]


def test_unsafe_command_never_reaches_transport():
    t = RecordingTransport()
    with pytest.raises(UnsafeCommandError):
        runner.run_tool(_cfg(), t, "strings", ["cmd.exe", "/c", SAMPLE], SAMPLE)
    assert t.ran is None  # blocked before any execution


def test_docker_backend_blocks_before_transport():
    t = RecordingTransport()
    with pytest.raises(NotImplementedError):
        runner.run_tool(_cfg("docker"), t, "strings", ["strings.exe", SAMPLE], SAMPLE)
    assert t.ran is None


# --- a tool that never ran must not look like a tool that found nothing ----- #
#
# Case 007 shipped a report saying .NET decompilation produced no functions. The
# truth was that ilspycmd was not installed on the VM: rc 1, empty stdout, the
# error only on stderr. Every wrapper that parses stdout alone read that as an
# empty-but-successful result, so a missing tool became a finding about the
# sample. That is the failure this guard exists to make impossible.

class _StubTransport:
    def __init__(self, rc, stdout="", stderr=""):
        self._result = Result(rc, stdout, stderr)
        self.ran = None

    def run(self, argv, *, timeout=None):
        self.ran = argv
        return self._result


def test_a_tool_that_could_not_launch_raises():
    t = _StubTransport(1, "", "'ilspycmd' is not recognized as an internal or "
                             "external command,\noperable program or batch file.")
    with pytest.raises(runner.ToolExecutionError) as exc:
        runner.run_tool(_cfg(), t, "dotnet", ["ilspycmd", SAMPLE, "-o", "C:/out"], SAMPLE)

    message = str(exc.value)
    assert "dotnet" in message
    assert "ilspycmd" in message          # names the binary that failed
    assert "not recognized" in message    # carries the stderr the caller never saw


def test_a_tool_that_failed_but_produced_output_is_left_to_the_wrapper():
    """Non-zero with output is a real tool result, not a launch failure. YARA and
    capa use exit codes to signal findings, so this must not raise."""
    t = _StubTransport(1, '{"rules": []}', "warning: no signatures")
    res = runner.run_tool(_cfg(), t, "yara", ["yara.exe", "r.yar", SAMPLE], SAMPLE)
    assert res.returncode == 1
    assert res.stdout == '{"rules": []}'


def test_a_silent_success_is_a_failure_by_default():
    """Case 007: ilspycmd exited 0 with nothing on stdout, dotnet_raw.txt was
    written as 0 bytes, and the run continued as if the decompile had happened.
    Every wrapper reads stdout, so rc 0 with no output is a tool that did not
    do its job, not a quiet success."""
    t = _StubTransport(0, "", "System.BadImageFormatException: bad IL format")
    with pytest.raises(runner.ToolExecutionError) as exc:
        runner.run_tool(_cfg(), t, "dotnet", ["ilspycmd", SAMPLE], SAMPLE)

    message = str(exc.value)
    assert "exited 0" in message
    assert "no output" in message
    assert "BadImageFormatException" in message


def test_empty_ok_lets_a_silent_success_through():
    """yara prints nothing when no rule matches; that is an answer."""
    t = _StubTransport(0, "", "")
    res = runner.run_tool(_cfg(), t, "yara", ["yara.exe", "r.yar", SAMPLE], SAMPLE,
                          empty_ok=True)
    assert res.stdout == ""


def test_empty_ok_does_not_cover_a_nonzero_silent_exit():
    t = _StubTransport(1, "", "could not open rules file")
    with pytest.raises(runner.ToolExecutionError):
        runner.run_tool(_cfg(), t, "yara", ["yara.exe", "r.yar", SAMPLE], SAMPLE,
                        empty_ok=True)


def test_allow_failure_covers_a_silent_success_as_well():
    """yara_test's compiled-but-unmatched candidate: rc 0, empty stdout, and the
    caller reads both as its result."""
    t = _StubTransport(0, "", "")
    res = runner.run_tool(_cfg(), t, "yara", ["yara.exe", "r.yar", SAMPLE], SAMPLE,
                          allow_failure=True)
    assert res.returncode == 0


@pytest.mark.parametrize("stdout", ["", "   ", "\n", "\r\n\t "])
def test_whitespace_only_stdout_still_counts_as_no_output(stdout):
    t = _StubTransport(9, stdout, "boom")
    with pytest.raises(runner.ToolExecutionError):
        runner.run_tool(_cfg(), t, "capa", ["capa.exe", SAMPLE], SAMPLE)


def test_a_missing_tool_is_reported_even_with_an_empty_stderr():
    t = _StubTransport(127, "", "")
    with pytest.raises(runner.ToolExecutionError, match="127"):
        runner.run_tool(_cfg(), t, "peinfo",
                        ["python", "C:/agent-helpers/peinfo_helper.py", SAMPLE], SAMPLE)


def test_the_guard_runs_after_validation_not_before():
    # An unsafe command must still be blocked by validate.py, not turned into a
    # ToolExecutionError by a failing transport.
    t = _StubTransport(1, "", "boom")
    with pytest.raises(UnsafeCommandError):
        runner.run_tool(_cfg(), t, "strings", ["cmd.exe", "/c", SAMPLE], SAMPLE)
    assert t.ran is None


# --- allow_failure: a non-zero exit is data for exactly one wrapper --------- #

def test_a_failed_tool_raises_by_default(cfg):
    # The guard most wrappers rely on: they parse stdout only, so a failed
    # launch would otherwise reach them as an empty-but-valid result and be
    # reported as a finding about the sample.
    transport = FakeTransport(failures={"yara64.exe": (1, "boom")})
    with pytest.raises(ToolExecutionError):
        runner.run_tool(cfg, transport, "yara",
                        ["yara64.exe", "-s", "rules.yar", SAMPLE], SAMPLE)


def test_allow_failure_returns_the_result_instead_of_raising(cfg):
    # yara_test needs it: a rule that does not compile exits 1 with an empty
    # stdout and the diagnostics on stderr, and those diagnostics ARE the answer.
    transport = FakeTransport(failures={"yara64.exe": (1, "error: syntax error")})
    res = runner.run_tool(cfg, transport, "yara",
                          ["yara64.exe", "-s", "rules.yar", SAMPLE], SAMPLE,
                          allow_failure=True)

    assert res.returncode == 1
    assert "syntax error" in res.stderr


def test_allow_failure_does_not_bypass_the_guardrail(cfg):
    # It is an error-handling flag, never an escape hatch. The sample-as-data
    # check runs before the transport either way.
    transport = FakeTransport()
    with pytest.raises(UnsafeCommandError):
        runner.run_tool(cfg, transport, "yara", [SAMPLE, "-s"], SAMPLE,
                        allow_failure=True)
    assert transport.ran == []


def test_allow_failure_still_validates_the_tool_name(cfg):
    transport = FakeTransport()
    with pytest.raises(UnsafeCommandError):
        runner.run_tool(cfg, transport, "not_a_tool",
                        ["yara64.exe", "-s", "rules.yar", SAMPLE], SAMPLE,
                        allow_failure=True)
    assert transport.ran == []
