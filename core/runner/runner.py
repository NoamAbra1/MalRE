"""The single guarded entry point for executing an analysis tool.

Every tool wrapper and the MCP server call ``run_tool``. It validates the
logical command (sample-as-data), applies the configured backend, then hands the
final argv to the transport. Validation happens here AND at the MCP boundary —
defense in depth.
"""

from __future__ import annotations

from . import backends
from .transport import Result
from .validate import assert_safe_command


class ToolExecutionError(RuntimeError):
    """A tool could not run at all, as opposed to running and finding nothing."""


def run_tool(cfg, transport, tool: str, argv: list[str], sample_ref: str,
             *, allow_failure: bool = False, empty_ok: bool = False) -> Result:
    """Validate, apply the backend, run. Raises on a tool that produced nothing.

    Every wrapper reads stdout, so an empty stdout is a tool that did not do its
    job whatever the exit code says: case 007's ilspycmd exited 0 with nothing,
    and the run continued over a 0-byte decompilation. *empty_ok* is for the one
    tool whose silence is an answer - yara prints nothing when no rule matches -
    and covers exit 0 only. *allow_failure* suppresses the raise entirely, for
    the caller whose tool speaks through the exit code: a candidate YARA rule
    that does not compile exits 1 with the diagnostics on stderr, and those
    diagnostics are the result rather than a malfunction.

    Both are error-handling flags and never an escape hatch - the sample-as-data
    guardrail below runs first, unconditionally, either way.
    """
    assert_safe_command(tool, argv, sample_ref)
    final_argv = backends.apply_backend(cfg, argv)
    result = transport.run(final_argv)

    # Non-zero WITH output is left alone: yara and capa use exit codes to signal
    # findings, and the wrapper reads both.
    silent = not result.stdout.strip()
    tolerated = allow_failure or (empty_ok and result.returncode == 0)
    if silent and not tolerated:
        detail = result.stderr.strip() or "(no stderr)"
        raise ToolExecutionError(
            f"tool {tool!r} failed to run: {final_argv[0]!r} exited "
            f"{result.returncode} with no output. stderr: {detail[:500]}"
        )
    return result
