"""Tests for the dotnet wrapper (core/runner/tools/dotnet.py)."""

from __future__ import annotations

import pytest

from core.runner import runner
from core.runner.tools.dotnet import build_argv, parse, run
from core.runner.validate import assert_safe_command, UnsafeCommandError
from tests.conftest import FakeTransport, FakeCase, make_cfg, SAMPLE


@pytest.fixture
def cfg():
    return make_cfg()


@pytest.fixture
def case():
    return FakeCase()


@pytest.fixture
def sample_path():
    return SAMPLE


# --- build_argv ------------------------------------------------------------- #
#
# No -o: ilspycmd writes the decompiled C# to stdout when no output directory is
# given, and stdout already reaches the host as tool-logs/dotnet_raw.txt. With -o
# the source landed in a directory whose files are named after the sample's own
# types and whose extension (.cs) is not on the host-clean whitelist, so a
# successful decompile produced no host-visible evidence at all. Writing nothing
# to disk on the VM also stops ILSpy extracting the embedded resources, which for
# a crypter means its encrypted payload.

def test_build_argv_passes_guardrail(cfg, sample_path):
    assert_safe_command("dotnet", build_argv(cfg, sample_path), sample_path)


def test_build_argv_asks_for_stdout_not_an_output_directory(cfg, sample_path):
    argv = build_argv(cfg, sample_path)
    assert argv == ["ilspycmd", sample_path]
    assert "-o" not in argv


def test_guardrail_rejects_sample_as_argv0(sample_path):
    with pytest.raises(UnsafeCommandError):
        assert_safe_command("dotnet", [sample_path], sample_path)


# --- parse: reads real C#, fabricates nothing ------------------------------- #

_SOURCE = """
// injector, Version=0.0.0.0
using System;
using System.Security.Cryptography;

namespace Injector
{
    internal class Loader
    {
        private static byte[] AesDecrypt(byte[] data, byte[] key, byte[] iv)
        {
            using Aes aes = Aes.Create();
            aes.Mode = CipherMode.CBC;
            aes.Padding = PaddingMode.PKCS7;
            return null;
        }
    }

    public sealed class Config { }

    internal enum Stage { First }

    public struct Blob { }
}
"""


def test_parse_reads_type_declarations_from_source():
    kf = parse(_SOURCE)["code_analysis"]["key_functions"]
    assert {"Loader", "Config", "Stage", "Blob"} <= set(kf)


def test_parse_deduplicates_declarations():
    kf = parse("class Foo { }\nclass Foo { }\n")["code_analysis"]["key_functions"]
    assert kf.count("Foo") == 1


def test_parse_empty_stdout_returns_empty_defaults():
    ca = parse("")["code_analysis"]
    assert ca["key_functions"] == []
    assert ca["obfuscation_routines_identified"] is False


def test_parse_never_fabricates_snippets():
    # Not "returns an empty list" - the key is absent, so a snippet the agent
    # recorded survives a re-run. See test_parse_omits_the_fields_it_cannot_fill.
    assert "decompiled_pseudo_code_snippets" not in parse(_SOURCE)["code_analysis"]


def test_parse_flags_rename_obfuscation_from_long_identifiers():
    """Case 007's tell: ~130 members renamed to 50-char random identifiers. The
    old detector looked for the word 'obfuscated' in ilspycmd's progress log,
    which pure source output never contains."""
    src = "class " + "b" * 50 + " { }\n"
    assert parse(src)["code_analysis"]["obfuscation_routines_identified"] is True


def test_parse_does_not_flag_ordinary_source_as_obfuscated():
    assert parse(_SOURCE)["code_analysis"]["obfuscation_routines_identified"] is False


def test_parse_still_honours_an_explicit_obfuscation_warning():
    src = "// Warning: assembly appears to be obfuscated (ConfuserEx)\nclass A { }"
    assert parse(src)["code_analysis"]["obfuscation_routines_identified"] is True


# --- run -------------------------------------------------------------------- #

def test_run_writes_the_source_to_the_whitelisted_log(cfg, case, sample_path):
    transport = FakeTransport(responses={"ilspycmd": _SOURCE})

    run(cfg, transport, case, sample_path)

    log = f"{case.tool_logs}/dotnet_raw.txt"
    assert transport.written[log] == _SOURCE
    # .txt is on the host-clean whitelist, so this is what reaches the analyst.
    assert log.endswith(".txt")


def test_run_returns_the_parsed_patch(cfg, case, sample_path):
    transport = FakeTransport(responses={"ilspycmd": _SOURCE})
    patch = run(cfg, transport, case, sample_path)
    assert "Loader" in patch["code_analysis"]["key_functions"]


def test_run_reports_nothing_written_to_the_decompilation_dir(cfg, case, sample_path):
    # Nothing under decompilation/, so nothing sample-named exists on the VM for
    # pull_report to have to filter. The tool-logs are fine: they are ours.
    transport = FakeTransport(responses={"ilspycmd": _SOURCE})

    patch = run(cfg, transport, case, sample_path)

    assert all(path.startswith(case.tool_logs) for path in transport.written)
    assert "decompilation_dir" not in patch


def test_run_writes_the_parsed_patch_where_op_rank_looks_for_it(cfg, case, sample_path):
    # op_rank reads capabilities off disk, not out of the returned patch. Without
    # this log the P/Invoke capabilities exist in the state and are still invisible
    # to the ranking, which is the half of A18 that actually orders the analyst's
    # attention.
    import json

    transport = FakeTransport(responses={"ilspycmd": _PINVOKE_SOURCE})

    run(cfg, transport, case, sample_path)

    parsed = json.loads(transport.written[f"{case.tool_logs}/dotnet_parsed.json"])
    assert "process_injection" in parsed["indicators"]["capabilities"]


def test_a_missing_ilspycmd_is_an_error_not_an_empty_result(cfg, case, sample_path):
    """The case-007 failure: ilspycmd was not installed, so rc was 1 with the
    error only on stderr. Reporting an empty code_analysis turned a missing tool
    into a finding about the sample."""
    transport = FakeTransport(
        failures={"ilspycmd": (1, "'ilspycmd' is not recognized as an internal "
                                  "or external command,")})

    with pytest.raises(runner.ToolExecutionError, match="ilspycmd"):
        run(cfg, transport, case, sample_path)


def test_an_empty_run_is_a_tool_failure_not_an_empty_decompilation(cfg, case, sample_path):
    # Case 007: ilspycmd exited 0 with nothing on stdout, and a 0-byte
    # dotnet_raw.txt sat in tool-logs looking like a decompile that found nothing.
    from core.runner.runner import ToolExecutionError

    transport = FakeTransport(responses={})
    with pytest.raises(ToolExecutionError):
        run(cfg, transport, case, sample_path)
    assert f"{case.tool_logs}/dotnet_raw.txt" not in transport.written


def test_parse_omits_the_fields_it_cannot_fill():
    # A19: entry_point_analysis: "" and decompiled_pseudo_code_snippets: [] were
    # returned on every run. _deep_merge replaces wholesale and update_state's guard
    # only protects populated *lists*, so a re-run silently blanked an entry-point
    # analysis the agent had written. Omit the key instead of asserting emptiness.
    ca = parse(_SOURCE)["code_analysis"]
    assert "entry_point_analysis" not in ca
    assert "decompiled_pseudo_code_snippets" not in ca


def test_parse_returns_a_schema_shaped_patch():
    from core.runner.state import AnalysisState

    AnalysisState.model_validate(parse(_SOURCE))


# --- A18: a managed PE's real imports are its [DllImport] declarations ------ #
#
# A .NET import table is essentially mscoree.dll!_CorExeMain, so categorize_imports
# matched nothing, capabilities was empty, blacklisted_imports was empty,
# rank_signals got an empty dict, and the hypothesis stage - defined as
# cross-linking ranked signals - had nothing to cross-link. For a family class
# this repo's own report template names (AsyncRAT).

_PINVOKE_SOURCE = """
using System;
using System.Reflection;
using System.Runtime.InteropServices;

internal class Native
{
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr VirtualAllocEx(IntPtr hProcess, IntPtr lpAddress, int dwSize, uint flAllocationType, uint flProtect);

    [DllImport("kernel32.dll")]
    private static extern bool WriteProcessMemory(IntPtr hProcess, IntPtr lpBaseAddress, byte[] lpBuffer, int nSize, out int lpNumberOfBytesWritten);

    [DllImport("kernel32.dll", EntryPoint = "CreateRemoteThread")]
    private static extern IntPtr Spawn(IntPtr hProcess, IntPtr lpAttr, uint dwSize);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetWindowsHookExW(int idHook, IntPtr lpfn, IntPtr hMod, uint dwThreadId);
}

internal class Loader
{
    public void Run(byte[] blob)
    {
        Stream stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("payload.bin");
        Assembly assembly = Assembly.Load(blob);
        object obj = Activator.CreateInstance(assembly.GetType("X"));
    }
}
"""


def test_pinvoke_declarations_become_capabilities():
    caps = parse(_PINVOKE_SOURCE)["indicators"]["capabilities"]
    assert set(caps["process_injection"]) == {"VirtualAllocEx", "WriteProcessMemory",
                                              "CreateRemoteThread"}
    assert caps["collection"] == ["SetWindowsHookExW"]


def test_an_entrypoint_attribute_wins_over_the_managed_method_name():
    # [DllImport(EntryPoint = "CreateRemoteThread")] on a method called Spawn is
    # importing CreateRemoteThread. Recording "Spawn" would lose the capability
    # and hand the analyst a name that is not in any API reference.
    bl = parse(_PINVOKE_SOURCE)["indicators"]["blacklisted_imports"]
    assert "CreateRemoteThread" in bl
    assert "Spawn" not in bl


def test_a_return_marshalas_attribute_does_not_become_the_api_name():
    # The declaration text between the attribute and the ';' contains
    # MarshalAs(...), so a naive "first identifier before a (" reads that instead.
    assert "MarshalAs" not in parse(_PINVOKE_SOURCE)["indicators"]["blacklisted_imports"]


def test_the_managed_loader_trio_is_its_own_capability():
    # Assembly.Load + GetManifestResourceStream + CreateInstance together are the
    # signature of a crypter: the decompiled shell is boring and the payload is in
    # a resource.
    caps = parse(_PINVOKE_SOURCE)["indicators"]["capabilities"]
    assert set(caps["managed_loader"]) == {
        "GetManifestResourceStream", "Assembly.Load", "Activator.CreateInstance",
    }


def test_suspicious_apis_lists_the_capabilities_that_matched():
    apis = parse(_PINVOKE_SOURCE)["indicators"]["suspicious_apis"]
    assert "process_injection" in apis
    assert "managed_loader" in apis


def test_a_dotnet_sample_with_no_pinvokes_omits_the_indicators_block():
    # Same rule as entry_point_analysis: an empty capabilities dict merged over a
    # populated one destroys it, and _deep_merge replaces dicts wholesale.
    assert "indicators" not in parse(_SOURCE)


def test_parse_records_that_the_sample_is_managed():
    assert parse(_SOURCE)["sample_metadata"]["is_dotnet"] is True


def test_the_pinvoke_patch_is_schema_shaped():
    from core.runner.state import AnalysisState

    AnalysisState.model_validate(parse(_PINVOKE_SOURCE))


def test_a_pinvoke_to_an_unremarkable_api_is_not_flagged():
    src = '''
    [DllImport("kernel32.dll")]
    private static extern uint GetLastError();
    '''
    assert "indicators" not in parse(src)
