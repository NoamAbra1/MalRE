"""Managed (.NET) assembly decompilation wrapper.

Headless replacement for dnSpy: runs ``ilspycmd`` to decompile a .NET assembly
and captures the C# it prints, then returns a ``code_analysis`` state patch and,
where the assembly declares any, the capability vector implied by its
``[DllImport]`` declarations - a managed PE's real import table.

No output directory is requested. ``ilspycmd <assembly>`` writes the decompiled
source to stdout, which already crosses to the host as the whitelisted
``tool-logs/dotnet_raw.txt``. Passing ``-o`` instead wrote ``.cs`` files named
after the sample's own namespaces and types - an extension the host-clean
whitelist does not carry - so a successful decompile left no host-visible
evidence at all, and ILSpy additionally extracted the assembly's embedded
resources to disk, which for a crypter is its encrypted payload. The tradeoff is
that no on-VM project tree is produced; an analyst who wants one runs ilspycmd
with ``-o`` by hand on the VM.

Wrapper contract:
  * ``build_argv(cfg, sample_path) -> argv``            - pure; passes validate guardrail.
  * ``parse(stdout) -> patch``                          - pure; no fabrication.
  * ``run(cfg, transport, case, sample_path) -> patch`` - orchestration.
"""

from __future__ import annotations

import json
import re

from .. import runner
from ._signatures import categorize_imports

_DECL_RE = re.compile(
    r"^\s*(?:(?:public|internal|private|protected|static|sealed|abstract|partial"
    r"|unsafe|readonly|ref)\s+)*(?:class|struct|interface|enum|record)\s+"
    r"([A-Za-z_@][\w@]*)",
    re.MULTILINE,
)

_OBFUSCATION_RE = re.compile(
    r"\b(?:obfuscat|de-obfuscat|packing|packed|protector|confuserex|dotfuscator)\b",
    re.IGNORECASE,
)

# A rename obfuscator's output is identifiers no human writes. 32 is well past
# any real C# name and well under case 007's 50-char members.
# ponytail: length heuristic only; an obfuscator that emits short random names
# (aa, ab, ...) needs an entropy or dictionary check instead.
_LONG_IDENT_RE = re.compile(r"\b[A-Za-z_]\w{31,}\b")

# A managed PE's import table is essentially mscoree.dll!_CorExeMain. Its real
# imports are the [DllImport] declarations in the decompiled C#, so these two
# regexes are the .NET equivalent of peinfo's import list - without them a .NET
# sample reached the hypothesis stage with an empty capability set.
#
# The attribute, then everything up to the end of the declaration. The param list
# holds no ';' or '{', so [^;{]* stops exactly at the declaration's semicolon.
_DLLIMPORT_RE = re.compile(
    r'\[DllImport\(\s*"[^"]*"(?P<attr>[^)]*)\)\]\s*(?P<decl>[^;{]*)',
    re.S,
)
_ENTRYPOINT_RE = re.compile(r'EntryPoint\s*=\s*"([^"]+)"')
# Anchored on `extern`, not on "first identifier before a (": a
# [return: MarshalAs(...)] attribute sits between the DllImport and the name.
_EXTERN_NAME_RE = re.compile(r"\bextern\s+[^(;]*?(\w+)\s*\(")

# Longest alternative first so Assembly.LoadFrom does not read as Assembly.Load.
_MANAGED_LOADER_RE = re.compile(
    r"\b(Assembly\.LoadFrom|Assembly\.LoadFile|Assembly\.Load|AppDomain\.Load"
    r"|Activator\.CreateInstance|GetManifestResourceStream)\s*\("
)


def _imported_apis(source: str) -> list[str]:
    """The native APIs a managed assembly declares, plus its managed loader calls.

    An EntryPoint attribute wins over the C# method name: a P/Invoke declared as
    ``[DllImport(EntryPoint = "CreateRemoteThread")] ... Spawn(...)`` imports
    CreateRemoteThread, and recording "Spawn" both loses the capability and hands
    the analyst a name that appears in no API reference.
    """
    names: list[str] = []
    for match in _DLLIMPORT_RE.finditer(source):
        entry_point = _ENTRYPOINT_RE.search(match.group("attr"))
        if entry_point is not None:
            names.append(entry_point.group(1))
            continue
        declared = _EXTERN_NAME_RE.search(match.group("decl"))
        # No `extern` means this is not a P/Invoke declaration we understand.
        # Skipping beats guessing at a name from the surrounding text.
        if declared is not None:
            names.append(declared.group(1))

    names += _MANAGED_LOADER_RE.findall(source)
    return list(dict.fromkeys(names))


def build_argv(cfg, sample_path: str) -> list[str]:
    return [cfg.paths.tools["ilspycmd"], sample_path]


def parse(stdout: str) -> dict:
    # entry_point_analysis and decompiled_pseudo_code_snippets are deliberately
    # absent, not empty: _deep_merge replaces wholesale and update_state's guard only
    # protects populated *lists*, so returning "" on every run blanked whatever the
    # agent had written there.
    patch = {
        "sample_metadata": {"is_dotnet": True},
        "code_analysis": {
            "key_functions": list(dict.fromkeys(_DECL_RE.findall(stdout))),
            "obfuscation_routines_identified": bool(
                _OBFUSCATION_RE.search(stdout) or _LONG_IDENT_RE.search(stdout)
            ),
        },
    }

    capabilities = categorize_imports(_imported_apis(stdout))
    if capabilities:
        # Same reasoning as above: an empty capabilities dict merged over a
        # populated one destroys it, so an assembly with no P/Invokes says nothing
        # rather than saying "no capabilities".
        patch["indicators"] = {
            "blacklisted_imports": sorted(
                {api for apis in capabilities.values() for api in apis}
            ),
            "suspicious_apis": sorted(capabilities),
            "capabilities": capabilities,
        }
    return patch


def run(cfg, transport, case, sample_path: str) -> dict:
    argv = build_argv(cfg, sample_path)
    res = runner.run_tool(cfg, transport, "dotnet", argv, sample_path)
    transport.write_text(f"{case.tool_logs}/dotnet_raw.txt", res.stdout)
    patch = parse(res.stdout)
    # op_rank reads capabilities off disk rather than out of the returned patch,
    # so without this log the P/Invoke capabilities would sit in the state and
    # still be invisible to the ranking.
    transport.write_text(
        f"{case.tool_logs}/dotnet_parsed.json", json.dumps(patch, indent=2)
    )
    return patch
