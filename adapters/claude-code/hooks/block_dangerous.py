"""PreToolUse backstop hook: deny host Bash or PowerShell that would execute a
sample or reach the network.

This is defense-in-depth. The agent analyzes samples only through the MCP tools
(which are themselves guarded by validate.assert_safe_command), and samples live
only on the VM. This hook catches any stray host-side command that looks like
running a binary or egressing to the network - narrowly, so normal dev commands
(git, uv, pytest) are unaffected. Self-contained on purpose: it must run under a
bare ``python`` with no project imports.

Protocol: reads the PreToolUse JSON payload on stdin; to block, prints a deny
decision and exits 0. See docs/SAFETY.md.
"""

from __future__ import annotations

import json
import re
import sys

# A "command boundary" is anywhere a shell starts a new command: start of a line
# (re.MULTILINE), one of ;&|(){!, a command substitution, a shell keyword that
# takes a command (then/do/else), or a wrapper that runs its argument (env,
# xargs, find -exec, ...).
_BOUNDARY = (
    r"(?:^|[;&|(){!]\s*|\$\(\s*|`\s*"
    r"|\b(?:then|do|else|exec|env|command|xargs|nohup|time|call)\s+|-exec\s+)"
)
# A directory prefix, so C:\Windows\System32\cmd.exe is the same verb as cmd.
_PATH = r"(?:[\w:.~$%-]*[\\/])*"

_DENY_RULES = [
    (re.compile(r"\b(?:start-process|invoke-item|invoke-expression|iex|invoke-command"
                r"|invoke-cimmethod|invoke-wmimethod)\b", re.IGNORECASE),
     "launching a program (Start-Process/Invoke-Item/iex/Invoke-Command/WMI)"),
    (re.compile(_BOUNDARY + r"(?:start|saps|ii|msiexec)\s", re.IGNORECASE | re.MULTILINE),
     "start command"),
    (re.compile(_BOUNDARY + _PATH + r"(?:cmd|powershell|pwsh|wscript|cscript|mshta"
                r"|rundll32|regsvr32)(?:\.exe)?\b", re.IGNORECASE | re.MULTILINE),
     "command interpreter / script host"),
    (re.compile(r"\b(?:bash|sh|zsh|dash)(?:\.exe)?\s+-c\b|" + _BOUNDARY + r"eval\s",
                re.IGNORECASE | re.MULTILINE),
     "shell running an inline command"),
    (re.compile(r"\b(?:node|perl|ruby)(?:\.exe)?\s+-e\b", re.IGNORECASE),
     "interpreter running inline code"),
    (re.compile(r"\b(?:python3?|py)(?:\.exe)?\s[^\n]*-c\b[^\n]*\b(?:urllib|requests"
                r"|http\.client|socket|subprocess|os\.system|os\.popen|os\.startfile"
                r"|os\.exec\w*|ctypes|webbrowser)\b", re.IGNORECASE),
     "inline python that runs a program or reaches the network"),
    (re.compile(r"\bwmic\b[^\n]*\bcall\b|\bschtasks\b[^\n]*/create\b"
                r"|\bforfiles\b[^\n]*/c\b", re.IGNORECASE),
     "indirect process creation (wmic/schtasks/forfiles)"),
    (re.compile(r"(?:\./|\.\\)\S*\.(?:exe|exe_|bin|scr|mal|dll|com|bat|cmd|ps1|vbs|js"
                r"|msi|jar)\b", re.IGNORECASE),
     "executing a local binary/sample"),
    (re.compile(r"\b\S+\.(?:exe_|bin|mal)\b", re.IGNORECASE),
     "referencing a defanged sample on the host (samples belong on the VM)"),
    (re.compile(r"\b(?:curl|wget|invoke-webrequest|iwr|irm|invoke-restmethod|bitsadmin"
                r"|start-bitstransfer|net\.webclient|downloadfile|downloadstring|ncat"
                r"|telnet)\b", re.IGNORECASE),
     "network egress"),
    (re.compile(_BOUNDARY + r"(?:nc|ftp|tftp)(?:\.exe)?\s", re.IGNORECASE | re.MULTILINE),
     "network egress"),
    (re.compile(_BOUNDARY + _PATH + r"(?:ssh|scp|sftp|rsync)(?:\.exe)?\s",
                re.IGNORECASE | re.MULTILINE),
     "host shell reaching the VM (the sample is reached only through the MCP tools)"),
    # Case-sensitive on purpose: `git -C <dir>` is ordinary, `git -c` sets config,
    # and a `!` alias or core.sshCommand set there runs any shell command.
    (re.compile(r"\bgit(?:\.exe)?(?:\s[^|;&\n]*?)?\s(?:-c|--config-env)(?:\s|=)"),
     "git with inline config (an alias or sshCommand there runs any command)"),
    (re.compile(r"\bcertutil\b[^\n]*-urlcache", re.IGNORECASE),
     "certutil network download"),
    (re.compile(r"\b(?:powershell|pwsh)\b[^\n]*(?:-enc|-encodedcommand)\b", re.IGNORECASE),
     "encoded PowerShell"),
]

# Both shells read `cu''rl` and `c"m"d`, and cmd reads `c^md`, as the plain word.
_SPLITTERS = re.compile(r"[\"'^]")


def evaluate(command: str) -> str | None:
    """Return a deny reason if *command* is dangerous, else None."""
    for text in (command, _SPLITTERS.sub("", command)):
        for rule, reason in _DENY_RULES:
            if rule.search(text):
                return reason
    return None


def _deny(reason: str) -> None:
    print(json.dumps({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": (
                f"Blocked by static-malware-analyzer guardrail: {reason}. "
                "Analyze samples via the MCP tools on the VM - never run them on the host."
            ),
        }
    }))


def main() -> int:
    # Fails closed: Claude Code runs the command anyway when a hook crashes, so
    # an input this hook cannot read has to deny rather than raise. Both shell
    # tools send a string, so anything else is unreadable too.
    try:
        command = json.load(sys.stdin)["tool_input"]["command"]
        if not isinstance(command, str):
            raise TypeError("command is not a string")
        reason = evaluate(command)
    except Exception as exc:
        reason = f"the hook could not read its input ({type(exc).__name__})"
    if reason:
        _deny(reason)
    return 0


if __name__ == "__main__":
    sys.exit(main())
