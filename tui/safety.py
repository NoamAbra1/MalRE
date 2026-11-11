import importlib.util
from pathlib import Path

_HOOK = (
    Path(__file__).resolve().parents[1]
    / "adapters" / "claude-code" / "hooks" / "block_dangerous.py"
)
_spec = importlib.util.spec_from_file_location("block_dangerous", _HOOK)
_hook = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_hook)

_SHELL_TOOLS = {"Bash", "PowerShell"}


def _deny(reason: str) -> dict:
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    }


async def guard_shell(input_data: dict, tool_use_id: str | None, context) -> dict:
    if input_data.get("tool_name") not in _SHELL_TOOLS:
        return {}
    tool_input = input_data.get("tool_input")
    command = tool_input.get("command") if isinstance(tool_input, dict) else None
    if not isinstance(command, str):
        return _deny("shell call without a string command")
    reason = _hook.evaluate(command)
    return _deny(reason) if reason else {}
