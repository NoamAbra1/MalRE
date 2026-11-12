import asyncio
import contextlib
import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from claude_agent_sdk import (
    ClaudeAgentOptions,
    ClaudeSDKClient,
    HookMatcher,
    PermissionResultAllow,
    PermissionResultDeny,
    SystemMessage,
)

from tui.model import RunModel
from tui.safety import guard_shell

REPO = Path(__file__).resolve().parents[1]
PLUGIN_DIR = REPO / "adapters" / "claude-code"
SETTINGS_FILE = REPO / "config" / "settings.example.json"
RUNNER_CONFIG = REPO / "config" / "runner.toml"
PLUGIN_NAME = "static-malware-analyzer"
ANALYZE_COMMAND = f"{PLUGIN_NAME}:analyze"
MCP_SERVER = f"plugin:{PLUGIN_NAME}:{PLUGIN_NAME}"
DENIED = "Denied by the analyst in the TUI"
_NUMBER_LIST = re.compile(r"\d+(\s*,\s*\d+)*")


def build_options(can_use_tool) -> ClaudeAgentOptions:
    return ClaudeAgentOptions(
        cwd=REPO,
        plugins=[{"type": "local", "path": str(PLUGIN_DIR)}],
        settings=str(SETTINGS_FILE),
        forward_subagent_text=True,
        hooks={"PreToolUse": [
            HookMatcher(matcher="Bash|PowerShell", hooks=[guard_shell], on_failure="block"),
        ]},
        can_use_tool=can_use_tool,
        permission_mode="default",
    )


def init_problems(data: dict) -> list[str]:
    problems = []
    if PLUGIN_NAME not in [p.get("name") for p in data.get("plugins") or []]:
        problems.append(f"plugin {PLUGIN_NAME} is not loaded")
    if ANALYZE_COMMAND not in (data.get("slash_commands") or []):
        problems.append(f"command /{ANALYZE_COMMAND} is not available")
    if data.get("permissionMode", "default") != "default":
        problems.append(f"permission mode is {data['permissionMode']}, not default")
    if data.get("plugin_errors"):
        problems.append(f"plugin errors: {data['plugin_errors']}")
    server = next((s for s in data.get("mcp_servers") or [] if s.get("name") == MCP_SERVER), None)
    status = server.get("status") if server else "missing"
    if status != "connected" and not RUNNER_CONFIG.exists():
        problems.append(f"MCP server {MCP_SERVER} is {status}: config/runner.toml is missing; "
                        "run `cp config/runner.example.toml config/runner.toml` and fill it in "
                        "(docs/SETUP-HOST.md section 2)")
    elif status != "connected":
        problems.append(f"MCP server {MCP_SERVER} is {status}; check config/runner.toml "
                        "and the VM connection")
    return problems


@dataclass
class Prompt:
    kind: Literal["permission", "question"]
    tool_name: str
    input: dict
    index: int = 0


class PromptBridge:
    def __init__(self, on_change: Callable[[], None]):
        self.on_change = on_change
        self.pending: Prompt | None = None
        self._future: asyncio.Future | None = None
        self._answers: dict = {}
        self._lock = asyncio.Lock()

    async def can_use_tool(self, tool_name, input_data, context):
        questions = input_data.get("questions") if tool_name == "AskUserQuestion" else None
        if tool_name == "AskUserQuestion" and not (questions and isinstance(questions, list)):
            return PermissionResultDeny(message="AskUserQuestion without questions")
        async with self._lock:
            self._future = asyncio.get_running_loop().create_future()
            self._answers = {}
            self.pending = Prompt("question" if questions else "permission", tool_name, input_data)
            self.on_change()
            try:
                return await self._future
            finally:
                if self.pending is not None:
                    self.pending = None
                    self.on_change()

    def answer_permission(self, allow: bool) -> None:
        if self.pending and self.pending.kind == "permission":
            self._resolve(PermissionResultAllow() if allow else PermissionResultDeny(message=DENIED))

    def answer_question(self, text: str) -> None:
        if not (self.pending and self.pending.kind == "question"):
            return
        questions = self.pending.input["questions"]
        question = questions[self.pending.index]
        if not isinstance(question, dict):
            question = {}
        key = question.get("question") or f"question {self.pending.index + 1}"
        self._answers[key] = _parse_answer(question, text)
        self.pending.index += 1
        if self.pending.index < len(questions):
            self.on_change()
        else:
            self._resolve(PermissionResultAllow(
                updated_input={"questions": questions, "answers": self._answers}))

    def cancel(self) -> None:
        if self.pending:
            self._resolve(PermissionResultDeny(message=DENIED))

    def _resolve(self, result) -> None:
        if self._future.done():
            return
        self.pending = None
        self._future.set_result(result)
        self.on_change()


def _parse_answer(question: dict, text: str):
    options = question.get("options")
    labels = [o.get("label", "") if isinstance(o, dict) else str(o)
              for o in (options if isinstance(options, list) else [])]
    text = text.strip()
    if _NUMBER_LIST.fullmatch(text):
        picks = [int(n) for n in text.split(",")]
        if all(1 <= n <= len(labels) for n in picks):
            if len(picks) == 1 and "," not in text:
                return labels[picks[0] - 1]
            if question.get("multiSelect"):
                return [labels[n - 1] for n in picks]
    return text


class Session:
    def __init__(self, sha256: str, model: RunModel, bridge: PromptBridge,
                 on_update: Callable[[], None], client_factory=ClaudeSDKClient):
        self.sha256 = sha256
        self.model = model
        self.bridge = bridge
        self.on_update = on_update
        self._factory = client_factory
        self._client = None
        self._disconnected = False
        original = bridge.on_change

        def changed() -> None:
            if model.status not in ("stopped", "error"):
                model.mark_waiting(bridge.pending is not None)
            original()

        bridge.on_change = changed

    async def run(self) -> None:
        try:
            self._client = client = self._factory(build_options(self.bridge.can_use_tool))
            await client.connect()
            if not _has_command(await client.get_server_info()):
                self._fail(f"command /{ANALYZE_COMMAND} is not offered by claude")
                return
            await client.query(f"/{ANALYZE_COMMAND} {self.sha256}")
            async for msg in client.receive_messages():
                if isinstance(msg, SystemMessage) and msg.subtype == "init":
                    if problems := init_problems(msg.data):
                        self._fail("; ".join(problems))
                        with contextlib.suppress(Exception):
                            await client.interrupt()
                        return
                self.model.feed(msg)
                self.on_update()
            if not self._disconnected and self.model.status in ("starting", "running", "waiting"):
                self._fail("claude exited unexpectedly")
        except Exception as exc:
            self._fail(str(exc))
        finally:
            await self._disconnect()

    async def send(self, text: str) -> None:
        if self._client is None or self._disconnected:
            raise RuntimeError("session not running")
        self.model.steer(text)
        self.on_update()
        await self._client.query(text)

    async def stop(self) -> None:
        self.bridge.cancel()
        if self._client is not None and not self._disconnected:
            await self._client.interrupt()
        self.model.mark_stopped()

    async def close(self) -> None:
        active = self.model.status in ("running", "waiting")
        try:
            self.bridge.cancel()
            if active and self._client is not None and not self._disconnected:
                await self._client.interrupt()
        finally:
            await self._disconnect()

    async def _disconnect(self) -> None:
        if self._client is not None and not self._disconnected:
            self._disconnected = True
            await self._client.disconnect()

    def _fail(self, error: str) -> None:
        self.model.fail(error)
        self.on_update()


def _has_command(info) -> bool:
    commands = (info or {}).get("commands") or []
    return ANALYZE_COMMAND in [c.get("name") if isinstance(c, dict) else c for c in commands]
