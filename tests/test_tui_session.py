import asyncio
import json

import pytest
from claude_agent_sdk import (
    AssistantMessage,
    PermissionResultAllow,
    PermissionResultDeny,
    ResultMessage,
    SystemMessage,
    TextBlock,
)

from tui.model import RunModel
from tui.safety import guard_shell
from tui.session import (
    ANALYZE_COMMAND,
    PLUGIN_DIR,
    SETTINGS_FILE,
    PromptBridge,
    Session,
    build_options,
    init_problems,
)

SHA = "a" * 64
MCP_SERVER = "plugin:static-malware-analyzer:static-malware-analyzer"
MCP_TOOLS = "mcp__plugin_static-malware-analyzer_static-malware-analyzer__"
GOOD_INIT = {
    "plugins": [{"name": "static-malware-analyzer", "path": "x"}],
    "slash_commands": [ANALYZE_COMMAND, "help"],
    "plugin_errors": [],
    "mcp_servers": [{"name": MCP_SERVER, "status": "connected"}],
}


def _opts():
    return build_options(PromptBridge(lambda: None).can_use_tool)


def test_options_load_plugin_from_adapter_dir():
    assert _opts().plugins == [{"type": "local", "path": str(PLUGIN_DIR)}]


def test_options_pin_default_permission_mode():
    assert _opts().permission_mode == "default"


@pytest.mark.parametrize("tool", ["extract_child", "upx_unpack"])
def test_options_apply_settings_example_ask_list(tool):
    settings = json.loads(open(_opts().settings).read())
    assert MCP_TOOLS + tool in settings["permissions"]["ask"]


def test_options_point_at_settings_example():
    assert _opts().settings == str(SETTINGS_FILE)


def test_options_register_guard_for_both_shells():
    (matcher,) = _opts().hooks["PreToolUse"]
    assert matcher.matcher == "Bash|PowerShell"
    assert matcher.hooks == [guard_shell]


def test_options_guard_fails_closed():
    (matcher,) = _opts().hooks["PreToolUse"]
    assert matcher.on_failure == "block"


def test_options_forward_subagent_text():
    assert _opts().forward_subagent_text is True


def _without(key):
    return {k: v for k, v in GOOD_INIT.items() if k != key}


@pytest.mark.parametrize("data", [GOOD_INIT, {**GOOD_INIT, "permissionMode": "default"}])
def test_init_problems_empty_when_all_present(data):
    assert init_problems(data) == []


@pytest.mark.parametrize("data,needle", [
    ({**GOOD_INIT, "plugins": []}, "plugin static-malware-analyzer"),
    (_without("plugins"), "plugin static-malware-analyzer"),
    ({**GOOD_INIT, "slash_commands": ["help"]}, ANALYZE_COMMAND),
    (_without("slash_commands"), ANALYZE_COMMAND),
    ({**GOOD_INIT, "plugin_errors": ["bad manifest"]}, "bad manifest"),
    ({**GOOD_INIT, "mcp_servers": [{"name": MCP_SERVER, "status": "failed"}]}, "runner.toml"),
    ({**GOOD_INIT, "mcp_servers": [{"name": "other", "status": "connected"}]}, "runner.toml"),
    (_without("mcp_servers"), "runner.toml"),
    ({**GOOD_INIT, "permissionMode": "bypassPermissions"}, "bypassPermissions"),
    ({**GOOD_INIT, "permissionMode": "dontAsk"}, "dontAsk"),
    ({**GOOD_INIT, "permissionMode": "auto"}, "auto"),
    ({**GOOD_INIT, "permissionMode": "acceptEdits"}, "acceptEdits"),
])
def test_init_problems_reports_each_gap(data, needle):
    problems = init_problems(data)
    assert len(problems) == 1 and needle in problems[0]


FAILED_MCP = {**GOOD_INIT, "mcp_servers": [{"name": MCP_SERVER, "status": "failed"}]}


def test_init_problems_names_missing_runner_config(tmp_path, monkeypatch):
    monkeypatch.setattr("tui.session.RUNNER_CONFIG", tmp_path / "runner.toml")
    (problem,) = init_problems(FAILED_MCP)
    assert "cp config/runner.example.toml config/runner.toml" in problem


def test_init_problems_blames_vm_when_runner_config_exists(tmp_path, monkeypatch):
    config = tmp_path / "runner.toml"
    config.write_text("")
    monkeypatch.setattr("tui.session.RUNNER_CONFIG", config)
    (problem,) = init_problems(FAILED_MCP)
    assert "VM connection" in problem and "cp " not in problem


def _drive(bridge, tool, tool_input, *steps):
    async def go():
        task = asyncio.ensure_future(bridge.can_use_tool(tool, tool_input, None))
        await asyncio.sleep(0)
        for step in steps:
            step()
            await asyncio.sleep(0)
        return await task
    return asyncio.run(go())


@pytest.mark.parametrize("allow,kind", [(True, PermissionResultAllow), (False, PermissionResultDeny)])
def test_permission_allow_and_deny(allow, kind):
    bridge = PromptBridge(lambda: None)

    def check_and_answer():
        assert bridge.pending.kind == "permission" and bridge.pending.tool_name == "Bash"
        bridge.answer_permission(allow)
        assert bridge.pending is None

    result = _drive(bridge, "Bash", {"command": "ls"}, check_and_answer)
    assert isinstance(result, kind)


def test_deny_message():
    bridge = PromptBridge(lambda: None)
    result = _drive(bridge, "Bash", {}, lambda: bridge.answer_permission(False))
    assert result.message == "Denied by the analyst in the TUI"


def test_answer_permission_ignored_without_pending_prompt():
    bridge = PromptBridge(lambda: None)
    bridge.answer_permission(True)
    bridge.answer_question("1")
    assert bridge.pending is None


def _q(question, labels, multi=False):
    return {"question": question, "header": "h", "multiSelect": multi,
            "options": [{"label": lab, "description": ""} for lab in labels]}


def _ask(questions, *texts):
    bridge = PromptBridge(lambda: None)
    steps = [lambda t=t: bridge.answer_question(t) for t in texts]
    result = _drive(bridge, "AskUserQuestion", {"questions": questions}, *steps)
    return bridge, result


@pytest.mark.parametrize("text,multi,expected", [
    ("2", False, "B"),
    ("1,3", True, ["A", "C"]),
    ("3, 1", True, ["C", "A"]),
    ("1,3", False, "1,3"),
    ("9", False, "9"),
    ("1,9", True, "1,9"),
    ("my own words", False, "my own words"),
])
def test_question_answer_parsing(text, multi, expected):
    qs = [_q("Pick?", ["A", "B", "C"], multi)]
    _, result = _ask(qs, text)
    assert result.updated_input == {"questions": qs, "answers": {"Pick?": expected}}


def test_question_prompt_kind():
    bridge = PromptBridge(lambda: None)
    seen = []
    _drive(bridge, "AskUserQuestion", {"questions": [_q("Q?", ["A"])]},
           lambda: seen.append(bridge.pending.kind), lambda: bridge.answer_question("1"))
    assert seen == ["question"]


def test_two_questions_answered_in_order():
    qs = [_q("First?", ["A", "B"]), _q("Second?", ["X", "Y"])]
    bridge = PromptBridge(lambda: None)
    indexes = []

    def first():
        indexes.append(bridge.pending.index)
        bridge.answer_question("1")

    def second():
        indexes.append(bridge.pending.index)
        bridge.answer_question("Y")

    result = _drive(bridge, "AskUserQuestion", {"questions": qs}, first, second)
    assert indexes == [0, 1]
    assert result.updated_input["answers"] == {"First?": "A", "Second?": "Y"}


def test_malformed_question_is_denied():
    bridge = PromptBridge(lambda: None)
    result = asyncio.run(bridge.can_use_tool("AskUserQuestion", {}, None))
    assert isinstance(result, PermissionResultDeny) and bridge.pending is None


def test_bridge_notifies_on_every_change():
    count = []
    bridge = PromptBridge(lambda: count.append(1))
    _drive(bridge, "Bash", {}, lambda: bridge.answer_permission(True))
    assert len(count) == 2


class FakeClient:
    def __init__(self, messages=(), commands=(ANALYZE_COMMAND,), hold=False):
        self.messages = list(messages)
        self.commands = list(commands)
        self.hold = hold
        self.calls = []
        self.model = None
        self.status_at_query = None
        self._release = None

    async def connect(self):
        self.calls.append("connect")
        self._release = asyncio.Event()

    async def get_server_info(self):
        self.calls.append("get_server_info")
        return {"commands": [{"name": c} if i % 2 == 0 else c for i, c in enumerate(self.commands)]}

    async def query(self, text):
        self.calls.append(("query", text))
        self.status_at_query = self.model.status if self.model else None

    async def receive_messages(self):
        for m in self.messages:
            yield m
        if self.hold:
            await self._release.wait()

    async def interrupt(self):
        self.calls.append("interrupt")

    async def disconnect(self):
        self.calls.append("disconnect")
        if self._release:
            self._release.set()


def _init(data):
    return SystemMessage(subtype="init", data=data)


def _text(s):
    return AssistantMessage(content=[TextBlock(text=s)], model="m")


def _done():
    return ResultMessage(subtype="success", duration_ms=1, duration_api_ms=1, is_error=False,
                         num_turns=1, session_id="s")


def _session(client=None, factory=None):
    model = RunModel(SHA)
    updates = []
    bridge = PromptBridge(lambda: updates.append("bridge"))
    if client is not None:
        client.model = model
    session = Session(SHA, model, bridge, lambda: updates.append("update"),
                      client_factory=factory or (lambda options: client))
    return session, model, bridge, updates


ANALYZE_QUERY = ("query", f"/{ANALYZE_COMMAND} {SHA}")


def test_run_sends_analyze_command_with_hash():
    client = FakeClient([_init(GOOD_INIT), _text("hi"), _done()])
    session, model, _, updates = _session(client)
    asyncio.run(session.run())
    assert client.calls == ["connect", "get_server_info", ANALYZE_QUERY, "disconnect"]
    assert model.status == "idle" and updates.count("update") == 3


def test_run_stops_on_init_problems_without_feeding():
    bad = {**GOOD_INIT, "plugins": []}
    client = FakeClient([_init(bad), _text("never shown")])
    session, model, _, _ = _session(client)
    asyncio.run(session.run())
    assert model.status == "error" and "plugin static-malware-analyzer" in model.error
    assert "interrupt" in client.calls and client.calls[-1] == "disconnect"
    assert model.events == []


def test_run_reports_mcp_server_failure():
    bad = {**GOOD_INIT, "mcp_servers": [{"name": MCP_SERVER, "status": "failed"}]}
    client = FakeClient([_init(bad)])
    session, model, _, _ = _session(client)
    asyncio.run(session.run())
    assert model.status == "error" and "runner.toml" in model.error


def test_run_stops_before_query_when_command_missing_from_server_info():
    client = FakeClient([_init(GOOD_INIT)], commands=["help", "compact"])
    session, model, _, _ = _session(client)
    asyncio.run(session.run())
    assert not any(isinstance(c, tuple) for c in client.calls)
    assert model.status == "error" and ANALYZE_COMMAND in model.error
    assert client.calls[-1] == "disconnect"


@pytest.mark.parametrize("commands", [[ANALYZE_COMMAND], ["help", ANALYZE_COMMAND]])
def test_server_info_commands_accept_dicts_and_strings(commands):
    client = FakeClient([_done()], commands=commands)
    session, model, _, _ = _session(client)
    asyncio.run(session.run())
    assert ANALYZE_QUERY in client.calls


def test_connect_failure_sets_error():
    def factory(options):
        raise FileNotFoundError("claude")

    session, model, _, _ = _session(factory=factory)
    asyncio.run(session.run())
    assert model.status == "error" and "claude" in model.error


def test_stream_exception_sets_error_and_disconnects():
    class Boom(FakeClient):
        async def receive_messages(self):
            raise RuntimeError("stream broke")
            yield

    client = Boom()
    session, model, _, _ = _session(client)
    asyncio.run(session.run())
    assert model.status == "error" and model.error == "stream broke"
    assert client.calls[-1] == "disconnect"


def _held(session, client, *actions):
    async def go():
        task = asyncio.ensure_future(session.run())
        for _ in range(5):
            await asyncio.sleep(0)
        for action in actions:
            await action()
        await session.close()
        await task
    asyncio.run(go())


def test_send_resumes_then_queries():
    client = FakeClient([_init(GOOD_INIT), _done()], hold=True)
    session, model, _, _ = _session(client)

    async def stopped_send():
        await session.stop()
        assert model.status == "stopped"
        await session.send("continue")

    _held(session, client, stopped_send)
    assert ("query", "continue") in client.calls
    assert client.status_at_query == "running"
    assert model.status == "running"


def test_stop_interrupts_without_disconnecting_and_is_repeatable():
    client = FakeClient([_init(GOOD_INIT)], hold=True)
    session, model, _, _ = _session(client)
    seen = {}

    async def stop_twice():
        await session.stop()
        await session.stop()
        seen["calls"] = list(client.calls)
        seen["status"] = model.status

    _held(session, client, stop_twice)
    assert seen["status"] == "stopped"
    assert seen["calls"].count("interrupt") == 2 and "disconnect" not in seen["calls"]


def test_stop_before_run_is_safe():
    session, model, _, _ = _session(FakeClient())
    asyncio.run(session.stop())
    assert model.status == "stopped"


def test_close_disconnects_once_and_denies_pending_prompt():
    client = FakeClient([_init(GOOD_INIT)], hold=True)
    session, model, bridge, _ = _session(client)
    result = {}

    async def prompt_then_close():
        task = asyncio.ensure_future(bridge.can_use_tool("Bash", {"command": "ls"}, None))
        await asyncio.sleep(0)
        assert model.status == "waiting"
        await session.close()
        await session.close()
        result["answer"] = await task

    _held(session, client, prompt_then_close)
    assert isinstance(result["answer"], PermissionResultDeny)
    assert bridge.pending is None
    assert client.calls.count("disconnect") == 1 and client.calls.count("interrupt") == 1


def test_close_skips_interrupt_when_idle():
    client = FakeClient([_init(GOOD_INIT), _done()], hold=True)
    session, model, _, _ = _session(client)
    _held(session, client)
    assert model.status == "idle"
    assert "interrupt" not in client.calls and client.calls.count("disconnect") == 1


def test_close_before_run_is_safe():
    session, _, _, _ = _session(FakeClient())
    asyncio.run(session.close())
    asyncio.run(session.close())


def test_session_wires_waiting_status_to_bridge_changes():
    session, model, bridge, updates = _session(FakeClient())
    statuses = []

    def ask():
        statuses.append(model.status)
        bridge.answer_permission(True)
        statuses.append(model.status)

    _drive(bridge, "Bash", {}, ask)
    assert statuses == ["waiting", "running"]
    assert updates == ["bridge", "bridge"]


def test_stop_denies_pending_prompt_before_marking_stopped():
    client = FakeClient([_init(GOOD_INIT)], hold=True)
    session, model, bridge, _ = _session(client)
    result = {}

    async def prompt_then_stop():
        task = asyncio.ensure_future(bridge.can_use_tool("Bash", {"command": "ls"}, None))
        await asyncio.sleep(0)
        await session.stop()
        result["answer"] = await task

    _held(session, client, prompt_then_stop)
    assert isinstance(result["answer"], PermissionResultDeny)
    assert bridge.pending is None and model.status == "stopped"


def test_stream_error_with_pending_prompt_stays_error_after_handler_cancelled():
    class Boom(FakeClient):
        async def receive_messages(self):
            await asyncio.sleep(0.01)
            raise RuntimeError("stream broke")
            yield

    client = Boom()
    session, model, bridge, _ = _session(client)

    async def go():
        task = asyncio.ensure_future(bridge.can_use_tool("Bash", {}, None))
        await asyncio.sleep(0)
        await session.run()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(go())
    assert model.status == "error" and bridge.pending is None


def test_close_with_pending_prompt_after_stop_keeps_stopped():
    client = FakeClient([_init(GOOD_INIT)], hold=True)
    session, model, bridge, _ = _session(client)
    result = {}

    async def stop_then_prompt_then_close():
        await session.stop()
        task = asyncio.ensure_future(bridge.can_use_tool("Bash", {}, None))
        await asyncio.sleep(0)
        assert model.status == "stopped"
        await session.close()
        result["answer"] = await task

    _held(session, client, stop_then_prompt_then_close)
    assert isinstance(result["answer"], PermissionResultDeny) and model.status == "stopped"


def test_cancelled_handler_does_not_break_close():
    client = FakeClient([_init(GOOD_INIT)], hold=True)
    session, model, bridge, _ = _session(client)

    async def cancel_then_close():
        task = asyncio.ensure_future(bridge.can_use_tool("Bash", {}, None))
        await asyncio.sleep(0)
        task.cancel()
        await session.close()

    _held(session, client, cancel_then_close)
    assert client.calls.count("disconnect") == 1


def test_send_after_run_exited_raises_without_resuming():
    client = FakeClient([_done()])
    session, model, _, _ = _session(client)
    asyncio.run(session.run())
    model.mark_stopped()
    with pytest.raises(RuntimeError):
        asyncio.run(session.send("late"))
    assert model.status == "stopped"


def test_malformed_question_entries_do_not_raise():
    bridge = PromptBridge(lambda: None)
    qs = [{"options": [{"label": "A"}, {}]}]
    result = _drive(bridge, "AskUserQuestion", {"questions": qs}, lambda: bridge.answer_question("1"))
    assert result.updated_input["answers"] == {"question 1": "A"}


@pytest.mark.parametrize("question,key,expected", [
    ("not a dict", "question 1", "2"),
    ({"question": "Q?", "options": ["A", 3]}, "Q?", "3"),
    ({"question": "Q?", "options": "A"}, "Q?", "2"),
])
def test_malformed_question_is_answered_not_raised(question, key, expected):
    _, result = _ask([question], "2")
    assert result.updated_input["answers"] == {key: expected}


@pytest.mark.parametrize("questions", ["text", {"q": 1}])
def test_non_list_questions_are_denied(questions):
    bridge = PromptBridge(lambda: None)
    call = bridge.can_use_tool("AskUserQuestion", {"questions": questions}, None)
    result = asyncio.run(asyncio.wait_for(call, 1))
    assert isinstance(result, PermissionResultDeny)


@pytest.mark.parametrize("messages", [[_init(GOOD_INIT)], [_init(GOOD_INIT), _text("working")]])
def test_stream_ending_without_result_fails_the_run(messages):
    client = FakeClient(messages)
    session, model, _, updates = _session(client)
    asyncio.run(session.run())
    assert model.status == "error" and model.error == "claude exited unexpectedly"
    assert updates[-1] == "update" and client.calls[-1] == "disconnect"


def test_send_records_steering_message_in_feed():
    client = FakeClient([_init(GOOD_INIT), _done()], hold=True)
    session, model, _, _ = _session(client)

    async def send():
        await session.send("check the overlay")

    _held(session, client, send)
    assert [(e.agent, e.text) for e in model.events] == [("you", "check the overlay")]
