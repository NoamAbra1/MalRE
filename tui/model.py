import json
import re
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import PureWindowsPath
from typing import Literal

from claude_agent_sdk import (
    AssistantMessage,
    ResultMessage,
    TextBlock,
    ToolResultBlock,
    ToolUseBlock,
    UserMessage,
)

PHASES = ("init", "triage", "indicators", "decompile", "payloads", "verdict", "report")
TABS = (
    ("all", None),
    ("triage", {"init", "triage"}),
    ("indicators", {"indicators"}),
    ("decompile", {"decompile"}),
    ("payloads", {"payloads"}),
    ("report", {"verdict", "report"}),
)
TOOL_PHASE = {
    "init_case": "init",
    "triage": "triage",
    "extract_strings": "indicators",
    "pe_info": "indicators",
    "capa_yara_scan": "indicators",
    "ghidra_decompile": "decompile",
    "dotnet_decompile": "decompile",
    "find_blob_candidates": "payloads",
    "decode_blob": "payloads",
    "extract_child": "payloads",
    "upx_unpack": "payloads",
    "yara_test": "verdict",
    "write_report": "report",
    "pull_report": "report",
}
PREVIEW_CHARS = 2000
LINE_CHARS = 120
SUMMARY_CHARS = 40
_AGENT_TOOLS = {"Agent", "Task"}
_STATE_TOOLS = {"update_state", "read_state"}
_IOC_KINDS = ("urls", "ips", "domains", "registry_paths")
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def short_tool_name(name: str) -> str:
    return name.rsplit("__", 1)[-1] if name.startswith("mcp__") else name


def clean(text: str) -> str:
    return _CONTROL.sub("", text)


def _one_line(text: str, limit: int = LINE_CHARS) -> str:
    return " ".join(text.split())[:limit]


def compact_args(args: dict) -> str:
    return " ".join(" ".join(f"{k}={str(v)[:12] if k == 'sha256' else v}"
                             for k, v in args.items()).split())


@dataclass
class FeedEvent:
    at: float
    phase: str
    case: str | None
    agent: str
    kind: Literal["text", "tool", "result"]
    text: str
    detail: str = ""
    tool_use_id: str | None = None
    is_error: bool = False


@dataclass
class StepState:
    status: Literal["pending", "running", "done", "failed"] = "pending"
    started: float | None = None
    ended: float | None = None
    summary: str = ""


@dataclass
class Findings:
    label: str
    confidence: str
    anchors: list[str]
    alerts: list[str]
    iocs: list[str]
    open_hypotheses: list[str]


def findings_of(state: dict) -> Findings:
    verdict = state.get("verdict") or {}
    strings = (state.get("indicators") or {}).get("extracted_strings") or {}
    iocs = [i for k in _IOC_KINDS for i in strings.get(k) or []]
    return Findings(
        label=clean(str(verdict.get("label", ""))),
        confidence=clean(str(verdict.get("confidence", ""))),
        anchors=_cleaned(verdict.get("anchors")),
        alerts=_cleaned(state.get("critical_alerts")),
        iocs=list(dict.fromkeys(_cleaned(iocs))),
        open_hypotheses=_cleaned(h.get("title", "") for h in state.get("hypotheses") or []
                                 if h.get("status") == "open"),
    )


def _cleaned(items) -> list[str]:
    return [clean(str(i)) for i in items or []]


def _count(items) -> int:
    return len(items) if isinstance(items, list) else 0


def _result_summary(tool: str, data) -> str:
    if isinstance(data, list):
        return f"{len(data)} items"
    if not isinstance(data, dict) or not data:
        return ""
    if data.get("error"):
        return f"error: {data['error']}"
    if data.get("not_applicable"):
        return "not applicable"
    inner = data.get("data") if isinstance(data.get("data"), dict) else {}
    child = data.get("child") if isinstance(data.get("child"), dict) else {}
    ind = data.get("indicators") if isinstance(data.get("indicators"), dict) else {}
    warned = f", {_count(data.get('warnings'))} warnings" if data.get("warnings") else ""
    if tool == "init_case" and data.get("case_root"):
        return PureWindowsPath(str(data["case_root"])).name
    if tool == "triage" and isinstance(data.get("triage_results"), dict):
        t = data["triage_results"]
        return (f"{t.get('routing') or '?'} · {t.get('compiler') or 'unknown compiler'} · "
                f"{'packed' if t.get('is_packed') else 'not packed'}")
    if tool == "extract_strings" and isinstance(ind.get("extracted_strings"), dict):
        strings = ind["extracted_strings"]
        return f"{len({i for k in _IOC_KINDS for i in strings.get(k) or []})} IOCs"
    if tool == "pe_info" and ind:
        return (f"{_count(ind.get('suspicious_apis'))} suspicious APIs, "
                f"{_count(ind.get('anomalous_sections'))} odd sections")
    if tool == "capa_yara_scan" and ind:
        return (f"{_count(ind.get('capa_capabilities'))} capabilities, "
                f"{_count(ind.get('yara_matches'))} yara matches")
    if tool == "ghidra_decompile" and isinstance(data.get("code_analysis"), dict):
        failed = "" if data.get("export_ok", True) else ", export failed"
        return f"{_count(data['code_analysis'].get('key_functions'))} key functions{failed}"
    if tool == "decode_blob" and inner:
        if "results" in inner:
            return f"{_count(inner['results'])} ranges decoded"
        entropy = inner.get("entropy")
        entropy = f", entropy {entropy:.2f}" if isinstance(entropy, (int, float)) else ""
        return f"{inner.get('length', '?')} bytes{entropy}{', MZ' if inner.get('starts_with_mz') else ''}"
    if tool == "find_blob_candidates" and inner:
        return f"{_count(inner.get('candidates'))} candidates{warned}"
    if tool == "yara_test" and inner:
        return ("matched" if inner.get("matched") else "no match") + warned
    if tool in ("extract_child", "upx_unpack") and child:
        return f"child {child.get('case', '?')} {child.get('format', '?')} {child.get('size', '?')} bytes"
    if tool == "write_report" and data.get("report_path"):
        return f"report written{warned}"
    if tool == "pull_report" and "pulled" in data:
        return f"pulled {_count(data['pulled'])} files{warned}"
    return "keys: " + ", ".join(map(str, data))


def _state_line(tool: str, text: str) -> str | None:
    try:
        f = findings_of(json.loads(text))
    except (ValueError, AttributeError, TypeError):
        return None
    verb = "saved" if tool == "update_state" else "read"
    return (f"→ state {verb}: {len(f.alerts)} alerts, {len(f.iocs)} IOCs, "
            f"{len(f.open_hypotheses)} open hypotheses")


@dataclass
class _Call:
    name: str
    phase: str
    case: str | None
    sample: str | None


class RunModel:
    def __init__(self, sha256: str, clock: Callable[[], float] = time.monotonic):
        self.sha256 = sha256.lower()
        self._clock = clock
        self.case_name: str | None = None
        self.status: Literal["starting", "running", "waiting", "idle", "stopped", "error"] = "starting"
        self.error = ""
        self.steps = {p: StepState() for p in PHASES}
        self.children: dict[str, str] = {}
        self.events: list[FeedEvent] = []
        self.state: dict = {}
        self.open_agents: set[str] = set()
        self._agent_types: dict[str, str] = {}
        self._calls: dict[str, _Call] = {}
        self._phase: str | None = None
        self._report_written = False

    def feed(self, msg) -> None:
        if isinstance(msg, ResultMessage):
            self._on_result_message(msg)
        elif isinstance(msg, (AssistantMessage, UserMessage)) and isinstance(msg.content, list):
            if self.status in ("starting", "idle", "waiting"):
                self.status = "running"
            for block in msg.content:
                if isinstance(block, TextBlock):
                    self._add(self._phase or "init", None, self._agent(msg), "text",
                              _one_line(block.text), block.text)
                elif isinstance(block, ToolUseBlock):
                    self._on_tool_use(block, self._agent(msg))
                elif isinstance(block, ToolResultBlock):
                    self._on_tool_result(block, self._agent(msg))

    @property
    def active_tool(self) -> str:
        if not self._calls:
            return ""
        uid, call = next(reversed(self._calls.items()))
        return f"{self._agent_types.get(uid, 'unknown')} agent" if call.name in _AGENT_TOOLS else call.name

    def events_for(self, tab: str) -> list[FeedEvent]:
        phases = dict(TABS)[tab]
        return list(self.events) if phases is None else [e for e in self.events if e.phase in phases]

    def findings(self) -> Findings:
        return findings_of(self.state)

    def fail(self, error: str) -> None:
        self.status = "error"
        self.error = clean(error)
        for step in self.steps.values():
            if step.status == "running":
                step.status, step.ended = "failed", self._clock()

    def mark_stopped(self) -> None:
        self.status = "stopped"

    def resume(self) -> None:
        if self.status in ("stopped", "error"):
            self.error = ""
            self.open_agents.clear()
            self._calls.clear()
            step = self.steps.get(self._phase or "")
            if step and step.status == "failed":
                step.status, step.ended = "running", None
        if self.status != "waiting":
            self.status = "running"

    def steer(self, text: str) -> None:
        self.resume()
        self._add(self._phase or "init", None, "you", "text", _one_line(text), text)

    def mark_waiting(self, waiting: bool) -> None:
        self.status = "waiting" if waiting else "running"

    def _agent(self, msg) -> str:
        parent = msg.parent_tool_use_id
        return "main" if parent is None else self._agent_types.get(parent, "unknown")

    def _add(self, phase, case, agent, kind, text, detail="", tool_use_id=None, is_error=False):
        self.events.append(FeedEvent(self._clock(), phase, case, clean(agent), kind, clean(text),
                                     clean(detail), tool_use_id, is_error))

    def _enter(self, sample: str, phase: str | None) -> str:
        current = self._phase if sample == self.sha256 else self.children.get(sample)
        # 20-indicators.md decodes resource entries before decompile; that is not the payloads step
        if phase == "payloads" and PHASES.index(current or "init") < PHASES.index("decompile"):
            phase = None
        if sample != self.sha256:
            if current is None or (phase and PHASES.index(phase) > PHASES.index(current)):
                current = phase or current or "init"
            self.children[sample] = current
            return current
        if phase and (self._phase is None or PHASES.index(phase) > PHASES.index(self._phase)):
            now = self._clock()
            for p in PHASES[: PHASES.index(phase)]:
                if self.steps[p].status in ("pending", "running"):
                    self.steps[p].status, self.steps[p].ended = "done", now
            self.steps[phase] = StepState("running", now)
            self._phase = phase
        return self._phase or "init"

    def _on_tool_use(self, block: ToolUseBlock, agent: str) -> None:
        name = clean(short_tool_name(block.name))
        args = block.input if isinstance(block.input, dict) else {}
        if block.name in _AGENT_TOOLS:
            self._agent_types[block.id] = str(args.get("subagent_type", "unknown"))
            self.open_agents.add(block.id)
        sample = clean(str(args.get("sha256") or self.sha256)).lower()
        phase = self._enter(sample, TOOL_PHASE.get(name))
        case = None if sample == self.sha256 else sample[:12]
        self._calls[block.id] = _Call(name, phase, case, sample)
        self._add(phase, case, agent, "tool", _one_line(f"{name} {compact_args(args)}"),
                  json.dumps(args, indent=2, default=str)[:PREVIEW_CHARS], block.id)

    def _on_tool_result(self, block: ToolResultBlock, agent: str) -> None:
        call = self._calls.pop(block.tool_use_id, None) or _Call("", self._phase or "init", None, None)
        self.open_agents.discard(block.tool_use_id)
        content = block.content
        if isinstance(content, list):
            content = "\n".join(str(c.get("text", "")) for c in content if isinstance(c, dict))
        text = content or ""
        failed = bool(block.is_error)
        try:
            parsed = json.loads(text)
        except ValueError:
            parsed = None
        summary = "" if failed else clean(_result_summary(call.name, parsed))
        line = _state_line(call.name, text) if call.name in _STATE_TOOLS and not failed else None
        line = line or _one_line("→ " + (summary or text))
        self._add(call.phase, call.case, agent, "result", line, text[:PREVIEW_CHARS],
                  block.tool_use_id, failed)
        if call.case is not None or failed:
            return
        if call.name in TOOL_PHASE and text.strip():
            self.steps[call.phase].summary = _one_line(summary or clean(text), SUMMARY_CHARS)
        if call.name == "write_report":
            self._report_written = True
        elif not isinstance(parsed, dict):
            return
        elif call.name == "init_case" and parsed.get("case_root"):
            self.case_name = summary
        elif call.name in _STATE_TOOLS:
            self.state = parsed

    def _on_result_message(self, msg: ResultMessage) -> None:
        if (msg.terminal_reason or "").startswith("aborted"):
            self.mark_stopped()
        elif msg.is_error:
            self.fail(" | ".join([msg.result or "", *(msg.errors or [])]).strip(" |") or msg.subtype)
        elif not self.open_agents and self.status not in ("stopped", "error"):
            self.status = "idle"
        if not msg.is_error and self._report_written:
            now = self._clock()
            for p, step in self.steps.items():
                if step.status == "running" or (p == "report" and step.status == "pending"):
                    step.status, step.ended = "done", now
