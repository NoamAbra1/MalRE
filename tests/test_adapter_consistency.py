"""Cross-adapter consistency: every MCP tool an adapter references must exist.

A typo in an agent's tool list silently disables that tool, so this guards both
the Claude Code and OpenCode adapters against drift from the MCP server's actual
registered tool names.
"""

import asyncio
import json
import re
from pathlib import Path

import pytest

from core.runner import mcp_server

from conftest import make_cfg

ROOT = Path(__file__).resolve().parents[1]
CC = ROOT / "adapters" / "claude-code"
OC = ROOT / "adapters" / "opencode"


def _registered_tools():
    class _T:
        def run(self, *a, **k):
            pass

        def exists(self, *a, **k):
            return False

        def makedirs(self, *a, **k):
            pass

    from core.runner.casedir import CaseManager

    server = mcp_server.create_server(make_cfg(), _T(), CaseManager(_T(), "C:/cases"))
    return {t.name for t in asyncio.run(server.list_tools())}


REGISTERED = _registered_tools()


def test_server_exposes_the_documented_tools():
    assert {
        "init_case", "triage", "extract_strings", "pe_info", "capa_yara_scan",
        "ghidra_decompile", "dotnet_decompile", "rank_signals_tool",
        "ghidra_function", "ghidra_xrefs", "ghidra_slice", "ghidra_disasm", "decode_blob",
        "find_blob_candidates", "extract_child", "upx_unpack", "yara_test", "read_artifact", "grep_artifacts",
        "read_state", "update_state", "write_report", "pull_report",
    } == REGISTERED


def test_claude_code_tool_references_are_valid():
    # Claude Code namespaces a plugin's MCP servers as plugin_<plugin>_<server>;
    # an agent allowlist entry with the bare server prefix matches nothing and
    # silently leaves the agent with no MCP tools.
    plugin = json.loads((CC / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))["name"]
    servers = json.loads((CC / ".mcp.json").read_text(encoding="utf-8"))["mcpServers"]
    prefixes = tuple(f"mcp__plugin_{plugin}_{server}__" for server in servers)

    pattern = re.compile(r"mcp__[A-Za-z0-9_-]+__[a-z0-9_*]+")
    sources = list(CC.rglob("*.md")) + [ROOT / "config" / "settings.example.json"]
    referenced = set()
    for src in sources:
        referenced |= set(pattern.findall(src.read_text(encoding="utf-8")))

    assert referenced, "expected the Claude Code adapter to reference MCP tools"
    stale = {r for r in referenced if not r.startswith(prefixes)}
    assert not stale, f"tool ids must start with one of {prefixes}: {sorted(stale)}"
    suffixes = {r.rsplit("__", 1)[1] for r in referenced} - {"*"}
    assert suffixes <= REGISTERED, f"unknown tools referenced: {sorted(suffixes - REGISTERED)}"


def test_the_tui_names_the_plugin_and_server_the_adapter_ships():
    from tui import session
    plugin = json.loads((CC / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))["name"]
    (server,) = json.loads((CC / ".mcp.json").read_text(encoding="utf-8"))["mcpServers"]
    assert (session.PLUGIN_NAME, session.MCP_SERVER) == (plugin, f"plugin:{plugin}:{server}")


def test_opencode_tool_references_are_valid():
    # Match only fully-qualified references (skip the `_pe_info` prose shorthand).
    pattern = re.compile(r"malre_([a-z][a-z0-9_]+)")
    referenced = set()
    for md in OC.rglob("*.md"):
        referenced |= set(pattern.findall(md.read_text(encoding="utf-8")))
    assert referenced, "expected the OpenCode adapter to reference MCP tools"
    assert referenced <= REGISTERED, f"unknown tools referenced: {referenced - REGISTERED}"


def _agent_frontmatter_tools(md: Path) -> set[str]:
    front = md.read_text(encoding="utf-8").split("---", 2)[1]
    line = next((l for l in front.splitlines() if l.startswith("tools:")), "")
    return {m.rsplit("__", 1)[1] for m in re.findall(r"mcp__[A-Za-z0-9_-]+__[a-z0-9_]+", line)}


def _agent_body_tools(md: Path) -> set[str]:
    body = md.read_text(encoding="utf-8").split("---", 2)[2]
    return set(re.findall(r"`([a-z][a-z0-9_]*)`", body)) & REGISTERED


def test_the_supervisor_can_decode_an_embedded_payload():
    # Case 002 shipped a report claiming no tool could decode the sample's .data
    # payload. decode_blob existed, but was missing from the supervisor's
    # allowlist, so the agent driving /analyze could not call it and concluded
    # the capability did not exist.
    assert "decode_blob" in _agent_frontmatter_tools(CC / "agents" / "supervisor.md")


@pytest.mark.parametrize(
    "md",
    sorted(p for p in (CC / "agents").glob("*.md") if p.name != "supervisor.md"),
    ids=lambda p: p.name,
)
def test_the_supervisor_holds_every_specialist_tool(md):
    # Case 014: /analyze runs the supervisor as a subagent, which cannot spawn
    # the re-agent, so a tool only a specialist holds is one /analyze never calls.
    # The supervisor read 3 of 69 decompiled functions without ghidra_xrefs.
    missing = _agent_frontmatter_tools(md) - _agent_frontmatter_tools(CC / "agents" / "supervisor.md")
    assert not missing, f"supervisor cannot call {sorted(missing)} that {md.name} holds"


@pytest.mark.parametrize(
    "md", sorted((CC / "agents").glob("*.md")), ids=lambda p: p.name
)
def test_an_agent_holds_every_tool_its_own_prompt_names(md):
    missing = _agent_body_tools(md) - _agent_frontmatter_tools(md)
    assert not missing, f"{md.name} is told to use {sorted(missing)} but cannot call them"


def test_opencode_config_is_valid_and_names_the_server():
    cfg = json.loads((OC / "opencode.json").read_text(encoding="utf-8"))
    assert "malre" in cfg["mcp"]
    server = cfg["mcp"]["malre"]
    assert server["type"] == "local"
    assert isinstance(server["command"], list)  # OpenCode requires an array
    assert server["command"][0] == "uv"


def test_opencode_waits_for_a_long_tool_call():
    # OpenCode 1.x cuts an MCP call off at 60 s unless "timeout" is set; Ghidra runs take minutes.
    server = json.loads((OC / "opencode.json").read_text(encoding="utf-8"))["mcp"]["malre"]
    assert server.get("timeout", 0) >= 3_600_000


@pytest.mark.parametrize(
    "md",
    sorted((OC / "agents").glob("*.md")) + sorted((OC / "commands").glob("*.md")),
    ids=lambda p: p.name,
)
def test_opencode_markdown_has_frontmatter(md):
    text = md.read_text(encoding="utf-8")
    assert text.startswith("---"), md
    assert "description:" in text.split("---", 2)[1], md


METHODOLOGY = ROOT / "core" / "methodology"
CODE_READING_PROMPTS = [CC / "agents" / "supervisor.md", CC / "agents" / "re-agent.md",
                        OC / "agents" / "supervisor.md", OC / "agents" / "re-agent.md"]


def test_code_analysis_methodology_has_the_follow_the_decode_sections():
    text = (METHODOLOGY / "30-code-analysis.md").read_text()
    assert "### After a decode: follow the output" in text
    assert "### Code outside functions" in text


@pytest.mark.parametrize("md", CODE_READING_PROMPTS, ids=lambda p: f"{p.parent.parent.name}/{p.name}")
def test_every_code_reading_prompt_points_at_follow_the_decode(md):
    # /analyze runs the supervisor, which cannot delegate, so a rule only the
    # re-agent's prompt points at is one the first run never follows.
    text = md.read_text()
    assert "After a decode: follow the output" in text
    assert "holes.json" in text


# Case 005 is the acceptance sample for this methodology; its answers in a prompt
# would turn the first-run test into recall.
CASE_005_ANSWERS = ["93a2c9ec", "93 a2 c9 ec", "ecc9a293", "fcc2e188", "100b431b",
                    "fecc6610", "8954d955", "140033550", "140036020", "140005d30",
                    "14000696a", "140006799", "1400065a0", "popeak", "netulse", "echjho",
                    "mevblocker", "999941b7"]
# Everything an analysis agent can read or grep: prompts, methodology, skills, the MCP
# docstrings and the code it may open. docs/ (plans, specs) and tests/ are design
# records and carry answers by necessity; acceptance runs check they were not read.
_AGENT_READABLE = sorted(
    {*METHODOLOGY.glob("*.md"), *ROOT.glob("adapters/**/*.md"),
     *ROOT.glob("core/**/*.py"), *ROOT.glob("core/**/*.java")})


@pytest.mark.parametrize("path", _AGENT_READABLE, ids=lambda p: str(p.relative_to(ROOT)))
def test_methodology_does_not_carry_case_005_answers(path):
    text = path.read_text(encoding="utf-8").lower()
    leaked = [a for a in CASE_005_ANSWERS if a in text]
    assert not leaked, f"{path.name} carries case 005 answers {leaked}"


def test_code_outside_functions_reads_every_table_format_and_whole_regions():
    text = (METHODOLOGY / "30-code-analysis.md").read_text(encoding="utf-8")
    assert "image base" in text and "relative to the table" in text  # RVA and clang offset tables
    assert "ghidra_disasm(sha256, va=<start>" in text                # regions are disassembled, not hexdumped
    assert "step `va` through a longer region" in text               # one window is capped
    assert "repeat from 2" in text                                   # the next hop


def test_follow_the_decode_handles_a_per_entry_key_and_states_key_provenance():
    text = (METHODOLOGY / "30-code-analysis.md").read_text(encoding="utf-8")
    assert "one range per entry" in text
    assert "garbles the rest" not in text   # false for a repeating XOR from known plaintext


def test_verdict_rule_counts_covert_parent_delivery_as_exactly_one_anchor():
    # Cases 011/012, one build, reached SUSPICIOUS and MALICIOUS on the same evidence.
    text = (METHODOLOGY / "99-report-template.md").read_text(encoding="utf-8")
    assert "**A child layer** gets one anchor from its delivery" in text
    assert "one anchor from its own code" in text


def test_supervisor_diffs_sibling_builds_and_carries_layer_status():
    text = (METHODOLOGY / "00-supervisor.md").read_text(encoding="utf-8")
    assert "share an imphash or a PDB path" in text
    assert "confirmed or inferred" in text
