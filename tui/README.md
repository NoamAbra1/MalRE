# Analyze TUI

A terminal UI that runs `/analyze <sha256>` on the host and shows it live: which phase the
run is in, what the agent is doing right now, what it already finished, and the findings so
far. It also lists past cases and renders their reports.

It drives the same plugin, MCP server and permission lists as `claude --plugin-dir
./adapters/claude-code`, so a TUI run and a CLI run are the same analysis. It is built on the
Claude Agent SDK, so it works with the Claude Code adapter only, not OpenCode.

## Requirements

| Need | Why | Verify |
|---|---|---|
| Python 3.11+ and `uv` on PATH | the MCP server starts with bare `uv` | `uv --version` |
| The `tui` extra (`claude-agent-sdk`, `textual`) | the SDK session and the UI; the SDK ships its own Claude Code CLI | `uv run python -c "import claude_agent_sdk, textual"` |
| `config/runner.toml` | the MCP server reads it to reach the VM ([SETUP-HOST](../docs/SETUP-HOST.md) section 2) | `test -f config/runner.toml` |
| The local-LLM proxy variables | without them the run goes to cloud Claude ([SETUP-HOST](../docs/SETUP-HOST.md) section 3) | `echo $ANTHROPIC_BASE_URL` |
| A sample already placed on the VM | the TUI never uploads anything | [SETUP-VM](../docs/SETUP-VM.md) step 5, or [SETUP-VM-MAC](../docs/SETUP-VM-MAC.md) step 8 |
| A terminal at least 110 columns wide, with true color | narrower works, but the side panels shrink | - |
| Optional: the `zed` CLI | `o` on the case screen opens `REPORT.md` in Zed | `zed --version` |

## Install and run

```bash
uv sync --extra tui
uv run python -m tui
```

Run it from the repo root. If the plugin, the analyze command or the analyzer MCP server is
not loaded and connected (for example when `config/runner.toml` is missing), the run screen
says why and refuses to start.

## Home screen

Paste the sample's 64-character sha256 into **Analyze a sample** and press `Enter`. A
counter under the input shows how many of the 64 hex characters you have, and turns green
when the hash is valid.

**Cases** lists every case under `./cases/`, newest first, with the verdict in color (red
`MALICIOUS`, yellow `SUSPICIOUS`, green `BENIGN`). Select a row and press `Enter` to open it.

## Run screen

```
 case 014 · 3f2a9c1b7d4e ·  RUNNING  · step 4/7 · now: ghidra_decompile 0:42      elapsed 6:10
┌ Pipeline ──────┐┌ 0 all ● 1 triage ✓ 2 indicators ✓ 3 decompile ● ... ┐┌ Findings ────────┐
│ ✓ init    0:04 ││ ───── decompile ─────                                ││ Verdict          │
│ ✓ triage  1:12 ││ 12:03  ghidra_decompile  {"sha256": ...}             ││ Alerts           │
│ ✓ indic.  2:30 ││   → 412 functions                                    ││ Hypotheses       │
│ ● decomp. 0:42 ││ │ The loader decrypts a second stage...              ││ IOCs             │
│ ○ payloads     ││                                                      ││                  │
└────────────────┘└──────────────────────────────────────────────────────┘└──────────────────┘
 > type to steer the run
```

- **Top bar:** the case and sample, a status badge, the step out of seven, and what the agent
  is doing now (the open tool or subagent and how long it has been running, or `thinking`).
  Total elapsed time is on the right.
- **Pipeline (left):** one line per step (init, triage, indicators, decompile, payloads,
  verdict, report) with its status and time, plus any child payloads.
- **Feed (middle):** tab `0` shows everything, with a divider where each phase begins. Tabs
  `1`-`5` show one phase each.
- **Findings (right):** verdict, alerts, open hypotheses and IOCs. The border takes the
  verdict's color.

### Reading the feed

| Row | Meaning |
|---|---|
| `●` `✓` `✗` `○` | running, done, failed, not started (steps and tabs) |
| `│ text` | the agent's own narration |
| `12:03  tool_name  {args}` | a tool call; the time shows only when it changes |
| `  → summary` | a tool result |
| `  ✗ error` | a failed tool result |
| `you: text` | a message you sent |

In a phase tab, a tool call whose one-line form was cut short shows its full arguments
below it, and `ctrl+e` expands or collapses the results.

### Steering and prompts

Type in the input line and press `Enter` to send the agent a message mid-run; it shows in
the feed as `you: ...`. While the input is empty, a digit switches tabs, so a message cannot
start with a digit.

When the agent needs your permission (for example for `extract_child` or `upx_unpack`), a
yellow box opens above the input with the tool and its full input. Type `y` or `n` and press
`Enter`. Tabs still switch while it is open, so you can inspect the call first. When the agent
asks a question, the box shows numbered options: type the number (or your own answer) and
press `Enter`.

When the run ends, the badge reads `DONE`, `STOPPED` or `FAILED`, and the input line points
at `ctrl+r` (open the report) and `ctrl+b` (back to home). You can also keep typing to
continue the conversation.

## Case screen

The verdict summary (confidence, anchors and IOCs by kind) and the rendered `REPORT.md`.
Links in the report are never opened.

## Keys

| Key | Where | Action |
|---|---|---|
| `Enter` | home | start a run, or open the selected case |
| `0`-`5` | run | switch tab: all, triage, indicators, decompile, payloads, report (input empty, no question pending) |
| `pgup` / `pgdn`, `ctrl+home` / `ctrl+end` | run | scroll the feed |
| `ctrl+e` | run, phase tabs | expand or collapse tool results |
| `Esc` | run | stop the run while it is running |
| `ctrl+r` | run, after it ends | open the case screen for this run |
| `ctrl+b` | run, after it ends | back to home |
| `o` | case | open `REPORT.md` in Zed |
| `Esc` | case | back |
| `ctrl+q`, `ctrl+c` | anywhere | quit (stops an active run first) |

## Safety

- Every run loads the plugin and the deny, ask and allow lists from
  `config/settings.example.json`, so `extract_child` and `upx_unpack` always ask for your `y`.
- It passes `permission_mode="default"` and refuses a session that reports any other mode.
- It registers its own PreToolUse guard (`block_dangerous`) on Bash and PowerShell, on top of
  the plugin's hook. A crashing guard blocks the call.
- It writes nothing under `cases/` itself and never opens report links.
- Tool output, findings, the case list and reports have terminal control characters stripped
  and are never read as markup, so text from a sample cannot restyle the screen.
