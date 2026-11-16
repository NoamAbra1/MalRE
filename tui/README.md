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
 case 014 · 3f2a9c1b7d4e ·  RUNNING  · step 4/7 · now: ghidra_decompile 0:42       elapsed 6:10
┌ Activity ─────────────────────────────────────────────────────────────┐┌ Findings ────────┐
│ 0 all ● 1 init ✓ 2 triage ✓ 3 indicators ✓ ✗1 4 decompile ● 5 ...    ││ Verdict: pending │
│ ── ✓ indicators 2:30 · 2 yara matches ✗1 ─────────────────────────   ▐││ Alerts (2)       │
│ ╭ [7] capa_yara_scan sha256=3f2a9c1b7d4e ───────────────────────────╮ ││ Hypotheses       │
│ │ capa: timed out after 60s                                         │ ││ IOCs (3)         │
│ ╰────────────────────────────────────────────────── 0:25 · 60.0s ✗ ─╯ ││                  │
│ ▎ capa timed out; the YARA hits are enough to move on.                ▐││                  │
│ ── ● decompile 0:42 ──────────────────────────────────────────────    ││                  │
│ ╭ [*] decompiler ghidra_decompile fn=FUN_140039a70 ─────────────────╮▐││                  │
│ │ ⠋ running 0:42                                                    │ ││                  │
└────────────────────────────────────────────────────────────── 9 calls ┘└──────────────────┘
 › type to steer the run
```

- **Top bar:** the case and sample, a status badge, the step out of seven, and what the agent
  is doing now (the open tool or subagent and how long it has been running, or `thinking`).
  Total elapsed time is on the right.
- **Phase strip (top of Activity):** `all` plus the seven phases (init, triage, indicators,
  decompile, payloads, verdict, report), each with its status and a red `✗N` when calls in it
  failed. Click a phase, press its number `0`-`7`, or step with `[` and `]` to show only that
  phase.
- **Feed:** one cell per tool call, from the call to its result (see below), the agent's notes
  between them, and a divider where each phase begins with its status, time and summary. The
  Activity border counts the calls in view.
- **Rail (right edge of the feed):** a map of the whole feed: red marks failed calls, yellow
  your messages, blue the running call, white the selected cell. Click a mark to jump to it.
- **Findings (right):** verdict, alerts, open hypotheses, IOCs and child samples. The border
  takes the verdict's color.

### Reading the feed

| Element | Meaning |
|---|---|
| `[7] tool_name args` (cell title) | call number in this run, the tool and its arguments; `[*]` while it runs |
| `0:25 · 60.0s ✓` (cell bottom border, right) | when it started, how long it took, and whether it succeeded (`✗` failed, `●` running) |
| cell body | the first 4 lines of the result, then `▸ N more lines` |
| red border | a failed call; dashed blue border: still running |
| `▎ text` | the agent's own notes (a subagent's name comes first) |
| `you › text` | a message you sent |

One cell is selected (highlighted border). Move it with `↑` / `↓` or by clicking a cell.
Press `Enter` on an empty input, or click the cell's title, to expand it to the full result
(and the full arguments when they were cut short). `ctrl+e` expands or collapses every cell,
`ctrl+n` jumps to the next failed call, and `ctrl+y` copies the selected cell's output. The
feed follows new activity while the last cell is selected.

### Steering and prompts

Type in the input line and press `Enter` to send the agent a message mid-run; it shows in
the feed as `you › ...`. While the input is empty, a digit, `[` or `]` switches the phase
filter, so a message cannot start with one of them.

When the agent needs your permission (for example for `extract_child` or `upx_unpack`), a
yellow box opens above the input with the tool and its input. A long input shows its start
and its end, with the number of hidden characters in the middle and on the box's bottom edge;
type `v` and press `Enter` to read all of it in a scrollable view, and `Esc` to come back to
the still-open prompt. Type `y` or `n` and press `Enter`. The phase filter and cell keys still work while it is open, so you can inspect the call first. When the agent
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
| `0`-`7`, `[` / `]` | run | filter the feed: all, or one phase (input empty, no question pending) |
| `↑` / `↓` | run | select the previous / next cell |
| `Enter` on an empty input | run | expand or collapse the selected cell |
| `ctrl+e` | run | expand or collapse every cell |
| `ctrl+n` | run | select the next failed call (wraps) |
| `ctrl+y` | run | copy the selected cell's output |
| `pgup` / `pgdn`, `ctrl+home` / `ctrl+end` | run | scroll the feed |
| mouse | run | click a phase to filter, a cell to select it, its title to expand it, a rail mark to jump |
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
