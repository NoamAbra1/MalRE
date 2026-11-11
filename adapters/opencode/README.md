# OpenCode adapter

Runs the same analysis as the Claude Code adapter (same MCP server, agents, commands,
methodology and guardrails) under [OpenCode](https://opencode.ai). It suits a local lab:
OpenCode talks to a local model directly, with no proxy in between.

Tested on 2026-11-11 with OpenCode **2.2.7** (Homebrew) and **1.19.5** (npm): the config
loads, the MCP server connects with all its tools, long tool calls are waited for, and the
payload-extraction approval prompt fires.

## 1. Activate (from the repo root)

```bash
cp adapters/opencode/opencode.json ./opencode.json
mkdir -p .opencode
cp -r adapters/opencode/agents .opencode/agents
cp -r adapters/opencode/commands .opencode/commands
```

`opencode.json` and `.opencode/` are not gitignored; add them to `.gitignore` if you don't
want your local activation committed. Fill in `config/runner.toml` first
([`docs/SETUP-HOST.md`](../../docs/SETUP-HOST.md) sections 1-2).

## 2. Use only your local model

Add your LLM server to the `opencode.json` you just copied, and allow no other provider, so
malware-derived text never leaves your LAN:

```json
"provider": {
  "local": {
    "npm": "@ai-sdk/openai-compatible",
    "name": "Local LLM",
    "options": { "baseURL": "http://<llm-server>:<port>/v1" },
    "models": { "<model-name>": { "name": "<model-name>" } }
  }
},
"model": "local/<model-name>",
"enabled_providers": ["local"]
```

- `<model-name>` is the name your server knows the model by.
- Default ports: Ollama `11434`, LM Studio `1234`, vLLM `8000`, llama.cpp server `8080`.
- The server must support tool calling. Some servers need a flag to enable it; check yours.
- `enabled_providers` blocks every cloud provider, including OpenCode's own free models.
  Verify with `opencode models`: it must list only `local/<model-name>`.

## 3. Run

```bash
opencode            # from the repo root
```

```
/triage  <sha256>
/analyze <sha256>
/report  <sha256>
```

Each command picks its own agent (`supervisor` or `triage-agent`). When the agent wants to
extract a payload (`extract_child`, `upx_unpack`), OpenCode asks for your approval. Run
analyses in the interactive UI: a non-interactive `opencode run` rejects every approval
prompt, so it cannot follow a payload chain.

## Good to know

- The MCP tools appear as `malware_analyzer_<tool>`, e.g. `malware_analyzer_triage`.
- Keep the `timeout` in `opencode.json` (4 hours). Without it, OpenCode 1.x stops every tool
  call after 60 seconds, and Ghidra, FLOSS and capa runs take longer than that.
- The live TUI in [`tui/`](../../tui/README.md) works with Claude Code only.

## Safety compared with Claude Code

The guardrail that matters most is the same in both: the MCP server's `validate` check
refuses any command that would run the sample or put it next to an execute or network verb.
On top of it, this adapter relies on permission rules:

- every analysis agent (`supervisor`, `triage-agent`, `indicator-agent`, `re-agent`) has
  shell, file edits and web fetch denied outright;
- `extract_child` and `upx_unpack` always ask first;
- for any other agent you use in this repo, the highest-risk shell commands (`powershell`,
  `cmd`, `rundll32`, `regsvr32`, `wscript`/`cscript`, `curl`/`wget`, `Invoke-WebRequest`,
  `Start-Process`/`Invoke-Item`, and any command ending in `.bin`) are denied and every other
  shell command asks.

What Claude Code adds and this adapter does not: a pre-tool hook (`block_dangerous.py`) that
inspects every shell command for a much broader set of execute and network verbs. OpenCode
plugins can block tool calls the same way, but none ships with this adapter.
