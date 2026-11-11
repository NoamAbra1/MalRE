# OpenCode adapter

Thin OpenCode adapter over the shared `core/` (same MCP server, methodology, and
guardrails as the Claude Code adapter). OpenCode natively supports local models,
so it's a good fit for driving your local LLM directly.

## Activate (run OpenCode from the repo root)

OpenCode discovers `opencode.json` and `.opencode/` from the project root. Wire
this adapter in from the repo root:

```bash
# from the repo root
cp adapters/opencode/opencode.json ./opencode.json
mkdir -p .opencode
cp -r adapters/opencode/agents .opencode/agents
cp -r adapters/opencode/commands .opencode/commands
```

(or symlink them if you prefer to track edits in one place). `opencode.json` and
`.opencode/` are not gitignored; add them to `.gitignore` if you don't want your local
activation committed.

## Configure
- Set your local model as the OpenCode default (provider config) so malware-derived
  text stays on your LAN - see `docs/SETUP-HOST.md`.
- The MCP server starts via `uv run python -m core.runner.mcp_server` with
  `MALWARE_ANALYZER_CONFIG=config/runner.toml`; run OpenCode from the repo root so
  these relative paths resolve. Fill in `config/runner.toml` per `docs/SETUP-VM.md`.

## Use
```
/triage  <sha256>
/analyze <sha256>
/report  <sha256>
```

The MCP tools are exposed as `malware_analyzer_<tool>` (e.g.
`malware_analyzer_triage`). Safety here is not identical to the Claude Code path.
The Claude Code adapter enforces a PreToolUse hook (`block_dangerous.py`) that
auto-denies a broad set of execute/network verbs on every Bash call. OpenCode has
no equivalent hook, so it relies on layered, narrower controls: the MCP server's
`validate` guardrail, a per-agent `bash: deny` (each agent has no Bash access at
all), and an `opencode.json` bash deny-list that blocks the highest-risk commands
(`powershell`, `cmd`, `rundll32`, `regsvr32`, `wscript`/`cscript`, `curl`/`wget`,
`Invoke-WebRequest`, `Start-Process`/`Invoke-Item`) plus the no-execute rules in
the agent prompts. Commands the deny-list doesn't name (e.g. `mshta`,
`certutil -urlcache`, `iex`/`iwr` aliases, or invoking a `.exe`/`.scr`/`.dll`
directly) fall through to the `"*": "ask"` catch-all and require manual
confirmation rather than being auto-denied.
