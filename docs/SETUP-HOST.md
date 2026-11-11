# Host Setup (the clean control machine)

The host runs the agent CLI and talks to your local LLM over the LAN. It never
holds or runs a sample.

> Full dependency + verification checklist: [`PREFLIGHT.md`](PREFLIGHT.md). Run it before the
> first `/triage` on a new machine.

## 1. Install the project
```bash
uv sync                   # the plugin and MCP server need only the base install
```

**`uv` must be on `PATH`**, not merely importable: `adapters/claude-code/.mcp.json` starts the MCP
server with bare `uv`. If only `python -m uv` works, the server never launches and the agent runs
with no tools. Verify with `uv --version`.

## 2. Configure the runner
```bash
cp config/runner.example.toml config/runner.toml
```
Edit `config/runner.toml`: set `[transport]` to your VM's IP / `analyst` user /
private key; keep `kind = "ssh"`. Set `[paths.tools]` to the tool paths on the VM
(see SETUP-VM.md, or SETUP-VM-MAC.md on a Mac), and `vm_helpers_dir` / `vm_yara_rules` to where you deployed
the helpers and rules. `config/runner.toml` is gitignored.

The transport uses paramiko with `RejectPolicy()`, so **the VM's host key must be in
`~/.ssh/known_hosts` for the same IP written here** - otherwise every tool call fails, even though
plain `ssh` works. Verify: `grep <VM-IP> ~/.ssh/known_hosts` prints a line. On DHCP, a changed VM
address must be updated in both places.

## 3. Point the agent at your LOCAL LLM (keeps malware data off the cloud)

This section is for Claude Code. Using OpenCode instead? It talks to a local model directly,
with no proxy: follow [`adapters/opencode/README.md`](../adapters/opencode/README.md) and skip
sections 3 and 4.

Malware-derived text (strings, decompiled code) must not go to a cloud provider.
Run a local proxy that exposes an Anthropic-compatible endpoint backed by your
LLM server, then point Claude Code at it:

```bash
# example with LiteLLM (or use claude-code-router); bind it on the host
litellm --model <your-local-model> --host 127.0.0.1 --port 4000
export ANTHROPIC_BASE_URL="http://127.0.0.1:4000"
export ANTHROPIC_API_KEY="local"   # any non-empty value; proxy ignores it
```
The proxy reaches the LLM server over your LAN. The malware VM is never in this
path.

> **Known risk:** the local model must be strong at tool-use and instruction-
> following to drive the MCP pipeline. If it underperforms, that's the trigger to
> swap the model - not to change the architecture. (Cloud Claude is a one-env-var
> swap, but it defeats the privacy goal; only do that for benign test samples.)

## 4. Load the plugin and run
```bash
claude --plugin-dir ./adapters/claude-code
```
Then, with a sample already placed on the VM (SETUP-VM.md step 5 / SETUP-VM-MAC.md step 8):
```
/triage  <sha256>
/analyze <sha256>
/report  <sha256>
```

Optionally copy the deny, ask and allow lists from `config/settings.example.json` into
`.claude/settings.json` for an extra coarse backstop. The `ask` list is mandatory whenever
you copy the `mcp__...__*` wildcard allow: it is the only thing that makes `extract_child`
and `upx_unpack` require your approval, and without it the wildcard auto-approves them.

## 5. What stays on the host
Only the text artifacts pulled by `pull_report` land under `./cases/` (gitignored)
- never a sample. If you ever see a `.exe`/`.bin` on the host, something is wrong;
stop and investigate.

## 6. The live TUI (optional)

```bash
uv sync --extra tui     # claude-agent-sdk (ships its own Claude Code CLI) + textual
uv run python -m tui
```

Run it from the repo root. It needs everything `claude` needs: `uv` on PATH (section 1),
`config/runner.toml` (section 2) and the local-LLM proxy variables from section 3. The TUI
drives the Claude Agent SDK, so without `ANTHROPIC_BASE_URL` and `ANTHROPIC_API_KEY` exported
it would talk to cloud Claude, which section 3 forbids for real samples. Use a terminal at
least 110 columns wide with true color. The `zed` CLI is optional: the case screen uses it to
open `REPORT.md`.

How to use it (screens, the feed, prompts, keys and its safety rules):
[`tui/README.md`](../tui/README.md).
