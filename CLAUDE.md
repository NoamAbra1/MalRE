# CLAUDE.md - MalRE (agentic static malware analyzer)

This project builds an agentic pipeline that analyzes **live malicious Windows executables**.
Read this fully before touching anything. The safety invariants below are not style
preferences - violating one can compromise the host or leak a sample.

---

## ⛔ Safety Invariants (NON-NEGOTIABLE)

These are enforced in code (`core/runner/validate.py`, `transport.py`), in the Claude Code
hook (`adapters/claude-code/hooks/hooks.json`), and in `config/settings.example.json`.
Three independent layers - never weaken one assuming another covers it. Deep rationale in
[`docs/SAFETY.md`](docs/SAFETY.md).

1. **Sample-as-data.** A sample is *input to an analysis tool*, never a program to run.
   Its path may appear only as a data argument - never as `argv[0]`, never adjacent to an
   execute verb (`start`, `Invoke-Item`, `&`, `./`, `cmd /c`, `powershell`, `wscript`,
   `rundll32`, `regsvr32`, …) or a network verb (`curl`, `wget`, `Invoke-WebRequest`,
   `bitsadmin`, `certutil -urlcache`).
2. **Host-clean.** Only text artifacts (`.txt .json .md .csv .c .yar .log`) cross
   VM→host, and only under `transport.MAX_ARTIFACT_BYTES`; `transport.pull_artifacts`
   rejects everything else and replaces an oversize file with a stub naming its size. No
   sample, dump, or archive ever lands on the host.
3. **Network isolation.** The VM has no internet. The host↔VM channel is SSH only. Tools
   run with no network. The host talks to the local LLM over LAN only.
4. **Samples never in git.** `.gitignore` blocks sample/archive extensions and
   `samples/`, `cases/`. If you ever `git add` a binary, stop and re-check.
5. **Defang.** Samples are stored on the VM as `<sha256>.bin`, read-only, referenced by
   hash - never with an executable extension.
6. **Snapshot discipline.** Revert the VM after each engagement (mandatory once dynamic
   analysis lands).

If a change would touch any guardrail, write the failing adversarial test first, then change
code, then prove the test passes. Never relax a guardrail to make a feature work.

---

## Architecture (one paragraph)

The agent CLI and the local-LLM client run on the **clean host**. All sample-touching work
runs on a **VMware VM** over an SSH control channel. A Python **tool-runner**
(`core/runner/`) is the *single* path that invokes any tool; it abstracts `transport`
(`local` | `ssh`) × `backend` (`native` | `docker`) so the same code drives native Windows
CLI tools today and Docker / a future `detonate` backend later. Brains (methodology prompts,
state schema, YARA, runner, MCP server) live in `core/` and are CLI-agnostic; each CLI gets a
thin adapter under `adapters/` (Claude Code first). Full design: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

```
core/        CLI-agnostic: methodology/, state/, yara/, runner/(+tools/, mcp_server.py)
adapters/    thin per-CLI plugins: claude-code/ (agents, commands, skills, hooks, .mcp.json)
tui/         live analyze TUI over the Claude Agent SDK
config/      runner.toml + settings.json (gitignored; *.example.* committed)
docs/        SAFETY.md, ARCHITECTURE.md, SETUP-VM.md (+ SETUP-VM-MAC.md), SETUP-HOST.md
tests/       pytest; BENIGN fixtures only
```

## Scope

**Static only** in v1 (the sample is never executed). The architecture is built so a
**dynamic / detonation** phase can be added later without rework (host-controller survives a
VM crash; `analysis_state.schema.json` reserves a `dynamic_analysis` block; `backends` has a
`detonate` stub). Do not add execution capability outside that planned path.

## The single execution path

Every tool call goes: `tools/<tool>.py` → `runner.run_tool` (which calls
`validate.assert_safe_command`, then `backends.apply_backend`) → `transport.run` →
`transport.pull_artifacts`. Nothing else shells out to a tool. The MCP server and the Claude Code agents call the wrappers, not
raw Bash. To **add a tool wrapper**, copy an existing `core/runner/tools/*.py`: build argv,
run via transport, write raw output to the case `tool-logs/`, parse into a state-schema
patch, return the patch. Add a test with a benign fixture and a mocked transport.

---

## Definition of Done (apply to every change)

A step is done only when **all** hold:
- **Behavior:** does exactly what the task says - no more (no scope creep), no less (no TODOs/placeholders).
- **Tests:** new/changed behavior has tests, including the **adversarial / negative** cases
  (for guardrails: every bypass attempt must be proven to fail). `uv run pytest` is green.
- **Safety:** no invariant above is weakened; guardrail code paths are exercised by a test.
- **Self-contained:** no sample/secret committed; `git status` clean of ignored artifacts.
- **Readable:** matches surrounding style; comments only where they carry non-obvious info
  (see comment rules below).

## Testing bar (strong tests, by design)

- **Test the boundary, not the happy path only.** For `validate.py` the *point* is rejection
  - table-driven cases covering exec verbs, network verbs, sample-in-argv[0], path tricks
  (`.\\`, `./`, quoting, env-var indirection), and case/whitespace variants. A guardrail test
  that only checks the allowed call passes is **insufficient**.
- **Deterministic & offline.** Tests mock `transport`; they never need a VM, never touch the
  network, and use only benign fixtures (a self-compiled `hello.exe`, a copied benign signed
  DLL). Never commit the fixtures if they match `.gitignore` - generate them in a fixture.
- **One assertion of intent per test;** use `pytest.mark.parametrize` over copy-paste.
- Run the relevant test file after writing and confirm it passes before claiming done.

## Conventions

- Python 3.11+, managed with **uv** (`uv sync --extra dev`, `uv run pytest`).
- Validate at boundaries; handle errors explicitly; no silent failures.
- Conventional commits (`feat:`, `fix:`, `chore:`, `docs:`, `test:`). Commit at the end of
  each phase. **Do not** add `Co-Authored-By` trailers.
- Comments: default none. Add one only for a hidden constraint, invariant, or deliberate
  shortcut with a named ceiling. Never restate what the code does.
