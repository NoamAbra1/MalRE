# SAFETY.md - Threat model & guardrails

This is the single source of truth for *why* the guardrails exist and *how* they are
enforced. `CLAUDE.md` summarizes the rules; this file justifies them. If you change a
guardrail, update this file in the same commit.

## What we are defending against

We analyze live malicious Windows executables. Even in **static-only** analysis (the sample
is never executed), real dangers exist:

| Threat | Vector | Primary mitigation |
| --- | --- | --- |
| Accidental execution | Agent or analyst runs the sample as a program | **Sample-as-data** invariant (3 layers) + defanging |
| Host contamination | A sample/dump/archive copied to the host | **Host-clean** invariant: text-only artifact pull-back |
| Exfiltration / callback | Sample or tool reaches the network | **Network isolation**: VM no-internet, tools no-network |
| Tool parser exploits | Malformed PE crashes/exploits Ghidra/YARA/pefile | Tools run on the disposable VM, never the host; revert snapshot |
| Prompt injection | Malicious strings in the sample steer the agent into running it | Guardrails are in code, not just the prompt - the agent *cannot* issue an exec even if convinced |
| Leak via git | A sample committed and pushed | `.gitignore` blocks sample/archive extensions and `samples/`,`cases/` |
| Archive bomb | Nested archive exhausts disk on extraction | Never auto-extract unknown archives; list-only first (future tooling) |

## The four invariants, and where each is enforced

Guardrails are **defense in depth**: each is enforced independently so removing or bypassing
one does not open a hole.

### 1. Sample-as-data
A sample is input to an analysis tool, never `argv[0]`, never next to an execute/network verb.
- **Code:** `core/runner/validate.assert_safe_command()` - called by `runner.run_tool`, the
  single guarded entry point every tool wrapper *and* the MCP server funnel through, so the
  command is checked even on a CLI with no hooks. The MCP layer adds its own independent
  input boundary on top: `_require_sha256` in `mcp_server.py` validates the `sha256` argument
  before it is ever used to build a path.
- **Hook:** `adapters/claude-code/hooks/hooks.json` PreToolUse on `Bash` and `PowerShell`
  denies matching commands (covers any stray shell command the agent attempts outside the
  runner). It fails closed: an input it cannot read, or a non-string command, is denied,
  because Claude Code runs the command anyway when a hook crashes. `ssh`/`scp`/`sftp` are
  deliberately not blocked, since helper deploys use them; the hook is a backstop, not the
  boundary.
- **Settings:** `config/settings.example.json` `permissions.deny` as a coarse backstop, with
  a `PowerShell(...)` twin for every `Bash(...)` rule.
- **Ghidra queries carry no sample path.** `ghidra_function`/`ghidra_xrefs`/`ghidra_slice`/`ghidra_disasm`
  reopen the retained project with `-process <name> -noanalysis` instead of `-import
  <path>`; Ghidra addresses the program by the name it was imported under, not by a path,
  so the argv has no sample-path token to check. `assert_safe_command` applies the same
  defang check to that name instead: it must be a bare `<sha256>.bin` basename (no
  directory component, no traversal, matching the case's own sample hash), and the
  `-process` escape is restricted to the `ghidra` tool with `analyzeHeadless` as `argv[0]`,
  so no other wrapper may omit the sample path this way. See `tests/test_validate_process.py`
  for the adversarial cases (undefanged names, path components, traversal, a different
  sample's hash, duplicate `-process`, and every non-`ghidra` tool attempting the same form).
- **Payload-chain shapes.** `validate.py` allows, and only allows:
  - `upx -d -o <tmp> <sample>`, where `<tmp>` is `_incoming/<uuid>.tmp` directly in the
    analyzed sample's own case root.
  - `child_helper.py inspect <tmp> --format <pe|sc32|sc64> --parent <sample>` and
    `child_helper.py place <tmp> <dest> --parent <sample>`, where `<dest>` is another case's
    `sample/<sha256>.bin` under the same cases dir. The helper itself refuses a tmp that is
    not `_incoming/<32hex>.tmp`, verifies an existing dest's hash before reusing it, and
    applies the 64 MiB cap.
  - `decode_blob.py --save <path>` and `--spec <path>`, where `<path>` lies directly in the
    sample's own case root (`_incoming/` or `tool-logs/`) with no `.` or `..` segment.
    Every `--` flag must exactly match a real flag, so `--save=x` and abbreviations are
    refused; both VM argparse parsers use `allow_abbrev=False`.
  - Ghidra: `-preScript`, `-postScript`, `-loader` and `-processor` values are pinned to the
    scripts and values the wrappers ship, and `-loader-baseAddr` must be hex. `-scriptPath`
    is not pinned.
  - Every bypass attempt is a test: `tests/test_validate_child.py` and
    `tests/test_validate_ghidra_flags.py`.
- **The benign-corpus YARA scan carries no sample path.** It is the one command allowed
  without the sample as a data argument, and only in exactly this shape:
  `yara <case>/tool-logs/candidate_<16hex>.yar C:/benign-corpus` - the yara binary as
  `argv[0]`, the analyzed sample's own hash-named candidate rule, and the corpus directory,
  which is a constant in `validate.py` rather than config so no caller can aim the scan
  elsewhere. No flags, no second target, no subdirectory or `..` hop.
  `tests/test_validate_benign_corpus.py` holds the bypass attempts.

### 2. Host-clean
Only text artifacts cross VM→host.
- **Code:** `transport.pull_artifacts()` enforces an extension allow-list
  (`.txt .json .md .csv .c .yar .log`) and rejects everything else, and a size ceiling
  (`MAX_ARTIFACT_BYTES`, 32 MiB): a larger text artifact arrives as a one-line stub naming
  its size, so it is neither pulled nor silently missing. Samples and case
  raw dumps stay on the VM. `pull_artifacts` also skips `ghidra_proj/` outright, by
  directory name, regardless of extension: a Ghidra program database holds the sample's
  bytes and can contain files with whitelisted text extensions, so the extension
  allow-list alone is not enough to keep it off the host. `_incoming/` (decoded payloads
  awaiting adoption) is excluded from every pull, and a child sample is a `<sha256>.bin` like
  any sample: its bytes never cross.

### 3. Network isolation
- **VM:** host-only / NAT network with no internet route (configured in the VM, see
  `docs/SETUP-VM.md`, or `docs/SETUP-VM-MAC.md` on a Mac host).
- **Tools:** native backend relies on VM-level no-internet; the future docker backend adds
  `--network=none` per container.
- **Host↔LLM:** LAN to the local LLM server only; no malware-derived data goes to a cloud.

### 4. Samples never in git
- `.gitignore` blocks `*.exe *.dll *.bin *.mal …`, `*.zip *.7z …`, and `samples/`, `cases/`.
- Stored samples are defanged: `<sha256>.bin`, read-only, referenced by hash.

## Run-written decoders

A `custom` decode step runs Python the analysis agent wrote during the run, on the VM next
to the live sample. Text in the sample can steer that agent, so the source is hostile.
Two independent parts guard it (`core/runner/vmtools/custom_step.py`):

1. **The source check** (`check_source`, host and VM): positive allowlists of imports,
   attributes and builtins; anything not listed is refused. The child then runs `decode`
   with only the curated builtins and a refusing `__import__`.
2. **The OS lock** (`WindowsJob`, `CustomStepRunner`, VM): one fresh `python -I` child per
   call, with a fixed command line that never names the sample. It is placed in a Windows
   job object before it is sent a single byte, and the job holds even if the check is
   ever wrong:
   - exactly one active process, so the child cannot start the sample or any program;
   - 1 GiB process memory cap;
   - no breakaway (`BREAKAWAY_OK` and `SILENT_BREAKAWAY_OK` are never set);
   - the child is killed when the job handle closes.

   If the job cannot be created, configured or assigned, or if after assignment the
   child is not in the job or its limits do not read back exactly as set, the step is
   refused (off Windows it is always refused). The limits echoed as `custom_job` are
   the read-back values. A 60 s budget covers all custom work in one call; on
   expiry the job is closed and the call's custom steps fail. Input ranges and decoded
   output are each capped at 64 MiB.

## Snapshot discipline
The VM is disposable. Take a clean snapshot before analysis; revert after. This is convenient
now and **mandatory** once dynamic analysis (executing samples) is added.

## If a guardrail blocks legitimate work
That is the system working. Do not relax the guardrail. Either (a) the action genuinely is
unsafe, or (b) the tool needs a new, explicitly-modeled safe invocation - add it to the
allow-list with a test proving the unsafe variants still fail.

