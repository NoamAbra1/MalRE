# Architecture

## Topology: clean host controls a disposable VM

```
   ┌────────────────────────── HOST (clean) ──────────────────────────┐
   │  Claude Code / OpenCode  ──▶  LiteLLM proxy ──▶  LOCAL LLM (LAN)   │
   │        │                                                          │
   │        ▼  (MCP, stdio)                                            │
   │  core/runner/mcp_server.py                                        │
   │        │                                                          │
   │        ▼  transport (SSH exec + SFTP)                             │
   └────────┼─────────────────────────────────────────────────────────┘
            │  commands ▼        ▲ TEXT artifacts only (host-clean)
   ┌────────┼─────────────────── VM (disposable, no internet) ─────────┐
   │  native CLI tools: diec, sigcheck, strings, FLOSS, capa, yara,     │
   │  Ghidra headless, ilspycmd, python helpers (pefile)               │
   │  case dir:  C:/cases/<NNN>-<sha256>/  (sample lives here, RO)      │
   └───────────────────────────────────────────────────────────────────┘
```

- **Host** runs the agent and the LLM client; it never holds or runs a sample.
- **VM** runs every sample-touching tool. It is snapshot/revert disposable and
  has no internet route.
- Only **text artifacts** (`.txt .json .md .csv .c .yar .log`) under
  `MAX_ARTIFACT_BYTES` move VM→host (`transport.pull_artifacts`); an oversize one
  is replaced by a stub naming its size. Commands move host→VM. Nothing else.

## Why this shape
It future-proofs **dynamic analysis**: when samples are eventually detonated, the
VM may crash or be compromised - the controller (agent + state + LLM client)
survives on the host and reverts the snapshot. The LLM server never needs to be
reachable from the malware VM.

## Layers
- `core/runner/validate.py` - the sample-as-data guardrail (the security boundary).
- `core/runner/transport.py` - `LocalTransport` / `SSHTransport`; text-only pull.
- `core/runner/backends.py` - `native` now; `docker`/`detonate` reserved.
- `core/runner/runner.py` - `run_tool` = validate → backend → transport.
- `core/runner/tools/*.py` - one wrapper per tool: `build_*_argv` / `parse` / `run`.
- `core/runner/casedir.py` - numbered, resumable case directories.
- `core/runner/state.py` - typed `AnalysisState` (+ generated JSON Schema).
- `core/runner/mcp_server.py` - portable MCP tool surface (also re-validates).
- `adapters/claude-code/` - thin plugin: agents, commands, skill, guardrail hook.

## Runner abstraction
`transport` (local | ssh) × `backend` (native | docker | detonate). Today: SSH +
native. Docker (`--network=none`, read-only mounts) and a `detonate` backend for
dynamic analysis slot in without touching wrappers, the MCP surface, or the
agents.

## Ghidra: index once, query many times

Native code analysis is two phases against one retained project.

**Phase 1 - index (`ghidra_decompile`, `vmtools/GhidraExport.java`).** Imports
the sample, analyzes it, and keeps the Ghidra project (`ghidra_proj/` in the
case dir) instead of deleting it. Rather than dumping a `.c` file per function,
it builds a structured index in `decompilation/`: `functions.json`,
`api_resolution.json`, `strings.json`, `callgraph.json`, `xrefs.json`,
`program.json`, and `coverage.json`. Only the sample's own functions plus the
top-ranked others are decompiled to `.c`. `ghidra_proj/` is never pulled to the
host (see `docs/SAFETY.md`).
`coverage.json` also carries `control_flow_holes`: unresolved computed jumps by
origin, orphan and undefined code bytes in executable sections, and the largest
such regions - the one measure of code Ghidra never made into a function. The
full lists, one entry per line with regions in address order, are in
`holes.json`.

**Phase 2 - query (`ghidra_function`, `ghidra_xrefs`, `ghidra_slice`, `ghidra_disasm`,
`core/runner/tools/ghidra_query.py` + `vmtools/GhidraQuery.java`).** The index
names a gap - e.g. an `api_resolution.json` site whose argument is `computed` -
without saying what fills it. Each query tool launches a fresh, short-lived
`analyzeHeadless -process <sha256>.bin -noanalysis` against the retained
project, skipping the multi-minute analysis pass, and runs one mode of
`GhidraQuery.java`:

- `ghidra_function(sha256, name_or_addr)` - decompile one function (600s budget).
- `ghidra_xrefs(sha256, symbol)` - callers, callees and data references.
- `ghidra_slice(sha256, function, callsite, arg_index)` - backward data-flow
  slice from a call argument to what produces it.
- `ghidra_disasm(sha256, va, length)` - linear-sweep disassembly of up to 0x1000
  bytes, inside or outside any function, with jump/call and operand targets named.
  It decodes through `PseudoDisassembler`, so the retained project is not modified.
  It is the only reader for code Ghidra never made into a function and for
  functions whose decompile fails.

A missing `ghidra_proj/` (e.g. after a VM snapshot revert) is reported as an
explicit "run `ghidra_decompile` first" error, never as an empty result.

A query argument that is empty, contains whitespace, or starts with `-` is refused
before anything runs: `analyzeHeadless` reads a later `-` token as its own option,
and symbol names can come from the sample. A name the guardrail's metacharacter
check refuses (`operator<`) comes back as an error asking for the address instead.

**Blob extraction (`decode_blob`, `core/runner/tools/decode_blob.py` +
`vmtools/decode_blob.py`).** Not a Ghidra query - it reads the sample's raw
bytes through `runner.run_tool`, the same sample-as-data guardrail as every
other tool. `decode_blob(sha256, length, va=None, offset=None, xor=None,
rc4_key=None, add=None, rol=None, base64=False, inflate=None, aes_key=None,
aes_iv=None, aes_mode=None, aes_tag=None, chacha20_key=None,
chacha20_nonce=None, chacha20_counter=None, head=256)` takes either `va` (an
absolute virtual address, mapped to a file offset through the PE section table)
or `offset` (a raw file offset), plus one NAMED transform; it never guesses a
key, mode, or container, and never sweeps candidates.

The transforms are `xor` / `rc4_key` / `add` / `rol` (byte-wise; the three
byte-wise ones compose into one call), `base64`, `inflate` (`zlib` / `gzip` /
`raw`, named rather than sniffed, output capped at 64 MiB) and AES (`aes_key`
of 16, 24 or 32 hex bytes with `aes_mode` required: `cbc` / `ecb` / `ctr` / `cfb` / `gcm`). ChaCha20
(`chacha20_key` of 32 hex bytes with `chacha20_nonce` and a required
`chacha20_counter`; an 8-byte nonce is the original layout with a 64-bit counter,
a 12-byte one is RFC 8439) runs 20 rounds with the standard constants only; a chain
step's optional `diagonals` (four `[a, b, c, d]` word-index lists) replaces the
diagonal quarter-rounds for a decoder that permutes them, as some real samples do. Two
differently-typed transforms have no defined order, so a base64-wrapped
ciphertext is two calls, and the methodology says how to report the inner
layer. `length` must be a multiple of the 16-byte block for `cbc` and `ecb`
only; a misaligned range there is an error, not a truncated read. AES padding
is never stripped: `set_Padding` leaves the padding mode unknown, and a wrong
unpad either raises or silently eats real payload bytes, so up to 16 trailing
bytes of noise stay visible in the hexdump instead. `gcm` without `aes_tag`
decrypts and reports `authenticated: false` rather than implying a check it did
not perform. `cryptography` is a VM-only dependency (`requirements-vm.txt`),
imported inside the function so every non-AES transform works without it.
A chain step `{"custom": {"name", "source", "params"}}` runs decoder source the agent wrote
from the decompiled decoder, for a transform no built-in step or chain expresses. It is
run-written and unreviewed: `custom_step.check_source` (one rule set, imported by the host
and run again on the VM) is a static allowlist gate, and the host validates the name, the
JSON-serializable params (at most 64 KiB serialized) and the source before the spec is
written. It may change the byte count, so the AES block-alignment check does not look
past it. `uv run python scripts/pending_decoders.py` lists the run-written decoders awaiting review.
The decoded bytes are written only by `extract_child`, only on the VM, into the parent
case's `_incoming/`, from where `child_helper.py` adopts them as a read-only `<sha256>.bin`
in their own case; `_incoming/` is never pulled. Otherwise the report is text only: sha256, length, entropy, whether the blob starts
with `MZ`, a hexdump, and printable runs scanned forward and over the
reversed buffer. `head` bounds the hexdump and is capped at 1024 bytes. That
cap bounds only the byte-exact hexdump: the report still crosses to the host
via `pull_report`, its `strings` field covers the full blob regardless of
`head`, and the cap does not prevent byte-exact reassembly of the blob across
many stepped calls.

**Managed decompilation (`dotnet_decompile`).** `ilspycmd` is invoked with no
output directory, so it prints the decompiled C# to stdout and the wrapper stores
it as `tool-logs/dotnet_raw.txt` - a whitelisted extension, so the source
actually reaches the analyst. Passing `-o <dir>` instead wrote `.cs` files named
after the sample's own namespaces and types; `.cs` is deliberately **not** on the
host-clean whitelist, because those names are sample-controlled and ILSpy
extracts the assembly's embedded resources into the same tree (for a crypter,
its encrypted payload). The whitelist stays closed and the evidence travels as
text instead. No on-VM project tree is produced; an analyst who wants one runs
`ilspycmd -o` by hand on the VM.

**Tool failure is never a finding.** `runner.run_tool` raises
`ToolExecutionError` when a tool writes nothing to stdout, whatever its exit code:
non-zero and silent is a binary that is missing or could not start, and zero and
silent is a tool that ran and did not do its job - one real sample's ilspycmd run exited 0
with nothing and a 0-byte decompilation was carried forward as a result. Every
wrapper parses stdout, so without this a failed run arrives as an empty-but-valid
result and is reported as "analyzed, found nothing" about the sample. Non-zero
**with** output is passed through untouched, because `yara` and `capa` use exit
codes to signal findings; `empty_ok=True` admits the one silent success, `yara`
with no matching rule. The MCP `op_*` boundary converts the exception into an
`error` field rather than an empty patch.

`pull_artifacts` also checks containment: the relative path comes from the VM, so
a directory entry named `..` is untrusted input, and `contained_dst` refuses any
write that resolves outside the host case directory.

**Blob discovery (`find_blob_candidates`, `core/runner/tools/find_blobs.py` +
`vmtools/find_blobs.py`).** Answers "where should `decode_blob` point": a
sliding-window entropy scan over the file plus the overlay past the last section,
reported unconditionally because a dropper's payload there is often plain text.
It returns offset / length / entropy / touching section and never a sample byte,
so nothing crosses to the host that could be reassembled. An empty list means
"nothing above that threshold at that window", which the result says in
`warnings`; it is never "no embedded payload".

**Detection testing (`yara_test`, `core/runner/tools/yara_test.py`).** The
report must supply a suggested YARA rule, and this is how it stops being written
blind. The rule text is written to the VM as a content-hashed `.yar` (never
passed through argv) and run against the sample through the same guardrail as
every other tool; `include` is refused so the bundled corpus cannot be tested in
the candidate's name. Three outcomes are three findings: did not compile (`ok`
false), compiled but missed its own source sample (the rule is wrong), or fired -
proven to match, unproven to be specific, because one file is the whole test set.
`benign_corpus=True` then scans the clean files staged in `C:/benign-corpus` with the
same rule, counts every one it matched and names up to 50; a missing or empty corpus, or a failed scan,
is reported as an error with no false-positive count.

## Data flow for one sample
`init_case(sha256)` → `triage` → (`extract_strings`, `pe_info`, `capa_yara_scan`)
→ `rank_signals_tool` → hypotheses → `ghidra_decompile` | `dotnet_decompile`
(per triage `routing`) → `ghidra_function` / `ghidra_xrefs` / `ghidra_slice` →
`find_blob_candidates` → `decode_blob` → (`extract_child` | `upx_unpack` → the same flow on the
child's sha256) → `yara_test` → render report →
`write_report` → `pull_report`, with `update_state` after each step.

The state is validated on every read as well as every write, so a
`CURRENT_STATE.json` edited by hand stops the pipeline rather than persisting.
`COMPLETE` is earned, not declared: `write_report` writes `REPORT.md` into the
case and is the only path that sets it, and `update_state` refuses the stage
while the report or `verdict.label` is missing.

## Payload chain

A recovered payload is analyzed with the same pipeline as the sample it came from, and the
parent's report covers every layer.

- **Reading the index early.** `read_artifact` and `grep_artifacts` read a case's text
  artifacts on the VM before `pull_report`. Both refuse Windows path aliases (a trailing `.`
  or space in a segment, `~<digit>` 8.3 names) and excluded dirs (`ghidra_proj/`,
  `_incoming/`) at any depth. Defaults: 400 lines (clamped to 2000) for a read, 200 hits
  (clamped to 1000) for a grep.
- **Chains and batches.** `decode_blob` takes `transforms=[...]`, an ordered chain of at most
  8 steps, and `ranges=[...]`, at most 64 entries decoded under one chain with a per-entry
  iv. The single-transform arguments are unchanged. One step exists only in chains:
  `{"aplib": true}` depacks a raw aPLib stream, sharing inflate's 64 MiB output cap and
  refusing a gamma code past it before building the integer.
  `{"custom": {...}}` runs agent-written decoder source (see the transforms paragraph above);
  `source.transform` echoes it as `{"custom": {"name", "source_sha256", "params"}}`, never
  the source, and `extract_child` records that echo in the child's lineage.
- **Child cases.** `extract_child` decodes on the VM with `--save` into the parent's
  `_incoming/`, `child_helper.py inspect` hashes it, and `place` seals it as
  `<sha256>.bin` in a new case of its own (64 MiB cap). `upx_unpack` does the same from
  `upx -d`. `lineage` (`format`, `entry`, `parent`, `children`) is owned by the server:
  `update_state` cannot patch it, and `write_report` builds the chain table from it and
  refuses BENIGN while a descendant has no verdict.
- **The gate.** Each `extract_child` and `upx_unpack` call needs the analyst's approval: a
  Claude Code permission `ask`, and per-tool `"ask"` keys in `adapters/opencode/opencode.json`.
- **Shellcode.** `format` is `pe`, `sc32` or `sc64`, never sniffed. A shellcode child is
  imported raw into Ghidra (`-loader BinaryLoader`, `-processor`, `-loader-baseAddr`) with
  the `RawEntry.java` pre-script marking the entry point; `pe_info` returns `not_applicable`
  and floss, capa, triage and `find_blob_candidates` run format-aware.
- **A childless case is unchanged:** same argv for every PE wrapper, same `decode_blob`
  single-transform output, same `pull_report` and `write_report` keys.

## Live TUI

`python -m tui` drives the Claude Agent SDK on the host, loading the same plugin, agents,
MCP tools and hooks as `claude --plugin-dir`, plus the permission lists from
`config/settings.example.json` and its own PreToolUse guard. A pure `RunModel` turns the SDK
message stream into the pipeline, the feed and the findings; the screens only render it.
The single execution path (tool wrapper -> `runner.run_tool` -> `transport`) is unchanged:
the TUI never invokes a tool itself and opens no transport.
