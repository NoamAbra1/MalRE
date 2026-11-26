# Roadmap - deferred analysis-accuracy work

Items found in the 2026-11-26 review of the DIE / capa / YARA / FLOSS wrappers
that need a new tool on the VM or a new wrapper, so they wait for a later
version. Each new tool follows the offline install path in
`scripts/vm-setup/install-tools.ps1` and the single execution path in
`CLAUDE.md` (wrapper in `core/runner/tools/`, `validate.ALLOWED_TOOLS` entry,
adversarial tests).

## 1. Installer and script-wrapper extractors

Triage now names an installer or SFX (`triage_results.wrapper_detected`) and
alerts, but the only recovery path is a manual `extract_child` over the
overlay or a resource. Add extractors keyed on the DIE detection:

| DIE detection | Tool |
|---|---|
| Inno Setup | innoextract |
| NSIS, generic SFX, CAB | 7-Zip (`7z x`) |
| PyInstaller | pyinstxtractor |
| AutoIt | AutoIt-Ripper |

Each extracted file becomes a child case (`lineage`), so it gets the full
pipeline. Risk: extractors parse hostile archives, so they run on the VM only
and their output never crosses to the host except as text.

## 2. GoReSym for Go binaries

Stripped Go loses function names in Ghidra, and `rank.py` already special-cases
the Go runtime. GoReSym (Mandiant) recovers function names, build info and
module dependencies from `pclntab`. Feed its symbol list into the Ghidra export
so function attribution (sample vs runtime) is by name, not prefix guess.

## 3. de4dot before `dotnet_decompile`

When DIE names a .NET obfuscator (ConfuserEx, .NET Reactor, SmartAssembly), the
decompiled C# is unreadable. Run de4dot first and decompile its cleaned output
as a child. Note: de4dot is unmaintained upstream; check a maintained fork
before adopting.

## 4. Family config extractors

Once YARA has family rules (review item 6, not yet done), a family hit can
trigger a config extractor (MWCP / CAPE-style parsers) that returns the actual
C2s, keys and campaign IDs instead of inferred ones. Check each parser set's
licence before vendoring (several are GPL).

## 5. Per-tool timeouts

`transport.py` uses SSH keepalive, which detects a dead VM but not a tool that
wedges while SSH stays healthy. FLOSS emulation and capa (vivisect) on large
samples are the likely hangs. Add a per-tool wall-clock timeout in
`config/runner.toml`, and on expiry record a `critical_alerts` entry naming the
tool, never an empty result.

## To verify on the VM first

- **FLOSS size cap.** `strings_floss.py` assumes a 16 MiB hard cap with no flag.
  FLOSS master (`floss/const.py`) sets `MAX_FILE_SIZE = 64 MB`, and
  `-L/--large-file` lifts it; the cap only blocks deobfuscation, not static
  strings. Check `floss --version` and `floss -H` on the VM; if the installed
  version has `-L`, pass it and replace the skip with a time warning.
- **DIE scan flags.** `diec -r -d -u` (recursive, deep, heuristic) would identify
  payloads inside overlays and resources (review item 5). Confirm the flags with
  `diec -h` on the installed version.
