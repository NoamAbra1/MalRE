<div align="center">

# MalRE

### An AI agent that reverse-engineers Windows malware without ever running it.

It drives Ghidra, capa, FLOSS, YARA, Detect It Easy and ILSpy inside an isolated VM, follows the
evidence through packed and encrypted layers, and hands you an analyst-grade report.
Only text ever leaves the VM.

[![License: MIT](https://img.shields.io/badge/license-MIT-f4c430?style=flat-square)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776ab?style=flat-square&logo=python&logoColor=white)](pyproject.toml)
[![Claude Code plugin](https://img.shields.io/badge/Claude_Code-plugin-d97757?style=flat-square)](adapters/claude-code)
[![OpenCode adapter](https://img.shields.io/badge/OpenCode-adapter-555555?style=flat-square)](adapters/opencode/README.md)
[![Static analysis only](https://img.shields.io/badge/analysis-static_only-2ea44f?style=flat-square)](docs/SAFETY.md)

[What it does](#what-it-does) · [How it stays safe](#how-it-stays-safe) · [Setup](#setup-in-this-order) · [First analysis](#your-first-analysis) · [Safety model](docs/SAFETY.md)

<br />

<img src="docs/assets/demo.gif" alt="Demo: obfuscated .NET code and encrypted resource bytes, then the MalRE terminal UI triaging, decompiling and decoding the sample's config, and a MALICIOUS verdict with its evidence" width="1000" />

<sub>A real case: a NanoCore RAT client. MalRE decodes its encrypted config (AES, then DES-CBC and Deflate) and cites the evidence for every claim in its verdict.</sub>

</div>

> [!WARNING]
> This tool handles **live malware**. Read [`docs/SAFETY.md`](docs/SAFETY.md) before you
> point it at a real sample, and never run it on a machine you care about.

## What it does

You place a sample in the analysis VM and type `/analyze <sha256>`. The agent then:

1. **Triages** it: signature, compiler, packer, entropy, and whether it is native or .NET.
2. **Extracts indicators**: strings (including FLOSS-decoded ones), PE structure, capa
   capabilities and YARA matches.
3. **Decompiles** it: Ghidra headless for native code, ILSpy for .NET. It builds an index of
   functions, resolved APIs and strings, then reads the code that matters, not every file.
4. **Decodes embedded payloads**: XOR, RC4, AES, ChaCha20, base64, zlib and aPLib, chained
   as the sample's own decoder does it. When no built-in transform fits, the agent writes the
   decoder itself, and it runs in a locked-down sandbox on the VM.
5. **Follows the chain**: each recovered stage (a decrypted PE, a UPX-unpacked binary,
   shellcode) becomes its own case and goes through the same pipeline. Every extraction asks
   for your approval first.
6. **Writes a detection rule**: a YARA rule tested against the sample, and optionally against
   a corpus of clean files to check for false positives.
7. **Reports**: a verdict (`MALICIOUS` / `SUSPICIOUS` / `BENIGN`) with its confidence and
   evidence, IOCs, MITRE ATT&CK mapping, the payload chain, and an explicit list of what the
   analysis could not determine. Every claim cites the artifact it came from.

The result lands on your host as `cases/<NNN>-<sha256[:12]>/REPORT.md`, next to the text
output of every tool.

<p align="center">
  <img src="docs/assets/tui-verdict.png" alt="A case's verdict with its evidence anchors, the extracted IOCs, and the start of the report" width="1000" />
  <br />
  <sub>The verdict for the same case: each anchor names the code or decoded data it rests on, followed by the IOCs and the report.</sub>
</p>

## How it stays safe

```mermaid
flowchart LR
    subgraph HOST["HOST &nbsp;(clean)"]
        direction TB
        CLI["<b>Claude Code / OpenCode</b>"]
        MCP["<b>Guarded MCP server</b><br/><i>validates every command</i>"]
        CASES["<b>cases/</b><br/><i>reports, logs, decompiled C</i>"]
        CLI --> MCP
    end
    LLM["<b>Local LLM</b><br/><i>on your LAN</i>"]
    subgraph VM["WINDOWS VM &nbsp;(isolated, no internet)"]
        direction TB
        TOOLS["<b>Analysis tools</b><br/><i>Ghidra, capa, FLOSS,<br/>YARA, DIE, ILSpy</i>"]
        SAMPLE[("<b>sha256.bin</b><br/><i>read-only, never run</i>")]
        TOOLS -.->|reads as data| SAMPLE
    end
    CLI <-->|prompts| LLM
    MCP ==>|SSH commands| TOOLS
    TOOLS ==>|text only| CASES

    classDef box fill:#f8fafc,stroke:#475569,stroke-width:1.5px,color:#0f172a
    classDef sample fill:#fef2f2,stroke:#b91c1c,stroke-width:1.5px,color:#7f1d1d
    class CLI,MCP,CASES,LLM,TOOLS box
    class SAMPLE sample
    style HOST fill:transparent,stroke:#64748b,stroke-width:1.5px,color:#64748b
    style VM fill:transparent,stroke:#b91c1c,stroke-width:1.5px,stroke-dasharray:5 4,color:#b91c1c
    linkStyle default stroke:#64748b,stroke-width:1.5px
```

- **The sample is data, never a program.** Every command passes a guardrail in code that
  refuses to run the sample or put it next to an execute or network command. Permission
  rules in the agent CLI back it up (plus a blocking hook under Claude Code).
- **Only text comes back.** Reports, logs, decompiled C and JSON cross to the host; samples,
  dumps and archives never do.
- **No network.** The VM has no internet route, and the LLM is a local model on your LAN, so
  malware-derived text never goes to a cloud provider.

## What you need

| Need | Notes |
|---|---|
| A Windows analysis VM | VMware on a Windows host, or UTM on an Apple Silicon Mac. About 130 GB of disk, plus 1-2 GB per case. |
| A host machine | Python 3.11+, [`uv`](https://docs.astral.sh/uv/) on `PATH`, and an agent CLI: [Claude Code](https://claude.com/claude-code) or [OpenCode](https://opencode.ai). |
| A local LLM | Any server with an OpenAI-compatible API and tool calling (Ollama, LM Studio, vLLM, llama.cpp). OpenCode connects to it directly; Claude Code needs an Anthropic-compatible proxy in front (LiteLLM or claude-code-router). It must be strong at tool use and following instructions. |
| Time | Building the VM is the long part: plan an afternoon the first time. |

## Setup (in this order)

1. **Build the VM.** [`docs/SETUP-VM.md`](docs/SETUP-VM.md) for Windows + VMware, or
   [`docs/SETUP-VM-MAC.md`](docs/SETUP-VM-MAC.md) for an Apple Silicon Mac + UTM (mostly
   scripted).
2. **Set up the host.** [`docs/SETUP-HOST.md`](docs/SETUP-HOST.md): install and point
   `config/runner.toml` at the VM. Then connect your agent CLI to the local LLM: Claude Code
   in SETUP-HOST, OpenCode in [`adapters/opencode/README.md`](adapters/opencode/README.md).
3. **Run the preflight checks.** [`docs/PREFLIGHT.md`](docs/PREFLIGHT.md): a few minutes of
   commands, each catching a failure that really happened.

### Or let your coding agent do it

If you use a coding agent (Claude Code, OpenCode, Codex, Cursor), paste this into it:

```text
Clone https://github.com/NoamAbra1/MalRE (skip this if you are already in it),
then read INSTALL-AGENT.md and follow it to set up the lab with me.
```

[`INSTALL-AGENT.md`](INSTALL-AGENT.md) has the agent follow the same guides as above. It runs
everything it can reach from the host and over SSH, and walks you through the parts only you
can do: the VM console, hypervisor settings and turning off Defender's Tamper Protection. It
checks every step as it goes and never gives the VM internet or touches a sample.

## Your first analysis

Try it on a **benign** binary first (any clean, known-good `.exe`), then on real samples.

**1. Get the sample into the VM** without ever unpacking it on the host. Either:

- copy the password-protected archive the sample came in (for example, a MalwareBazaar zip
  with the password `infected`) to the VM with `scp`, and extract it there with a tool that
  handles passwords (such as 7-Zip, copied in with your other installers), or
- put the sample in an ISO image on the host and attach it to the VM as a CD drive.

**2. Place it** under a case folder, named by its hash and read-only. In PowerShell on the VM:

```powershell
$f   = "C:\path\to\extracted\sample"            # the file you just brought in
$sha = (Get-FileHash $f -Algorithm SHA256).Hash.ToLower()
$dir = "C:\cases\001-$($sha.Substring(0,12))\sample"   # any unused 3-digit number
New-Item -ItemType Directory -Force $dir | Out-Null
Move-Item $f "$dir\$sha.bin"
attrib +R "$dir\$sha.bin"
$sha                                             # copy this hash
```

The case number can be any unused 3-digit number; cases are found by the hash. The `.bin`
name keeps Windows from treating the file as a program. Never double-click anything in the VM.

**3. Run the analysis** from the repo root on the host (the agent finds its config there):

```bash
claude --plugin-dir ./adapters/claude-code     # Claude Code
opencode                                       # or OpenCode, once the adapter is set up
```

```
/analyze <sha256>
```

| Command | What it does |
|---|---|
| `/triage <sha256>` | A quick look: signature, compiler, packer, native vs .NET. |
| `/analyze <sha256>` | The full pipeline above, ending in the report. Large binaries take a while. |
| `/report <sha256>` | Re-render the report from what the analysis has already found. |

When the agent wants to extract a hidden payload, the CLI asks for your approval. Approve it
to let the agent follow the chain.

**4. Read the report** at `cases/<NNN>-<sha256[:12]>/REPORT.md`.

**5. Revert the VM** to its clean snapshot when you are done with a sample.

## Other ways to run it

- **Live terminal UI** (Claude Code only): watch the pipeline, the current tool and the
  findings as they come in, and browse past cases. See [`tui/README.md`](tui/README.md).

<p align="center">
  <img src="docs/assets/tui-cases.png" alt="The terminal UI's home screen: a sha256 input and the list of cases with their verdicts, stages and parent cases" width="900" />
</p>

## Status and scope

Static analysis only: the sample is never executed. The design leaves room for a dynamic
(detonation) phase later; see [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Contributing

```bash
uv sync --extra dev
uv run pytest            # offline, benign fixtures only, no VM needed
```

| Path | What lives there |
|---|---|
| `core/` | The CLI-agnostic brain: methodology prompts, state schema, YARA rules, the guarded tool-runner and the MCP server |
| `adapters/` | Thin per-CLI plugins (Claude Code, OpenCode) |
| `tui/` | The live terminal UI |
| `config/` | `*.example.*` templates; your `runner.toml` stays local (gitignored) |
| `docs/` | Setup guides, safety model, architecture |
| `tests/` | pytest, benign fixtures only |

Read [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the design and
[`CLAUDE.md`](CLAUDE.md) for the rules every change must follow (it is written for coding
agents, and applies to humans too). Never commit a sample: `.gitignore` blocks the usual
extensions, but check before every `git add`.

## Responsible use

This project is for defensive malware analysis and research. You are responsible for how you
obtain, store and handle samples, and for following the laws and terms that apply to you. It
comes with no warranty (see the license): keep the VM isolated, and revert it after each
sample.

Found a way around a guardrail? Please report it privately, as described in
[`SECURITY.md`](SECURITY.md), not in a public issue.

## License

MIT. See [`LICENSE`](LICENSE).
