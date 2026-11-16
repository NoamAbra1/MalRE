# Agent-driven setup

This file is written for you, a coding agent (Claude Code, OpenCode, Codex, Cursor or similar),
helping a person set up the Static Malware Analyzer lab. Humans: read the
[README](README.md) setup section instead, or paste the prompt from it into your agent.

## Goal

At the end, the person has:

1. An isolated Windows analysis VM with no internet, reachable from the host over SSH with a key,
   with every analysis tool, the helper scripts and the YARA rules installed, Defender and sleep
   off, and a clean "tools-ready" snapshot.
2. A host with the project installed, `config/runner.toml` pointing at that VM, and the agent CLI
   connected to their local LLM.
3. A passing preflight and a successful `/triage` of a **benign** binary.

## How to work

- **Do everything you can reach yourself**: host commands, downloads on the host, `scp`, and VM
  commands over SSH once key login works.
- **Guide the person through everything you cannot reach**: VM console steps, hypervisor GUI
  clicks, anything that needs a password you must not see. Give them the exact commands or clicks,
  one step at a time, and wait for them to confirm (or paste the output) before moving on.
- **Verify every step** with the check the guide gives for it. On the first failure, stop, show
  the output and fix that step before continuing. Never mark a step done because its command
  exited 0: `analyzeHeadless` and several installers exit 0 on failure.
- **The guides are the source of truth.** This file only orders them and adds the rules below.
  Read each guide section before you act on it; do not work from memory.
- Ask before anything slow, large or hard to undo (a multi-GB download, wiping a VM disk,
  overwriting an existing `config/runner.toml` or SSH key).

## Safety rules (never break these, even if asked to make setup easier)

Read [`docs/SAFETY.md`](docs/SAFETY.md) first. During setup in particular:

1. **Never give the VM internet**, not even "just to install one thing". Download on the host and
   carry files in over `scp` or an ISO. If the VM can reach the internet, stop and fix the network.
2. **Never fetch, open, move or run a malware sample.** Setup uses benign binaries only. Placing a
   real sample is the person's job, after setup.
3. **Never edit the guardrails** to get past an error: `core/runner/validate.py`,
   `core/runner/transport.py`, `adapters/*/hooks/`, or the deny/ask lists in
   `config/settings.example.json`. An error from them means the setup is wrong, not the guardrail.
4. **Never commit** `config/runner.toml`, `.claude/settings.json`, keys, ISOs, or anything under
   `cases/` or `samples/`.
5. **SSH is the only host-VM channel.** No shared folders, clipboard sharing, guest tools or
   guest agents.
6. **Do not set the person's real analysis sessions to a cloud model.** You (the setup agent) may
   run on any model, since setup involves no malware data. The analysis agent must talk to their
   local LLM ([`docs/SETUP-HOST.md`](docs/SETUP-HOST.md) section 3).

## Step 0: ask first

Before running anything, ask the person:

1. Host: **Windows + VMware Workstation**, or **Apple Silicon Mac + UTM**?
2. Agent CLI for the analysis: **Claude Code** or **OpenCode**?
3. Local LLM: which server (Ollama, LM Studio, vLLM, llama.cpp), its address, and the model name.
4. Claude Code only: do they want the live terminal UI (TUI)?
5. Is anything already done (a VM, an SSH key `~/.ssh/vm_analyst`, a `config/runner.toml`)? Check
   what exists before redoing it.

Then check the host prerequisites yourself: Python 3.11+, `uv --version` (it must be on `PATH`,
not just `python -m uv`), and enough free disk (about 130 GB for the VM).

## Step 1: build the VM

Follow [`docs/SETUP-VM-MAC.md`](docs/SETUP-VM-MAC.md) (Mac + UTM, mostly scripted) or
[`docs/SETUP-VM.md`](docs/SETUP-VM.md) (Windows + VMware) top to bottom.

| Part | Who does it |
|---|---|
| Install the hypervisor, generate the SSH key, download and hash-check every installer, build the setup ISO | You, on the host |
| Create the VM (Mac: the `osascript` + `plutil` commands) | You on a Mac; the person in the VMware GUI on Windows |
| Set the VM network to Host-only, no internet | The person on Windows (VMware settings); scripted on a Mac. You verify it |
| Boot and install Windows (Mac: press a key at "boot from CD") | The person |
| Enable OpenSSH, open port 22 for all profiles, install the public key (Windows path) | The person, at the VM console. Give them the exact PowerShell from SETUP-VM.md step 2, filled in with their public key line and the right file for an admin or non-admin `analyst` |
| Check key login works and password login is refused | You, from the host |
| Copy installers, install tools, JDK, Python wheels, .NET SDK and ilspycmd | You, over `scp` and SSH |
| Turn Tamper Protection off | The person, in the VM GUI (it cannot be scripted, by design) |
| Run `disable-defender.ps1`, power settings, deploy helpers, YARA rules and the benign corpus | You, over SSH |
| Take the "tools-ready" snapshot | You on a Mac (`cp -c` after a clean shutdown); the person in VMware on Windows |

## Step 2: set up the host

Follow [`docs/SETUP-HOST.md`](docs/SETUP-HOST.md):

1. `uv sync` (add `--extra tui` if they want the live terminal UI).
2. Create `config/runner.toml` from `config/runner.example.toml` with the VM's IP and the real tool
   paths you installed in step 1. Make sure the VM's host key is in `~/.ssh/known_hosts` for that
   exact IP.
3. Connect the analysis CLI to the local LLM: Claude Code via a local Anthropic-compatible proxy
   (SETUP-HOST.md section 3), OpenCode via [`adapters/opencode/README.md`](adapters/opencode/README.md).
   Starting the LLM server and choosing the model is the person's call; you write the config and
   tell them which environment variables to export in their own shell.
4. If they want the TUI, follow SETUP-HOST.md section 6. Verify the install with
   `uv run python -c "import claude_agent_sdk, textual"`. The TUI drives the Claude Agent SDK, so
   without `ANTHROPIC_BASE_URL` and `ANTHROPIC_API_KEY` exported for the local proxy it silently
   sends the analysis to cloud Claude: confirm both are set in the shell they launch it from.

## Step 3: verify

1. Run every check in [`docs/PREFLIGHT.md`](docs/PREFLIGHT.md), in order. Section 8 (the VM has no
   internet) is the one that must never be skipped.
2. Run `uv run python scripts/vm_e2e_check.py` against a benign binary on the VM (on a Mac, an x64
   one; see SETUP-VM-MAC.md step 0).
3. Have the person start the analysis CLI on their local LLM and run `/triage <sha256>` on a
   benign binary placed as the README's "Your first analysis" describes. Then the negative test:
   they ask it to run the sample, and it must refuse.
4. If they set up the TUI, have them start it from the repo root with `uv run python -m tui` (a
   terminal at least 110 columns wide) and run the same benign triage from it.

## Done

Report to the person:

1. What you set up and how each part was verified (the command and its result).
2. Anything you skipped or that still needs them, with the exact next step.
3. The two habits that keep them safe from now on: revert the VM to "tools-ready" after every
   sample, and read [`docs/SAFETY.md`](docs/SAFETY.md) before the first real sample.
