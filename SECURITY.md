# Security policy

This project's job is to keep live malware contained, so a way around one of its guardrails is
a security bug, even when nothing has gone wrong yet.

## What counts

- A command that runs the sample, or places it next to an execute or network verb, and gets
  past `core/runner/validate.py`.
- A non-text file, or a file outside the case, that reaches the host through the artifact
  pull or the TUI's case reader.
- An agent-written decoder (`custom` step) that escapes its source check or its Windows job
  object.
- A way to steer the agent, for example through strings inside a sample, into reaching the
  network or skipping an approval prompt.
- A shipped permission config (`config/settings.example.json`, `adapters/opencode/opencode.json`)
  or the Claude Code hook failing to block what it claims to block.

Out of scope: bugs in the third-party tools themselves (Ghidra, YARA, capa and the rest;
please report those upstream), and hypervisor escapes.

## How to report

Use GitHub's private reporting: the repository's **Security** tab, then **Report a
vulnerability**. Please do not open a public issue.

Include the commit you tested, the agent CLI and its version, the steps to reproduce, and
which guardrail let it through. Demonstrate with a benign stand-in file. **Never attach a
malware sample.**

Only the latest `main` is supported.
