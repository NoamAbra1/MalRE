---
description: Quick triage of a sample by sha256 — signature, compiler, packer, entropy, and native/managed routing.
agent: triage-agent
---

Triage the sample with sha256 `$1`. Run `malware_analyzer_init_case($1)` then
`malware_analyzer_triage($1)`, and report signature status, compiler/toolchain,
packer/protector, entropy, `is_packed`, and the `routing` decision (native vs
dotnet). Persist a `triage_results` patch via `malware_analyzer_update_state`.
Do not execute the sample. If `$1` is not a 64-hex sha256, ask for a valid hash.
