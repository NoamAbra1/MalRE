---
description: Quick triage of a sample by sha256 — signature, compiler, packer, entropy, and native/managed routing.
argument-hint: <sha256>
---

Triage the sample with sha256 `$1`. Delegate to the `triage-agent`: run
`init_case($1)` then `triage($1)`, and report signature status, compiler/
toolchain, packer/protector, entropy, `is_packed`, and the `routing` decision
(native vs dotnet). Persist a `triage_results` patch via `update_state`. Do not
execute the sample. If `$1` is not a 64-hex sha256, ask for a valid hash.
