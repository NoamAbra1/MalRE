---
description: Run the full static analysis pipeline on a sample by sha256 (triage → indicators → decompilation → ranked report).
argument-hint: <sha256>
---

Run the complete static malware analysis pipeline for the sample with sha256
`$1`.

Delegate to the `supervisor` agent. It must:
1. `init_case($1)` and confirm the sample is present on the VM.
2. `triage($1)`; follow the `routing` result.
3. `extract_strings($1)`, `pe_info($1)`, `capa_yara_scan($1)`.
4. `dotnet_decompile($1)` (if routing is `dotnet`) or `ghidra_decompile($1)`,
   which builds the Ghidra index (`functions.json`, `api_resolution.json`,
   `strings.json`, `coverage.json`) and decompiles every function of origin
   `sample` or `unknown` - which on a stripped MSVC or packed binary is all of
   the sample's own code - plus the top-ranked others. Read the index before
   the `.c` files, and read `coverage.json`'s `not_decompiled` reasons: a
   `sample_origin_over_budget` entry is a coverage hole, and so is any
   `control_flow_holes` count in sample code (code Ghidra never made into a
   function).
5. If the decompilation exposes an embedded payload - a routine that copies a
   static byte range, transforms it, and executes it - decode it with
   `decode_blob($1, va=..., length=..., xor=...)`, taking the address, length
   and key from the decoder itself and composing sequential transforms into one
   key. Where the decoder is not XOR, name the transform instead - one per
   call: `rc4_key=`,
   `chacha20_key=` with `chacha20_nonce=` (8 bytes: original layout, 12: RFC
   8439) and an explicit `chacha20_counter=`,
   `add=`, `rol=`, `base64=True`,
   `inflate="zlib"|"gzip"|"raw"`, or `aes_key=` with `aes_mode=` of
   cbc/ecb/ctr/cfb/gcm plus `aes_iv=` for all but ecb, reading the mode off the
   decompiled `set_Mode` operand.
   When no built-in transform or composed chain expresses the decoder (a modified
   cipher round, a stateful or non-XOR key schedule), write it as one
   `{"custom": {"name", "source", "params"}}` chain step: `def decode(data, params)`,
   bytes in and bytes out, written from the decompiled or disassembled decoder,
   never from memory of a similar algorithm (prefer the disassembly for a
   near-variant; emulating a short arithmetic loop from the disassembly text is
   allowed, and sample code is never run). Imports and attributes are allowlisted
   (see `core/runner/vmtools/custom_step.py`); names starting with `_`, attribute
   assignment and `class` are refused, so `for _ in` fails - use a named loop variable. Accept
   the output only if the consumer code's own check passes (magic, PE header,
   printable text), otherwise report "decoded, unverified". Name it in the report
   as "run-written, unreviewed: <name> (<source_sha256[:12]>)" from the echoed
   `source_sha256`; `uv run python scripts/pending_decoders.py` lists decoders
   awaiting review.
   A decode that does not read as plaintext is a layer: follow
   `30-code-analysis.md` "After a decode: follow the output" (and its
   holes.json section when the hole alert fires) before reporting the blob as
   undecoded - and report it undecoded rather than reporting no C2.
6. `rank_signals_tool($1)` and persist findings via `update_state` as it goes.
7. Persist the verdict and tested `yara_rule` via `update_state`, produce the
   final report using `core/methodology/99-report-template.md`,
   `write_report($1, markdown)` to store it and mark the case `COMPLETE`, then
   `pull_report($1)`.

Never execute the sample. Cite case artifacts for each claim. If `$1` is not a
64-hex sha256, stop and ask for a valid hash.
