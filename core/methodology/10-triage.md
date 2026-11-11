# Triage & Signature Methodology

Goal: establish the binary's identity, provenance, and packing state from
`triage(sha256)` output (hashes + entropy, Detect It Easy, sigcheck).

Interpret:
- **Signature**: is it signed? legitimately, or expired/spoofed? `is_signed` +
  `signature_status`, and `publisher` + `signing_date` for who signed it and
  when. The report's `Spoofed` verdict needs the publisher: a look-alike signer
  is indistinguishable from a real CA on `signature_status` alone. Cross-check
  `publisher` against `sample_metadata.version_info.CompanyName` - the PE claims
  one identity and the certificate another is a deliberate act.
- **Compiler/toolchain**: MSVC, MinGW, Delphi, Go, .NET/Mono. This drives
  `triage_results.routing` — managed code → `dotnet_decompile`, native →
  `ghidra_decompile`.
- **Packer/protector**: UPX, VMProtect, Themida, etc. (`packer_detected`).
- **Entropy**: `> 7.2` strongly suggests packing/encryption even if no packer is
  named; `is_packed` already folds both signals.
- **`detections`**: every DIE detection in DIE's own wording, with version and
  confidence. `compiler` and `packer_detected` hold only the first per category,
  so read this list before concluding a sample has one packer - an installer
  wrapping a packed payload shows up here and nowhere else.
- **`hashes.ssdeep` / `hashes.imphash` / `file_size`**: clustering keys, not
  verdicts. Report them; do not infer a family from them alone.

The whole `triage` return value is already schema-shaped
(`sample_metadata.hashes` + `triage_results`), so pass it to `update_state`
unchanged rather than re-nesting it by hand. Note any
contradiction (e.g. "signed but by an untrusted/unexpected CA") in
`critical_alerts`. A `Verified: Signed` status whose publisher matches the PE's
own `CompanyName`, with nothing packed or anomalous, is the trigger for the
early benign stop in `00-supervisor.md` - check the rest of its conditions
before taking it.
