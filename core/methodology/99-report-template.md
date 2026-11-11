# EXECUTIVE SUMMARY
- **Verdict**: [MALICIOUS / SUSPICIOUS / BENIGN] — by the rule below, not by
  impression. Name the anchors you are relying on.
- **Malware Family / Classification**: [e.g., AsyncRAT, Cobalt Strike Beacon, XMRig]
- **Target Architecture**: [`sample_metadata.architecture`, from the PE machine
  field; add `.NET` when `sample_metadata.is_dotnet`]
- **Core Capability**: [one sentence on what this does when executed]
- **Confidence**: [High / Medium / Low] — and why

## The verdict rule

The most consequential judgement in this report, so it gets a threshold like
every other one. Same shape as the two-independent-anchors rule for `high`
confidence: two facets of one signal are one anchor. Record it in the state as
`verdict` (`label`, `confidence`, `anchors`) with `update_state` before calling
`write_report`; the schema refuses `MALICIOUS` with fewer than two anchors, and
`write_report` refuses a report with no verdict behind it. It also refuses a
report whose `**Verdict**:` line is missing or names a different label than
`verdict.label`.

- **MALICIOUS** — at least two INDEPENDENT anchors of malicious *intent*, each
  traced to code or decoded data, and no benign explanation that survives them.
  An anchor is something like: a decoded C2 configuration; an injection
  sequence written and traced; a persistence write; an anti-analysis check that
  changes control flow. Capability alone is not intent - `VirtualAllocEx` in
  the import table is one anchor at most, and a packer is not an anchor at all.
  - **A child layer** gets one anchor from its delivery when the parent's
    verdict is `MALICIOUS` and the parent's code covertly runs it, traced
    there: an in-memory map, or a hidden drop and execute. That is one anchor,
    never two, so the child still needs one anchor from its own code. A layer
    that is merely carried (a library, an image, a decoy) gets nothing from its
    parent.
- **SUSPICIOUS** — one anchor, or two that are not independent, or anchors that
  are real but every one of them has a benign explanation you cannot rule out.
  Also the honest verdict when coverage is too thin to reach MALICIOUS: say
  which phase did not run.
- **BENIGN** — a positive finding, not a default. It requires coverage wide
  enough to support it (cite `coverage.json`) AND a benign explanation for
  every ranked signal. **You may not conclude BENIGN while an undecoded blob,
  an open hypothesis, an untraced sample function, an unrun phase, or a child layer with no verdict remains** -
  that is "not yet analyzed", and the verdict for that is SUSPICIOUS with the
  gap named. `write_report` refuses BENIGN while a hypothesis is `open` or a
  child layer has no verdict. The one substitute for code coverage is a verified signature from
  a publisher the binary itself claims, with nothing contradicting it - the
  early-stop rule in `00-supervisor.md` says exactly what "nothing" means.

If the evidence does not reach the verdict you expected, the verdict moves, not
the evidence.

# TECHNICAL DETAILS & TRIAGE
- **File Name / SHA256**:
- **MD5 / SHA1**:
- **Digital Signature**: [Valid / Invalid / Spoofed / Unsigned]
- **Compiler / Toolchain**:
- **Packer / Protector**: [None / UPX / Custom / Encrypted sections] (entropy: …)
- **File Type / Size**: [`sample_metadata.file_type`, `.file_size`]
- **Imphash / Rich header**: [`sample_metadata.hashes.imphash`,
  `.rich_header_checksum`] — clustering keys, not verdicts
- **Build artefacts**: [`sample_metadata.compile_timestamp`, `.pdb_path`,
  and any `.version_info` that contradicts the signature]

# CAPABILITIES & INDICATORS
### Anti-Analysis & Evasion
- [e.g., IsDebuggerPresent found in imports]

### Network & Infrastructure (IOCs)
- **C2 Domains / IPs**:
- **User-Agents / Network strings**:

### Host Indicators & Persistence
- **Registry keys**:
- **Dropped files / paths**:
- **Process creation / injection**:

# DEEP REVERSE ENGINEERING FINDINGS
### Main Execution Flow
An ASCII call tree from entry through payload execution, with the branch
condition on each edge. Show where the sample does nothing, not just where it
acts:

```
entry
 └─ [CRT startup]
     └─ [main]
         ├─ [gate]        <-- condition, and what happens when it fails
         └─ [payload path]
```

### Key Functions
- **[name/address]**: [what it does]
  - **Benign explanation:** [the innocent reading, or "none" and why]

State the benign reading or its absence for every key function. This is what
makes a finding a verdict rather than an observation: testing an ntdll export's
first byte for `0xE9` and advancing 5 bytes has no innocent explanation, and
saying so is the conclusion. Note it too where an API *choice* carries intent,
for example preferring the `Nt*` forms over `VirtualAlloc`/`VirtualProtect`,
which skips the kernel32/kernelbase layer where most userland telemetry sits.

### Cryptographic / Configuration Deobfuscation
- **Algorithm**: [RC4 / custom XOR / AES-256-CBC / ...] — name the exact
  transform `decode_blob` was given; it echoes it back as `source.transform`.
  For AES-GCM decoded without a tag, say the result is unauthenticated.
- **Key / Salt**:
- **Blob location / length**: [address and size, as passed to `decode_blob`]
- **Decoded config**:
- **Run-written decoder**: a decode that ran a `custom` step is marked
  "run-written, unreviewed: <name> (<source_sha256[:12]>)". `write_report`
  warns for each succeeded custom decode in the case or any of its child cases
  that the report does not name by that hash prefix.

### Hypotheses
One row per hypothesis, from `hypotheses`. A `refuted` row belongs here: it is
the record that the question was asked and answered, and dropping it makes an
answered question look unasked.

| Hypothesis | Status | Confidence | Resolution / why the alternatives are out, or what blocks it |
| :--- | :--- | :--- | :--- |
| | | | |

An `open` hypothesis is reported as untested, never as a finding, with its
`blocked_by` (dynamic / key / budget / tooling) in the last column.

### Questions
The questions written down at the hypotheses step, revisited. A question
dropped from this table reads as one that was never asked.

| Question | Answered / Partial / Unresolved | Evidence, or what is missing |
| :--- | :--- | :--- |
| | | |

An unresolved question is scoped like an absence claim: name the phase or the
blocker (`blocked_by`) that left it open.

### Payload chain
One row per layer, from `lineage` (only when the sample has children). Every
finding elsewhere in this report names the layer it came from.

| Layer | SHA256 | Format | Method | Source (offset/va, length, transforms) | Verdict | Case |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 0 (this sample) | | pe | - | - | | |

A layer reached by a succeeded `custom` decode step marks it in the Source
column as "run-written, unreviewed: <name> (<source_sha256[:12]>)", the `custom`
step echoed in the lineage `source.transform`.

A layer with no verdict is an unrun phase: name it in LIMITS. BENIGN is not
available while one remains.

# MITRE ATT&CK MAPPING
| Tactic | Technique ID | Technique Name | Observed Artifact |
| :--- | :--- | :--- | :--- |
| | | | |

# DETECTION GUIDANCE
Ordered by fidelity, most actionable first. The last tier is mandatory.

**Defang every network indicator in this report**: `hxxp://`, `evil[.]com`,
`1[.]2[.]3[.]4`. This document is read in mail clients and ticket systems that
turn a live C2 URL into a click, and it leaves the isolated VM to get here. The
state keeps indicators undefanged on purpose - `rank_signals` matches on them
and `decode_blob` is aimed with them - so defanging is this document's job, at
the point of writing it.

`write_report` checks the defanged indicators, every IP and every hash against
the text artifacts of this case and its child layers, and warns about any that no
tool produced (`unverified_iocs` in `report_lint.json`). It warns rather than
refuses, because an IOC can be assembled by hand from pieces: when it is, say how
in the report. One with no source is a hallucination; remove it. An indicator
left undefanged outside the YARA rule is warned about too.

Vendor and CA domains (`microsoft.com`, `digicert.com`, …) are demoted by
`rank_signals` rather than dropped, and arrive with that noted in their
rationale. They belong in tier 4 unless you traced the sample actually using
one - living-off-the-land C2 through vendor infrastructure is real, which is
why they are still reported at all.

1. **Network**: [IPs, ports, domains, URI patterns]
2. **Behavioural**: [the actor's technique, which survives recompilation]
3. **Static**: [byte-level structure, section layout, blob shape]
4. **Weak, do not rely on**: [indicators too generic or too easily changed to
   publish]

Tier 4 is not optional. Case 002's weak tier was `IsDebuggerPresent`,
`OpenProcessToken`, and the `0x77`/`0x88` decode constants: all trivially changed
by the author or normal in CRT code. Naming them is how the ruleset stays quiet;
quietly promoting them to tier 2 is how it becomes noise.

# LIMITS OF THIS ANALYSIS
- **Coverage**: [N of M functions decompiled, `failed: K`] from `coverage.json`.
  Which cluster was covered, which was not.
- **Code outside functions**: [`control_flow_holes` from `coverage.json`:
  unresolved jumps in sample code, orphan and undefined code bytes, largest
  regions - or "scan did not run"]. Code there was never decompiled; an absence
  claim cannot cover it.
- **Phases not run**: [any phase that did not execute at all, and what that
  leaves unknown]
- **Inference vs recovery**: [which conclusions are inferred rather than
  recovered from the binary]
- **Identified but not analyzed**: [any component found and named but not traced]

Recovered facts and inferred facts must not read alike. Case 002 recovered the
C2 address from the decoded payload, but its Gh0st/Zegost family attribution came
from config *shape* alone and was not confirmed. No claim of absence ("no
persistence", "no C2", "no injection") may be made outside the coverage stated
here.

# VERDICT & NEXT STEPS
1. **Manual VM deep-dive needed?** [what to inspect in dnSpy/PEStudio/x64dbg and why]
2. **Suggested detection (YARA / IOCs)**: run every candidate rule through
   `yara_test(sha256, rule_text)` before it goes here, and say what the test
   returned. An untested rule is not a suggestion, it is a guess.
   - `compiled: false` -> it is not valid YARA. Do not publish it.
   - `compiled: true, matched: false` -> **the rule is wrong.** A detection
     written from this sample that does not fire on this sample is broken.
   - `compiled: true, matched: true` -> it fires. That proves it MATCHES; it
     says nothing about whether it is SPECIFIC, because it was tested against
     exactly one file. Run it again with `benign_corpus=True` and report
     "matched K of N clean files in C:/benign-corpus"; if `data.benign.error`
     came back, say it is untested against a benign corpus - the tier-4
     discipline above applies to your own rule too.
   The tested text is saved as `tool-logs/candidate_<hash>.yar` and crosses to
   the host, so quote that file rather than retyping the rule, and record the
   result in the state's `yara_rule` (`text`, `compiled`, `matched`,
   `rule_file`) so the deliverable is not a loose file nothing points at.
   `write_report` refuses a `yara` code block that is not that tested text,
   so an edit after the test means testing again.
3. **Recommended next steps**: [in priority order]
