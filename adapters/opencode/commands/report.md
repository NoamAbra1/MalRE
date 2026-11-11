---
description: Render the final threat-intel report for a sample from its current analysis state, then pull text artifacts to the host.
agent: supervisor
---

Produce the final report for the sample with sha256 `$1`.

1. `malware_analyzer_read_state($1)` to load accumulated findings.
2. Fill every section of `core/methodology/99-report-template.md` (read it first).
   Use only what the state and case artifacts support; mark gaps as "not
   determined" rather than guessing.
3. `malware_analyzer_write_report($1, markdown)` to store it as the case's
   `REPORT.md` and mark the case `COMPLETE` - it refuses until `verdict.label`
   is set in the state, and refuses a verdict line or YARA block that
   contradicts the state. Resolve every entry in its `warnings` (IOCs no tool
   produced, undefanged indicators) and write again.
4. `malware_analyzer_pull_report($1)` to copy the case's TEXT artifacts to the
   host, and tell the user where they landed.

Include a confidence level and explicit caveats (packing, dynamic API
resolution, routines not statically recovered).
