# Behavior Hypotheses Methodology

Goal: after indicators and ranking, before deep code analysis, turn the
highest-ranked signals into testable hypotheses about what the sample does.

Cross-link the top signals from `rank_signals_tool`: strings, imports,
`mitre_attack_mappings`, and YARA matches. Group signals that point at the same
behavior (e.g. a `WriteProcessMemory` import plus a decoy-process string both
suggest process injection) into one candidate hypothesis.

For each hypothesis record:
- `title` - the candidate behavior in one line.
- `confidence` - `high` / `medium` / `low`, per the quality gate below.
- `evidence` - the specific artifacts that support it (cite the artifact, not a
  paraphrase, e.g. "import: VirtualAllocEx", "yara: rule Injection_Generic").
- `alternatives` - competing, equally plausible explanations for the same
  evidence (benign tooling, false positive, a different technique).
- `verification_tasks` - what to look for in decompilation to confirm or refute
  it (a specific function, parameter, or code path).
- `status` - `open` at formation, always. A hypothesis is formed here, BEFORE
  decompilation, which is the right order (it is what aims the decompiler) and
  means every confidence on this page rests on imports and strings alone.
- `resolution` - empty at formation. Filled in when the status changes.
- `blocked_by` - empty at formation. Set it only on a hypothesis you leave
  `open`, naming what static analysis could not get past.

Quality gate: no `high`-confidence hypothesis without at least two INDEPENDENT
evidence anchors - an import AND a string, or capa AND YARA. Two facets of the
same signal (e.g. two strings from the same blob) do not count as independent.
Hypotheses with a single anchor are at most `medium`.

Persist a `hypotheses` patch (schema fields only) via `update_state`. Deep code
analysis then targets the `verification_tasks` of the top-ranked hypotheses
first, rather than reading the binary top to bottom.

## Closing a hypothesis

A hypothesis is not finished when it is formed. Nothing on this page can raise
or lower a confidence, because nothing on this page has read any code yet - so
a hypothesis left `open` reaches the report carrying a confidence derived from
imports and strings, no matter what the decompiler later found.

Before the report, every hypothesis must be either:

- `confirmed` - a traced function bears it out. Say which function and what in
  it, in `resolution`, and say why each `alternatives` entry is ruled out. An
  alternative you cannot rule out is not ruled out: keep the hypothesis
  `open` or lower its confidence to `medium`.
- `refuted` - the code contradicts it, or the `verification_tasks` were checked
  and found nothing. `resolution` says which task was checked and what was
  there instead. **A refuted hypothesis stays in the state.** It is the record
  that the question was asked and answered, and deleting it turns a checked
  question into an unasked one.
- `open` - honestly untested, because the budget ran out or the code was not
  covered. Report it as an untested hypothesis, never as a finding, and scope
  it to `coverage.json` like any other absence claim. Set `blocked_by`:
  - `dynamic` - only running the sample answers it (a value computed from the
    environment, a server response, a payload fetched at runtime);
  - `key` - the answer sits behind a key or seed you could not recover;
  - `budget` - the code that answers it exists but was not read in time;
  - `tooling` - a tool failed or does not cover it (a decompiler gave up, an
    unsupported format).

  An open hypothesis with a blocker is an honest handoff; the `dynamic` ones are
  the work list for a later detonation. One with no blocker is a question
  nobody went back to, and `pull_report` says which.

**Actively look for the disconfirming evidence.** `verification_tasks` are
framed as "confirm or refute" and the refute half is the one that gets skipped.
A `high`-confidence hypothesis whose verification found nothing is a `refuted`
hypothesis, not a `high`-confidence one with a gap.

`pull_report` names every hypothesis still `open`, and every `confirmed` or
`refuted` one with no `resolution`.
