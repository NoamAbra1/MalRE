"""Typed model for the shared ``AnalysisState`` (refined from the workflow draft).

Using a pydantic model (rather than a hand-written JSON Schema) gives us one
source of truth: the model validates tool patches in code, and its generated
JSON Schema is committed to ``core/state/analysis_state.schema.json`` for
non-Python consumers. A test asserts the two stay in sync.

Notable refinements vs. the draft:
  * ``mitre_att&ck_mappings`` -> ``mitre_attack_mappings`` (``&`` is an invalid
    identifier and awkward in JSON tooling);
  * a reserved ``dynamic_analysis`` block so the future detonation phase slots in
    without a breaking schema change.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field, model_validator

# The supervisor pipeline's phases, in order. Enumerated so a typo is refused
# rather than becoming a new stage nobody notices: `current_stage` had no
# vocabulary at all, so an engagement finishing at "INITIALIZATION" was
# indistinguishable from one that had genuinely not started.
Stage = Literal[
    "INITIALIZATION",
    "TRIAGE",
    "INDICATORS",
    "HYPOTHESES",
    "CODE_ANALYSIS",
    "REPORTING",
    "COMPLETE",
]
STAGES: frozenset[str] = frozenset(Stage.__args__)

# Reaching one of these is what "the engagement finished" means. pull_report
# warns when it is asked for a report from any other stage.
TERMINAL_STAGES: frozenset[str] = frozenset({"COMPLETE"})


class _Model(BaseModel):
    model_config = {"extra": "forbid"}


class Hashes(_Model):
    md5: str = ""
    sha1: str = ""
    sha256: str = ""
    # Import-table hash: the standard family-clustering datapoint, from peinfo.
    imphash: str = ""
    # ssdeep-compatible fuzzy hash. Empty unless ppdeep is installed on the VM,
    # and hash_helper used to compute it only for parse_hash to drop it.
    ssdeep: str = ""


class SampleMetadata(_Model):
    filename: str = ""
    hashes: Hashes = Field(default_factory=Hashes)
    file_type: str = ""
    architecture: str = ""
    is_dotnet: bool = False
    # peinfo_helper computed and shipped these; parse() used to drop them on
    # arrival. image_base is what turns an absolute VA into a file offset for
    # decode_blob; has_embedded_signature cross-checks triage's sigcheck verdict,
    # and a disagreement between the two is itself a signal.
    image_base: int = 0
    has_embedded_signature: bool = False
    # Whole-file size in bytes. It was computed by hash_helper, dropped by
    # parse_hash, and recorded nowhere else in the pipeline.
    file_size: int = 0
    # FILE_HEADER.TimeDateStamp rendered as UTC, or "" when it is zeroed or
    # absurd - which packers commonly leave behind. Never a guessed date.
    compile_timestamp: str = ""
    # Leaks build paths and usernames; one of the highest-value single strings
    # in a sample.
    pdb_path: str = ""
    # VERSIONINFO strings. A CompanyName of "Microsoft Corporation" on an
    # unsigned binary is cheap attribution signal.
    version_info: dict[str, str] = Field(default_factory=dict)
    # The section AddressOfEntryPoint lands in. An entry point outside .text is
    # a packer tell.
    entry_point_section: str = ""
    # The Rich header's checksum: the MSVC build fingerprint, used like imphash
    # as a clustering key. Ghidra already read this and the host never saw it.
    rich_header_checksum: str = ""


class TriageResults(_Model):
    is_signed: bool = False
    signature_status: str = ""
    # The certificate's signer, from sigcheck. Without it the report template's
    # "Spoofed" verdict is unreachable: a look-alike publisher is indistinguishable
    # from a real CA when only Verified: is read.
    publisher: str = ""
    signing_date: str = ""
    compiler: str = ""
    packer_detected: str = ""
    # Every DIE detection, in DIE's own rendering ("Packer: UPX(4.0)"), with the
    # version and confidence detail. compiler/packer_detected keep only the first
    # per category, so a sample DIE reports as both an installer and a packer
    # used to lose the second entirely.
    detections: list[str] = Field(default_factory=list)
    # An installer or SFX DIE named ("Installer: Nullsoft Scriptable Install
    # System"). Not packing: the code is a stock engine, the payload sits in the
    # overlay or resources.
    wrapper_detected: str = ""
    is_packed: bool = False
    entropy: float | None = None
    # Highest entropy of any executable PE section; None for non-PE input or when
    # pefile could not read the sections. is_packed is decided on this, not on the
    # whole file, so a compressed overlay or resource does not read as packing.
    code_entropy: float | None = None
    # "native" | "dotnet" - which decompiler the sample routes to. Defaults to ""
    # rather than "native": an unset routing must not read as a decision triage
    # never made, or a managed sample silently goes to Ghidra.
    routing: str = ""


class ExtractedStrings(_Model):
    urls: list[str] = Field(default_factory=list)
    ips: list[str] = Field(default_factory=list)
    registry_paths: list[str] = Field(default_factory=list)
    commands: list[str] = Field(default_factory=list)
    # Scheme-less hosts. A C2 stored as "evil.top" with the scheme concatenated
    # at runtime matched none of the four original regexes.
    domains: list[str] = Field(default_factory=list)
    # Drive, UNC and %VAR%-rooted paths - the report's "Dropped files / paths".
    file_paths: list[str] = Field(default_factory=list)
    # Kernel-namespace object names (Global\ / Local\). The report template has
    # a Mutex slot; nothing could fill it.
    mutexes: list[str] = Field(default_factory=list)
    named_pipes: list[str] = Field(default_factory=list)
    # The report template's User-Agents slot, likewise unfillable before this.
    user_agents: list[str] = Field(default_factory=list)
    # A ransom note's contact address, or an exfiltration target.
    emails: list[str] = Field(default_factory=list)
    # Candidate encoded blobs, as an input to decode_blob.
    base64_blobs: list[str] = Field(default_factory=list)
    pdb_paths: list[str] = Field(default_factory=list)
    # Indicators that appear ONLY in FLOSS output, i.e. ones the sample had
    # obfuscated. run() tagged every line with its source and parse() used to
    # discard the tag, recording a decoded C2 identically to a plaintext one -
    # yet a deobfuscated indicator is almost never a false positive.
    deobfuscated_only: list[str] = Field(default_factory=list)
    # Hex VAs of the functions FLOSS decoded or built strings in - where to aim
    # ghidra_function to read the obfuscation routine itself.
    deobfuscation_functions: list[str] = Field(default_factory=list)


class AttackMapping(_Model):
    tactic: str = ""
    technique_id: str = ""
    technique_name: str = ""
    artifact: str = ""


class YaraMatch(_Model):
    rule: str = ""
    # From the rule's own meta (yara -m). "" where the rule declares none, which
    # is every vendored third-party rule - absent must not read as "low".
    severity: str = ""
    # File offsets from yara -s. These are the handoff into decode_blob.
    offsets: list[int] = Field(default_factory=list)
    # The $string that matched at offsets[i], so "$aes_sbox at 0x..." is citable.
    identifiers: list[str] = Field(default_factory=list)
    # Matches past the per-rule cap; a table rule can match thousands of times.
    offsets_truncated: int = 0


class CapaMatch(_Model):
    rule: str = ""
    namespace: str = ""
    # Absolute VAs, hex, in the form ghidra_function accepts.
    addresses: list[str] = Field(default_factory=list)


class AnomalousSection(_Model):
    name: str = ""
    # Every rule that fired, not just the first: ".xdata flagged" is not a
    # citable finding, "entropy 7.9 in a section with no raw data" is.
    reasons: list[str] = Field(default_factory=list)
    entropy: float | None = None


class ResourceEntry(_Model):
    type: str = ""
    name: str = ""
    lang: int | None = None
    # File offset, the form decode_blob and extract_child take. None when the
    # resource's RVA maps to no file bytes.
    offset: int | None = None
    size: int = 0
    entropy: float | None = None
    sha256: str = ""
    # The declared extent leaves the file, so nothing was read or hashed.
    out_of_bounds: bool = False


class MbcMapping(_Model):
    objective: str = ""
    behavior: str = ""
    id: str = ""
    artifact: str = ""


class Indicators(_Model):
    suspicious_apis: list[str] = Field(default_factory=list)
    blacklisted_imports: list[str] = Field(default_factory=list)
    extracted_strings: ExtractedStrings = Field(default_factory=ExtractedStrings)
    mitre_attack_mappings: list[AttackMapping] = Field(default_factory=list)
    # The wrappers returned these as top-level patch keys, which extra="forbid"
    # rejected - so a YARA match, an MBC mapping and the whole capability vector
    # survived only as a JSON file on the VM and never reached the report.
    yara_matches: list[YaraMatch] = Field(default_factory=list)
    mbc_mappings: list[MbcMapping] = Field(default_factory=list)
    capa_capabilities: list[str] = Field(default_factory=list)
    capa_matches: list[CapaMatch] = Field(default_factory=list)
    capabilities: dict[str, list[str]] = Field(default_factory=dict)
    anomalous_sections: list[AnomalousSection] = Field(default_factory=list)
    # A malicious DLL is defined by its exports, and export-forwarding is a
    # proxy-DLL technique; a DLL sample used to yield no export data at all.
    exports: list[str] = Field(default_factory=list)
    # DLL -> the imports it supplied, an ordinal-only import kept as "#<n>".
    # The flat lists above cannot attribute an import to its library, and an
    # unnamed ordinal import has no other record at all.
    imports_by_dll: dict[str, list[str]] = Field(default_factory=dict)
    # Callback VAs that run BEFORE the entry point: anti-debug and early
    # execution. Ghidra extracted these; the host was blind to them.
    tls_callbacks: list[str] = Field(default_factory=list)
    # Resource types present. RT_RCDATA is where encrypted payloads hide.
    resources: list[str] = Field(default_factory=list)
    # One entry per resource, with its extent: an RT_RCDATA payload no longer
    # has to be found by entropy windows.
    resource_entries: list[ResourceEntry] = Field(default_factory=list)
    # {offset, size} of the bytes past the last section - where droppers stash
    # payloads, and the offset decode_blob needs. Absent when there are none.
    overlay: dict = Field(default_factory=dict)


class Hypothesis(_Model):
    title: str = ""
    confidence: str = ""  # high|medium|low
    evidence: list[str] = Field(default_factory=list)
    alternatives: list[str] = Field(default_factory=list)
    verification_tasks: list[str] = Field(default_factory=list)
    # Hypotheses were write-once. Formation, evidence, alternatives and
    # verification_tasks were all specified and nothing said what happens to a
    # hypothesis afterwards, so a `high`-confidence one formed from imports
    # alone reached the final report unrevised after decompilation found nothing
    # supporting it. `open` until a traced function bears on it.
    status: Literal["open", "confirmed", "refuted"] = "open"
    # What closed it, and why the `alternatives` are out. Those are required at
    # formation and were never resolved anywhere: the report template's
    # benign-explanation rule applies per key function, not per hypothesis, so
    # the two disciplines never met.
    resolution: str = ""
    # Why an `open` one is still open: the static question it cannot answer
    # names the phase that can, which is the dynamic phase's handoff list.
    blocked_by: Literal["", "dynamic", "key", "budget", "tooling"] = ""


class CodeAnalysis(_Model):
    entry_point_analysis: str = ""
    key_functions: list[str] = Field(default_factory=list)
    obfuscation_routines_identified: bool = False
    decompiled_pseudo_code_snippets: list[str] = Field(default_factory=list)
    # "<name> @ <entry_addr>" for functions the decompiler gave up on. Non-empty means
    # the call graph is incomplete, so an absence of evidence is not evidence of absence.
    skipped_functions: list[str] = Field(default_factory=list)
    # Decompilation is now a ranked subset, so an absence claim is only as good as
    # this. Empty means the index has not run; it never means "full coverage".
    coverage: dict = Field(default_factory=dict)
    # Sample-origin functions actually read, not merely decompiled. pull_report
    # names the difference: case 001 decompiled all 20 with failed: 0 and still
    # reported two of them as "NOT FOUND" because nothing opened the .c files.
    traced_functions: list[str] = Field(default_factory=list)


class Verdict(_Model):
    # The report template's rule made a field: five real cases reached COMPLETE
    # with the verdict living only inside critical_alerts prose, so nothing could
    # read it back and nothing could refuse a COMPLETE that had none.
    label: Literal["", "MALICIOUS", "SUSPICIOUS", "BENIGN"] = ""
    confidence: Literal["", "high", "medium", "low"] = ""
    # One line per anchor, each traced to code or decoded data. Independence is
    # the analyst's to argue in the text; the count is checked here.
    anchors: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _malicious_needs_two_anchors(self):
        if self.label == "MALICIOUS" and len(self.anchors) < 2:
            raise ValueError(
                "MALICIOUS needs at least two independent anchors of intent "
                f"(99-report-template.md); got {len(self.anchors)}"
            )
        return self


class YaraRule(_Model):
    # The rule yara_test ran, as it was run. Mirrors yara_test's result so the
    # state can say whether the report's detection rule was ever proven to fire.
    text: str = ""
    compiled: bool = False
    matched: bool = False
    rule_file: str = ""


SampleFormat = Literal["pe", "sc32", "sc64"]


class ChildSource(_Model):
    va: int | None = None
    offset: int | None = None
    length: int | None = None
    transforms: list[dict] = Field(default_factory=list)


class ParentLink(_Model):
    sha256: str
    case: str
    method: Literal["decode", "upx"]
    source: ChildSource = Field(default_factory=ChildSource)


class ChildLink(_Model):
    sha256: str
    case: str
    format: SampleFormat
    method: Literal["decode", "upx"]
    source: ChildSource = Field(default_factory=ChildSource)


class Lineage(_Model):
    # Written only by extract_child / upx_unpack; update_state refuses it, so the
    # chain of custody is never the model's to edit. A root sample is a "pe".
    format: SampleFormat = "pe"
    # Where execution starts in a shellcode layer; meaningless for a PE.
    entry: int = 0
    parent: ParentLink | None = None
    children: list[ChildLink] = Field(default_factory=list)


class AnalysisState(_Model):
    sample_metadata: SampleMetadata = Field(default_factory=SampleMetadata)
    triage_results: TriageResults = Field(default_factory=TriageResults)
    indicators: Indicators = Field(default_factory=Indicators)
    hypotheses: list[Hypothesis] = Field(default_factory=list)
    code_analysis: CodeAnalysis = Field(default_factory=CodeAnalysis)
    # Reserved for the future dynamic-analysis phase; empty in v1.
    dynamic_analysis: dict = Field(default_factory=dict)
    current_stage: Stage = "INITIALIZATION"
    critical_alerts: list[str] = Field(default_factory=list)
    verdict: Verdict = Field(default_factory=Verdict)
    yara_rule: YaraRule = Field(default_factory=YaraRule)
    lineage: Lineage = Field(default_factory=Lineage)


def schema_json() -> str:
    """The canonical, stable JSON Schema string for AnalysisState."""
    import json

    return json.dumps(AnalysisState.model_json_schema(), indent=2, sort_keys=True) + "\n"


if __name__ == "__main__":  # regenerate the committed schema file
    import pathlib

    out = pathlib.Path(__file__).resolve().parents[1] / "state" / "analysis_state.schema.json"
    out.write_text(schema_json(), encoding="utf-8")
    print(f"wrote {out}")
