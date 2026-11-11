from pathlib import Path

import pytest
from pydantic import ValidationError

from core.runner.state import STAGES, AnalysisState, Hypothesis, Verdict, schema_json

SCHEMA_FILE = Path(__file__).resolve().parents[1] / "core" / "state" / "analysis_state.schema.json"


def test_empty_state_has_sane_defaults():
    s = AnalysisState()
    assert s.current_stage == "INITIALIZATION"
    assert s.dynamic_analysis == {}  # reserved, empty in v1
    assert s.hypotheses == []


def test_hypothesis_round_trips():
    h = Hypothesis(
        title="Process injection via VirtualAllocEx",
        confidence="high",
        evidence=["import: VirtualAllocEx", "string: cmd.exe /c"],
        alternatives=["Legitimate remote debugging tool"],
        verification_tasks=["Confirm CreateRemoteThread target in decompilation"],
    )
    s = AnalysisState(hypotheses=[h])
    assert s.hypotheses[0].title == "Process injection via VirtualAllocEx"
    assert s.hypotheses[0].confidence == "high"
    assert s.hypotheses[0].evidence == ["import: VirtualAllocEx", "string: cmd.exe /c"]
    assert s.hypotheses[0].alternatives == ["Legitimate remote debugging tool"]
    assert s.hypotheses[0].verification_tasks == [
        "Confirm CreateRemoteThread target in decompilation"
    ]


def test_partial_patch_validates():
    s = AnalysisState(
        triage_results={"is_packed": True, "entropy": 7.8, "compiler": ".NET"},
        indicators={
            "blacklisted_imports": ["VirtualAllocEx", "WriteProcessMemory"],
            "mitre_attack_mappings": [
                {"tactic": "Defense Evasion", "technique_id": "T1140",
                 "technique_name": "Deobfuscate/Decode", "artifact": "XOR loop"}
            ],
        },
    )
    assert s.triage_results.is_packed is True
    assert s.indicators.mitre_attack_mappings[0].technique_id == "T1140"


def test_unknown_field_is_rejected():
    with pytest.raises(ValidationError):
        AnalysisState(triage_results={"is_haunted": True})


def test_committed_schema_is_in_sync_with_model():
    # If this fails: run `python -m core.runner.state` to regenerate the schema.
    assert SCHEMA_FILE.read_text(encoding="utf-8") == schema_json()


def test_code_analysis_accepts_a_coverage_block():
    from core.runner.state import AnalysisState

    state = AnalysisState.model_validate(
        {"code_analysis": {"coverage": {"total": 2326, "decompiled": 80,
                                        "not_decompiled": 2245, "failed": 1}}}
    )
    assert state.code_analysis.coverage["total"] == 2326


def test_code_analysis_coverage_defaults_to_empty():
    from core.runner.state import AnalysisState

    assert AnalysisState().code_analysis.coverage == {}


# --- every wrapper patch must be persistable ------------------------------- #
#
# The state is the only thing the report is rendered from, so a tool patch that
# update_state rejects is a finding that never reaches the analyst. extra="forbid"
# makes that a hard error rather than a silent drop, and these are the keys the
# wrappers actually return.

def test_indicators_accepts_the_capa_and_yara_keys():
    s = AnalysisState.model_validate(
        {"indicators": {
            "capa_capabilities": ["host-interaction/process/inject"],
            "mbc_mappings": [
                {"objective": "Defense Evasion", "behavior": "Obfuscated Files",
                 "id": "B0001.001", "artifact": "encode data using XOR"}
            ],
        }}
    )
    assert s.indicators.mbc_mappings[0].id == "B0001.001"
    assert s.indicators.capa_capabilities == ["host-interaction/process/inject"]


def test_indicators_accepts_the_peinfo_keys():
    s = AnalysisState.model_validate(
        {"indicators": {
            "capabilities": {"process_injection": ["VirtualAllocEx"]},
        }}
    )
    assert s.indicators.capabilities["process_injection"] == ["VirtualAllocEx"]


def test_sample_metadata_accepts_is_dotnet():
    assert AnalysisState.model_validate({"sample_metadata": {"is_dotnet": True}}) \
        .sample_metadata.is_dotnet is True


def test_triage_results_accepts_routing():
    assert AnalysisState.model_validate({"triage_results": {"routing": "dotnet"}}) \
        .triage_results.routing == "dotnet"


def test_routing_defaults_to_empty_not_native():
    # "" means nobody decided. Defaulting to "native" would assert a routing the
    # triage step never made, and a managed sample would then be sent to Ghidra.
    assert AnalysisState().triage_results.routing == ""


def test_indicators_accepts_structured_yara_and_capa_matches():
    s = AnalysisState.model_validate(
        {"indicators": {
            "yara_matches": [
                {"rule": "Heur_Persistence_Run_Key", "severity": "medium",
                 "offsets": [6699, 8192]}
            ],
            "capa_matches": [
                {"rule": "encode data using XOR",
                 "namespace": "data-manipulation/encoding/xor",
                 "addresses": ["0x401000"]}
            ],
        }}
    )
    assert s.indicators.yara_matches[0].offsets == [6699, 8192]
    assert s.indicators.capa_matches[0].addresses == ["0x401000"]


def test_anomalous_sections_carry_the_reason_they_were_flagged():
    # A13: a bare name told the analyst ".xdata" and nothing about which of the
    # three rules fired or what the entropy was, so the finding was not citable.
    s = AnalysisState.model_validate(
        {"indicators": {"anomalous_sections": [
            {"name": ".evil", "reasons": ["raw_size 0 with virtual_size 5000",
                                          "entropy 7.9 > 7.2"], "entropy": 7.9}
        ]}}
    )
    assert s.indicators.anomalous_sections[0].reasons[0].startswith("raw_size 0")


def test_sample_metadata_accepts_the_fields_peinfo_already_ships():
    s = AnalysisState.model_validate(
        {"sample_metadata": {"architecture": "x64", "image_base": 5368709120,
                             "has_embedded_signature": True}}
    )
    assert s.sample_metadata.image_base == 5368709120
    assert s.sample_metadata.has_embedded_signature is True


def test_indicators_accepts_exports():
    s = AnalysisState.model_validate({"indicators": {"exports": ["ServiceMain"]}})
    assert s.indicators.exports == ["ServiceMain"]


# ---------------------------------------------------------------------------
# A26/A27/A29: the hypothesis lifecycle
# ---------------------------------------------------------------------------

def test_a_new_hypothesis_starts_open():
    # Write-once was the defect: a high-confidence hypothesis formed from
    # imports alone reached the final report unrevised after decompilation
    # found nothing supporting it.
    h = Hypothesis(title="process injection")
    assert h.status == "open"
    assert h.resolution == ""


@pytest.mark.parametrize("status", ["open", "confirmed", "refuted"])
def test_the_three_lifecycle_states_validate(status):
    assert Hypothesis(title="t", status=status).status == status


@pytest.mark.parametrize(
    "status", ["OPEN", "confirm", "rejected", "true", "", "maybe", None, 1]
)
def test_an_unenumerated_status_is_refused(status):
    # A typo silently becoming a new state is how a lifecycle stops being one.
    with pytest.raises(ValidationError):
        Hypothesis(title="t", status=status)


@pytest.mark.parametrize("blocked_by", ["", "dynamic", "key", "budget", "tooling"])
def test_the_blockers_validate(blocked_by):
    assert Hypothesis(title="t", blocked_by=blocked_by).blocked_by == blocked_by


@pytest.mark.parametrize("blocked_by", ["Dynamic", "time", "unknown", None])
def test_an_unenumerated_blocker_is_refused(blocked_by):
    with pytest.raises(ValidationError):
        Hypothesis(title="t", blocked_by=blocked_by)


def test_a_resolution_can_record_why_the_alternatives_were_ruled_out():
    h = Hypothesis(
        title="process injection",
        status="confirmed",
        alternatives=["a debugger helper", "a crash handler"],
        resolution="traced FUN_401000: writes then flips to RWX and jumps; "
                   "neither alternative writes into another process",
    )
    assert "neither alternative" in h.resolution


# ---------------------------------------------------------------------------
# A25: current_stage is enumerated; next_agent is gone
# ---------------------------------------------------------------------------

def test_current_stage_defaults_to_initialization():
    assert AnalysisState().current_stage == "INITIALIZATION"


@pytest.mark.parametrize("stage", sorted(STAGES))
def test_every_enumerated_stage_validates(stage):
    assert AnalysisState(current_stage=stage).current_stage == stage


@pytest.mark.parametrize(
    "stage", ["initialization", "Triage", "DONE", "", "REPORTING ", None, 3]
)
def test_an_unenumerated_stage_is_refused(stage):
    # The defect A25 names: no enumerated values, so an engagement finishing at
    # INITIALIZATION was indistinguishable from a typo, and nothing noticed.
    with pytest.raises(ValidationError):
        AnalysisState(current_stage=stage)


def test_the_stage_vocabulary_matches_the_documented_pipeline():
    # The stages are the supervisor pipeline's steps. If the pipeline gains a
    # phase and this set does not, the schema silently refuses the new stage.
    assert "TRIAGE" in STAGES
    assert "INDICATORS" in STAGES
    assert "HYPOTHESES" in STAGES
    assert "CODE_ANALYSIS" in STAGES
    assert "REPORTING" in STAGES
    assert "COMPLETE" in STAGES


def test_next_agent_is_gone():
    # Deleted rather than enumerated: agent names are an adapter concern, and a
    # CLI-agnostic core cannot enumerate them - which is exactly why the field
    # stayed decorative. extra="forbid" makes the removal loud.
    with pytest.raises(ValidationError):
        AnalysisState(next_agent="Triage_Agent")


def test_complete_is_the_only_terminal_stage():
    from core.runner.state import TERMINAL_STAGES

    assert TERMINAL_STAGES == frozenset({"COMPLETE"})
    assert TERMINAL_STAGES <= STAGES


# ---------------------------------------------------------------------------
# The verdict is a schema field, not report prose
# ---------------------------------------------------------------------------
#
# Five real cases reached COMPLETE with the verdict living only inside
# critical_alerts strings, so nothing downstream could read it and nothing
# could refuse a COMPLETE that had none.

def test_the_verdict_starts_unset():
    v = AnalysisState().verdict
    assert v.label == ""
    assert v.confidence == ""
    assert v.anchors == []


@pytest.mark.parametrize("label", ["SUSPICIOUS", "BENIGN"])
def test_the_report_template_verdicts_validate(label):
    assert Verdict(label=label).label == label


@pytest.mark.parametrize(
    "label", ["malicious", "Malicious", "UNKNOWN", "CLEAN", "INCONCLUSIVE", None, 1]
)
def test_an_unenumerated_verdict_is_refused(label):
    with pytest.raises(ValidationError):
        Verdict(label=label)


@pytest.mark.parametrize("confidence", ["high", "medium", "low"])
def test_the_three_confidence_levels_validate(confidence):
    assert Verdict(confidence=confidence).confidence == confidence


@pytest.mark.parametrize("confidence", ["High", "certain", "0.9", None, 1])
def test_an_unenumerated_confidence_is_refused(confidence):
    with pytest.raises(ValidationError):
        Verdict(confidence=confidence)


def test_malicious_needs_two_anchors():
    # The report template's rule: two independent anchors of intent. The count
    # is checkable; independence is the analyst's to argue in the anchor text.
    with pytest.raises(ValidationError):
        Verdict(label="MALICIOUS", anchors=["decoded C2 config at 0x412000"])


def test_malicious_with_two_anchors_validates():
    v = Verdict(
        label="MALICIOUS",
        confidence="high",
        anchors=["decoded C2 config at 0x412000", "traced injection FUN_004012ca"],
    )
    assert len(v.anchors) == 2


def test_the_tested_yara_rule_has_a_home_in_the_state():
    # The rule is the report's main detection deliverable. It existed only as a
    # loose candidate_*.yar in tool-logs, with nothing tying the state to it.
    s = AnalysisState(yara_rule={
        "text": 'rule x { strings: $a = "MZ" condition: $a }',
        "compiled": True,
        "matched": True,
        "rule_file": "C:/cases/001-aaaaaaaaaaaa/tool-logs/candidate_0b7a313df95cff3b.yar",
    })
    assert s.yara_rule.matched is True
    assert s.yara_rule.rule_file.endswith(".yar")


def test_the_yara_rule_defaults_to_untested():
    r = AnalysisState().yara_rule
    assert r.text == ""
    assert r.compiled is False
    assert r.matched is False


def test_lineage_defaults_to_a_childless_pe():
    assert AnalysisState().lineage.model_dump() == {
        "format": "pe", "entry": 0, "parent": None, "children": []}


def test_lineage_holds_a_parent_and_children():
    s = AnalysisState(lineage={
        "format": "sc64", "entry": 16,
        "parent": {"sha256": "a" * 64, "case": "001-aaaaaaaaaaaa", "method": "decode",
                   "source": {"offset": 0, "length": 32, "transforms": [{"xor": "ff"}]}},
        "children": [{"sha256": "b" * 64, "case": "003-bbbbbbbbbbbb", "format": "pe",
                      "method": "upx", "source": {}}],
    })
    assert s.lineage.parent.method == "decode" and s.lineage.children[0].format == "pe"


@pytest.mark.parametrize("lineage", [
    {"format": "elf"},
    {"parent": {"sha256": "a" * 64, "case": "x", "method": "detonate"}},
    {"children": [{"sha256": "b" * 64, "case": "x", "format": "pe", "method": "upx",
                   "source": {"key": "ff"}}]},
])
def test_lineage_refuses_an_unknown_value(lineage):
    with pytest.raises(ValidationError):
        AnalysisState(lineage=lineage)
