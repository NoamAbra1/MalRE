"""Tests for the capa + yara tool wrappers.

Covers:
  - build_capa_argv / build_yara_argv pass the safety guardrail
  - parse_capa: string ATT&CK format, object ATT&CK format (parametrized), invalid JSON
  - parse_capa: string MBC format, object MBC format (parametrized), empty/no-mbc cases
  - parse_yara: multi-line output with blanks, dedup, sorting
  - run(): patch returned and raw logs written to case.tool_logs
"""

import json

import pytest

from tests.conftest import FakeTransport, FakeCase, make_cfg, SAMPLE
from core.runner.validate import assert_safe_command
from core.runner.tools.capa_yara import (
    build_capa_argv,
    build_yara_argv,
    parse_capa,
    parse_yara,
    run,
)

VM_YARA_RULES = "C:/agent-helpers/yara"


@pytest.fixture
def cfg():
    return make_cfg(vm_yara_rules=VM_YARA_RULES)


@pytest.fixture
def case():
    return FakeCase()


@pytest.fixture
def sample_path():
    return SAMPLE


# --- Guardrail tests ---

def test_build_capa_argv_passes_guardrail(cfg, sample_path):
    argv = build_capa_argv(cfg, sample_path)
    assert_safe_command("capa", argv, sample_path)


def test_build_yara_argv_passes_guardrail(cfg, sample_path):
    argv = build_yara_argv(cfg, sample_path)
    assert_safe_command("yara", argv, sample_path)


def test_build_capa_argv_shape(cfg, sample_path):
    argv = build_capa_argv(cfg, sample_path)
    assert argv == ["capa.exe", "-j", sample_path]


def test_build_yara_argv_shape(cfg, sample_path):
    argv = build_yara_argv(cfg, sample_path)
    assert argv == ["yara64.exe", "-s", "-m", f"{VM_YARA_RULES}/index.yar", sample_path]


# --- parse_capa: ATT&CK format parametrization ---

_STRING_ATTACK_ENTRY = "Defense Evasion::Deobfuscate/Decode Files or Information [T1140]"
_OBJECT_ATTACK_ENTRY = {
    "tactic": "Defense Evasion",
    "technique": "Deobfuscate/Decode Files or Information",
    "id": "T1140",
}

ATTACK_ENTRY_CASES = [
    pytest.param(
        _STRING_ATTACK_ENTRY,
        id="string-format",
    ),
    pytest.param(
        _OBJECT_ATTACK_ENTRY,
        id="object-format",
    ),
]


def _make_capa_json(attack_entry) -> str:
    return json.dumps({
        "rules": {
            "decode obfuscated strings": {
                "meta": {
                    "att&ck": [attack_entry],
                    "namespace": "anti-analysis/obfuscation/string-encoding",
                }
            }
        }
    })


@pytest.mark.parametrize("attack_entry", ATTACK_ENTRY_CASES)
def test_parse_capa_attack_entry(attack_entry):
    stdout = _make_capa_json(attack_entry)
    result = parse_capa(stdout)

    mappings = result["indicators"]["mitre_attack_mappings"]
    assert len(mappings) == 1

    m = mappings[0]
    assert m["technique_id"] == "T1140"
    assert m["tactic"] == "Defense Evasion"
    assert "Deobfuscate" in m["technique_name"]
    assert m["artifact"] == "decode obfuscated strings"


@pytest.mark.parametrize("attack_entry", ATTACK_ENTRY_CASES)
def test_parse_capa_newer_attack_key(attack_entry):
    # capa newer versions use "attack" instead of "att&ck"
    stdout = json.dumps({
        "rules": {
            "decode obfuscated strings": {
                "meta": {
                    "attack": [attack_entry],
                    "namespace": "anti-analysis/obfuscation",
                }
            }
        }
    })
    result = parse_capa(stdout)
    mappings = result["indicators"]["mitre_attack_mappings"]
    assert len(mappings) == 1
    assert mappings[0]["technique_id"] == "T1140"


def test_parse_capa_capabilities_collected(cfg):
    stdout = json.dumps({
        "rules": {
            "rule-a": {"meta": {"namespace": "ns/a", "att&ck": []}},
            "rule-b": {"meta": {"namespace": "", "att&ck": []}},
        }
    })
    result = parse_capa(stdout)
    caps = result["indicators"]["capa_capabilities"]
    # rule-a has namespace "ns/a"; rule-b falls back to rule name
    assert "ns/a" in caps
    assert "rule-b" in caps


def test_parse_capa_invalid_json_returns_empty():
    result = parse_capa("this is not json {{{{")
    assert result == {
        "indicators": {
            "mitre_attack_mappings": [],
            "capa_capabilities": [],
            "mbc_mappings": [],
            "capa_matches": [],
        }
    }


def test_parse_capa_empty_string_returns_empty():
    result = parse_capa("")
    assert result["indicators"]["mitre_attack_mappings"] == []
    assert result["indicators"]["capa_capabilities"] == []


def test_parse_capa_no_attack_entries():
    stdout = json.dumps({
        "rules": {
            "some-rule": {
                "meta": {"namespace": "util/misc"}
            }
        }
    })
    result = parse_capa(stdout)
    assert result["indicators"]["mitre_attack_mappings"] == []
    assert "util/misc" in result["indicators"]["capa_capabilities"]


# --- parse_capa: MBC format parametrization ---

_STRING_MBC_ENTRY = "Anti-Behavioral Analysis::Debugger Detection::Timing/Delay Check [B0001.001]"
_OBJECT_MBC_ENTRY = {
    "objective": "Anti-Behavioral Analysis",
    "behavior": "Debugger Detection",
    "method": "Timing/Delay Check",
    "id": "B0001.001",
}

MBC_ENTRY_CASES = [
    pytest.param(_STRING_MBC_ENTRY, id="string-format"),
    pytest.param(_OBJECT_MBC_ENTRY, id="object-format"),
]


@pytest.mark.parametrize("mbc_entry", MBC_ENTRY_CASES)
def test_parse_capa_mbc_entry(mbc_entry):
    stdout = json.dumps({
        "rules": {
            "check debugger timing": {
                "meta": {
                    "mbc": [mbc_entry],
                    "namespace": "anti-analysis/anti-debugging/timing",
                }
            }
        }
    })
    result = parse_capa(stdout)

    mbc_mappings = result["indicators"]["mbc_mappings"]
    assert len(mbc_mappings) == 1

    m = mbc_mappings[0]
    assert m["id"] == "B0001.001"
    assert m["objective"] == "Anti-Behavioral Analysis"
    assert m["behavior"] == "Debugger Detection"
    assert m["artifact"] == "check debugger timing"


def test_parse_capa_no_mbc_entries():
    stdout = json.dumps({
        "rules": {
            "some-rule": {
                "meta": {"namespace": "util/misc"}
            }
        }
    })
    result = parse_capa(stdout)
    assert result["indicators"]["mbc_mappings"] == []


def test_parse_capa_empty_mbc_list():
    stdout = json.dumps({
        "rules": {
            "some-rule": {
                "meta": {"namespace": "util/misc", "mbc": []}
            }
        }
    })
    result = parse_capa(stdout)
    assert result["indicators"]["mbc_mappings"] == []


# --- parse_yara tests ---

def _rules(stdout) -> list[str]:
    return [m["rule"] for m in parse_yara(stdout)]


def test_parse_yara_basic():
    stdout = (
        "RuleFoo  C:/cases/001/sample/abc.bin\n"
        "RuleBar  C:/cases/001/sample/abc.bin\n"
    )
    assert _rules(stdout) == ["RuleBar", "RuleFoo"]


def test_parse_yara_dedup_and_sorted():
    stdout = (
        "ZRule  /path/to/file\n"
        "ARule  /path/to/file\n"
        "ZRule  /path/to/file\n"
        "MRule  /path/to/file\n"
    )
    result = _rules(stdout)
    assert result == sorted(set(result))
    assert len(result) == 3


def test_parse_yara_blank_lines_ignored():
    stdout = "\n\n  \nRuleX  /path/to/file\n\n"
    assert _rules(stdout) == ["RuleX"]


def test_parse_yara_empty_output():
    assert parse_yara("") == []
    assert parse_yara("   \n   \n") == []


# --- run() integration test ---

def _names(patch) -> list[str]:
    return [m["rule"] for m in patch["indicators"]["yara_matches"]]



_CAPA_JSON = json.dumps({
    "rules": {
        "decode obfuscated strings": {
            "meta": {
                "att&ck": [_STRING_ATTACK_ENTRY],
                "mbc": [_STRING_MBC_ENTRY],
                "namespace": "anti-analysis/obfuscation",
            }
        }
    }
})

_YARA_TEXT = (
    "SuspiciousRule  C:/cases/001/sample/abc.bin\n"
    "PackedPE        C:/cases/001/sample/abc.bin\n"
)


def test_run_returns_patch_and_writes_logs(cfg, case, sample_path):
    transport = FakeTransport(responses={
        "capa.exe": _CAPA_JSON,
        "yara64.exe": _YARA_TEXT,
    })

    patch = run(cfg, transport, case, sample_path)

    # Patch structure
    assert "indicators" in patch
    mappings = patch["indicators"]["mitre_attack_mappings"]
    assert len(mappings) == 1
    assert mappings[0]["technique_id"] == "T1140"

    assert _names(patch) == ["PackedPE", "SuspiciousRule"]
    assert "anti-analysis/obfuscation" in patch["indicators"]["capa_capabilities"]

    mbc_mappings = patch["indicators"]["mbc_mappings"]
    assert len(mbc_mappings) == 1
    assert mbc_mappings[0]["id"] == "B0001.001"

    # Raw logs written
    assert f"{case.tool_logs}/capa_raw.json" in transport.written
    assert f"{case.tool_logs}/yara_raw.txt" in transport.written
    assert f"{case.tool_logs}/capa_yara_parsed.json" in transport.written

    # Parsed JSON on disk is valid JSON containing the mappings
    parsed_on_disk = json.loads(transport.written[f"{case.tool_logs}/capa_yara_parsed.json"])
    assert parsed_on_disk["indicators"]["mitre_attack_mappings"] == mappings
    assert parsed_on_disk["indicators"]["mbc_mappings"] == mbc_mappings


def test_run_returns_a_schema_shaped_patch(cfg, case, sample_path):
    # A22: these three came back as top-level keys the module's own docstring
    # called "non-schema extra", so update_state rejected them and the only place
    # a YARA match or an MBC mapping survived was a JSON file on the VM.
    from core.runner.state import AnalysisState

    transport = FakeTransport(responses={
        "capa": json.dumps({"rules": {"encode data using XOR": {"meta": {
            "namespace": "data-manipulation/encoding/xor",
            "mbc": ["Defense Evasion::Obfuscated Files or Information [B0001.001]"],
        }}}}),
        "yara": f"Heur_Persistence_Run_Key {sample_path}",
    })

    patch = run(cfg, transport, case, sample_path)

    AnalysisState.model_validate(patch)
    assert _names(patch) == ["Heur_Persistence_Run_Key"]
    assert "yara_matches" not in patch
    assert "capa_capabilities" not in patch
    assert "mbc_mappings" not in patch


# --- A9: -s gives offsets, -m gives the severity the rules already declare --- #

_YARA_S_M = """Heur_Persistence_Run_Key [description="Run key",severity="medium"] C:/cases/001/sample/abc.bin
0x1a2b:$r1: CurrentVersion Run
0x2000:$r2: schtasks
ThirdPartyRule C:/cases/001/sample/abc.bin
0x40:$s: MZ
"""


def test_yara_argv_asks_for_offsets_and_meta(cfg, sample_path):
    argv = build_yara_argv(cfg, sample_path)
    assert "-s" in argv   # matched strings + their offsets
    assert "-m" in argv   # rule metadata, which is where severity lives


def test_yara_argv_drops_the_recursion_flag(cfg, sample_path):
    # -r means "recurse into directories" and the target is a single file.
    assert "-r" not in build_yara_argv(cfg, sample_path)


def test_yara_argv_still_passes_the_guardrail(cfg, sample_path):
    assert_safe_command("yara", build_yara_argv(cfg, sample_path), sample_path)


def test_parse_yara_captures_match_offsets():
    # The offsets are the handoff into decode_blob, which takes an offset and had
    # nothing in the pipeline proposing one.
    m = next(m for m in parse_yara(_YARA_S_M) if m["rule"] == "Heur_Persistence_Run_Key")
    assert m["offsets"] == [0x1a2b, 0x2000]


def test_parse_yara_reads_the_severity_the_rule_declares():
    m = next(m for m in parse_yara(_YARA_S_M) if m["rule"] == "Heur_Persistence_Run_Key")
    assert m["severity"] == "medium"


def test_a_rule_without_severity_meta_reports_no_severity():
    # The vendored third-party sets declare none; absent must not read as "low".
    m = next(m for m in parse_yara(_YARA_S_M) if m["rule"] == "ThirdPartyRule")
    assert m["severity"] == ""
    assert m["offsets"] == [0x40]


def test_a_match_line_is_not_mistaken_for_a_rule():
    assert _rules(_YARA_S_M) == ["Heur_Persistence_Run_Key", "ThirdPartyRule"]


def test_parse_yara_still_reads_plain_output_without_s_or_m():
    # Older logs and a hand-run yara have neither meta brackets nor match lines.
    assert parse_yara("RuleFoo  C:/cases/001/sample/abc.bin") == [
        {"rule": "RuleFoo", "severity": "", "offsets": [], "identifiers": [],
         "offsets_truncated": 0}
    ]


# --- A8: capa reports where it matched, and the parser dropped it ----------- #

_CAPA_WITH_MATCHES = json.dumps({
    "rules": {
        "encode data using XOR": {
            "meta": {"namespace": "data-manipulation/encoding/xor"},
            "matches": [
                [{"type": "absolute", "value": 4198400}, {"success": True}],
                [{"type": "absolute", "value": 4198656}, {"success": True}],
            ],
        }
    }
})


def test_parse_capa_captures_the_addresses_it_matched_at():
    # The pipeline's whole design is "index first, then read the ranked subset",
    # and capa was already saying which addresses to read. Hex, because that is
    # the form ghidra_function takes.
    match = parse_capa(_CAPA_WITH_MATCHES)["indicators"]["capa_matches"][0]
    assert match["rule"] == "encode data using XOR"
    assert match["namespace"] == "data-manipulation/encoding/xor"
    assert match["addresses"] == ["0x401000", "0x401100"]


def test_a_rule_with_no_locatable_match_produces_no_capa_match_entry():
    # File-scoped rules match with no absolute address. An entry with an empty
    # address list is a navigation aid that navigates nowhere.
    stdout = json.dumps({"rules": {"contains PDB path": {
        "meta": {"namespace": "executable/pe/pdb"},
        "matches": [[{"type": "no-address"}, {"success": True}]],
    }}})
    assert parse_capa(stdout)["indicators"]["capa_matches"] == []


def test_capa_matches_absent_from_older_output_is_not_an_error():
    assert parse_capa(_CAPA_JSON)["indicators"]["capa_matches"] == []


# --- capa_raw.json is bounded: matches are capped per rule ------------------ #
#
# Case 011: 40 MB of capa_raw.json, 99% of it the "matches" of four string rules,
# three of them the case's own confirmed false positives.

def _capa_with_matches(count: int, rule="run PowerShell expression") -> str:
    return json.dumps({"rules": {
        rule: {
            "meta": {"namespace": "load-code/powershell"},
            "matches": [[{"type": "absolute", "value": 0x401000 + 16 * i}, {}]
                        for i in range(count)],
        },
        "small rule": {
            "meta": {"namespace": "x"},
            "matches": [[{"type": "absolute", "value": 0x500000}, {}]],
        },
    }})


def test_the_per_rule_match_cap_is_fifty():
    from core.runner.tools.capa_yara import MAX_MATCHES_PER_RULE
    assert MAX_MATCHES_PER_RULE == 50


def test_run_caps_matches_per_rule_in_the_raw_log(cfg, case, sample_path):
    transport = FakeTransport(responses={"capa.exe": _capa_with_matches(200),
                                         "yara64.exe": _YARA_TEXT})

    run(cfg, transport, case, sample_path)

    raw = json.loads(transport.written[f"{case.tool_logs}/capa_raw.json"])
    big = raw["rules"]["run PowerShell expression"]
    assert len(big["matches"]) == 50
    assert big["matches_truncated"] == 150
    assert len(raw["rules"]["small rule"]["matches"]) == 1
    assert "matches_truncated" not in raw["rules"]["small rule"]


def test_the_capped_matches_are_the_first_fifty(cfg, case, sample_path):
    transport = FakeTransport(responses={"capa.exe": _capa_with_matches(200),
                                         "yara64.exe": _YARA_TEXT})

    patch = run(cfg, transport, case, sample_path)

    big = next(m for m in patch["indicators"]["capa_matches"]
               if m["rule"] == "run PowerShell expression")
    assert big["addresses"][0] == hex(0x401000)
    assert len(big["addresses"]) == 50


def test_a_rule_under_the_cap_is_written_unchanged(cfg, case, sample_path):
    transport = FakeTransport(responses={"capa.exe": _capa_with_matches(50),
                                         "yara64.exe": _YARA_TEXT})

    run(cfg, transport, case, sample_path)

    raw = json.loads(transport.written[f"{case.tool_logs}/capa_raw.json"])
    assert "matches_truncated" not in raw["rules"]["run PowerShell expression"]


def test_unparseable_capa_output_is_logged_as_is(cfg, case, sample_path):
    transport = FakeTransport(responses={"capa.exe": "capa: error: not a PE",
                                         "yara64.exe": _YARA_TEXT})

    run(cfg, transport, case, sample_path)

    assert transport.written[f"{case.tool_logs}/capa_raw.json"] == "capa: error: not a PE"


def test_run_tolerates_yara_matching_nothing(cfg, case, sample_path):
    # yara prints nothing when no rule fires. That is a result, not a tool that
    # failed to run - the runner's silent-success guard must not fire on it.
    transport = FakeTransport(responses={"capa.exe": _CAPA_JSON, "yara64.exe": ""})

    patch = run(cfg, transport, case, sample_path)

    assert patch["indicators"]["yara_matches"] == []


# --- capa's file-limitation rules are a warning, not a capability ------------ #

def _capa_limited(namespace="internal/limitation/file") -> str:
    return json.dumps({"rules": {
        "(internal) packer file limitation": {"meta": {"namespace": namespace}},
        "contain loop": {"meta": {"namespace": "anti-analysis"}},
    }})


def test_a_capa_limitation_raises_a_critical_alert():
    [alert] = parse_capa(_capa_limited())["critical_alerts"]
    assert "(internal) packer file limitation" in alert and "NOT evidence" in alert


def test_a_capa_limitation_is_not_reported_as_a_capability():
    assert parse_capa(_capa_limited())["indicators"]["capa_capabilities"] == ["anti-analysis"]


@pytest.mark.parametrize("namespace", ["anti-analysis/packer", "internal/other", ""])
def test_a_rule_outside_the_limitation_namespace_raises_no_alert(namespace):
    assert "critical_alerts" not in parse_capa(_capa_limited(namespace))


def test_run_carries_the_capa_limitation_alert(cfg, case, sample_path):
    from core.runner.state import AnalysisState

    transport = FakeTransport(responses={"capa.exe": _capa_limited(), "yara64.exe": ""})
    patch = run(cfg, transport, case, sample_path)
    AnalysisState.model_validate(patch)
    assert len(patch["critical_alerts"]) == 1


# --- yara offsets are capped per rule and keep their $identifier -------------- #

def _yara_flood(count: int) -> str:
    lines = [f"CRC32_table {SAMPLE}"]
    lines += [f"0x{i * 4:x}:$c{i % 2}: 96 30 07 77" for i in range(count)]
    return "\n".join(lines)


def test_yara_offsets_are_capped_and_the_dropped_count_kept():
    [m] = parse_yara(_yara_flood(1000))
    assert (len(m["offsets"]), m["offsets_truncated"]) == (50, 950)


def test_a_rule_under_the_cap_is_not_truncated():
    [m] = parse_yara(_yara_flood(50))
    assert (len(m["offsets"]), m["offsets_truncated"]) == (50, 0)


def test_each_offset_keeps_the_identifier_that_matched_there():
    m = next(m for m in parse_yara(_YARA_S_M) if m["rule"] == "Heur_Persistence_Run_Key")
    assert list(zip(m["offsets"], m["identifiers"])) == [(0x1a2b, "$r1"), (0x2000, "$r2")]


def test_a_match_line_without_an_identifier_is_still_a_match_not_a_rule():
    [m] = parse_yara(f"R {SAMPLE}\n0x10: raw")
    assert (m["offsets"], m["identifiers"]) == ([0x10], [""])
