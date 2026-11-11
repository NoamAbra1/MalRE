"""Tests for the peinfo wrapper (core/runner/tools/peinfo.py)."""

from __future__ import annotations

import json

import pytest

from core.runner.tools.peinfo import build_argv, parse, run
from core.runner.tools._signatures import CAPABILITY_APIS, canonical, categorize_imports
from core.runner.validate import assert_safe_command
from tests.conftest import FakeTransport, FakeCase, make_cfg, SAMPLE

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def cfg():
    return make_cfg()


@pytest.fixture
def case():
    return FakeCase()


@pytest.fixture
def sample_path():
    return SAMPLE


# ---------------------------------------------------------------------------
# Synthetic helper outputs
# ---------------------------------------------------------------------------

_INJECTION_IMPORTS = ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "GetProcAddress"]

_GOOD_OUTPUT = json.dumps({
    "imports": _INJECTION_IMPORTS,
    "exports": ["DllMain"],
    "sections": [
        {"name": ".text",  "virtual_size": 1000, "raw_size": 1024, "entropy": 6.1},
        {"name": ".evil",  "virtual_size": 5000, "raw_size": 0,    "entropy": 7.9},
    ],
    "has_embedded_signature": True,
    "is_dotnet": False,
    "machine": "0x8664",
})

_DOTNET_OUTPUT = json.dumps({
    "imports": [],
    "exports": [],
    "sections": [{"name": ".text", "virtual_size": 100, "raw_size": 100, "entropy": 5.0}],
    "has_embedded_signature": False,
    "is_dotnet": True,
    "machine": "0x14c",
})

_ERROR_OUTPUT = json.dumps({"error": "BadFormat"})


# ---------------------------------------------------------------------------
# build_argv guardrail
# ---------------------------------------------------------------------------

def test_build_argv_passes_guardrail(cfg, sample_path):
    argv = build_argv(cfg, sample_path)
    assert_safe_command("peinfo", argv, sample_path)


def test_build_argv_structure(cfg, sample_path):
    argv = build_argv(cfg, sample_path)
    assert argv[0] == "python"
    assert argv[1].endswith("peinfo_helper.py")
    assert argv[2] == sample_path


# ---------------------------------------------------------------------------
# parse — injection APIs
# ---------------------------------------------------------------------------

def test_parse_injection_imports_in_blacklisted(sample_path):
    patch = parse(_GOOD_OUTPUT)
    bl = patch["indicators"]["blacklisted_imports"]
    assert "VirtualAllocEx" in bl
    assert "WriteProcessMemory" in bl
    assert "CreateRemoteThread" in bl


def test_parse_process_injection_capability_present():
    patch = parse(_GOOD_OUTPUT)
    assert "process_injection" in patch["indicators"]["capabilities"]
    assert "process_injection" in patch["indicators"]["suspicious_apis"]


def _anomalous_names(patch) -> list[str]:
    return [s["name"] for s in patch["indicators"]["anomalous_sections"]]


def test_parse_anomalous_section_flagged():
    # .evil: raw_size==0 with virtual_size>0, and entropy>7.2 - both trigger
    assert ".evil" in _anomalous_names(parse(_GOOD_OUTPUT))


def test_parse_normal_section_not_flagged():
    assert ".text" not in _anomalous_names(parse(_GOOD_OUTPUT))


def test_parse_unknown_section_name_flagged():
    output = json.dumps({
        "imports": [],
        "exports": [],
        "sections": [{"name": ".xyz_unknown", "virtual_size": 100, "raw_size": 100, "entropy": 5.0}],
        "is_dotnet": False,
    })
    assert ".xyz_unknown" in _anomalous_names(parse(output))


def test_parse_is_dotnet_false():
    patch = parse(_GOOD_OUTPUT)
    assert patch["sample_metadata"]["is_dotnet"] is False


def test_parse_is_dotnet_true():
    patch = parse(_DOTNET_OUTPUT)
    assert patch["sample_metadata"]["is_dotnet"] is True


# ---------------------------------------------------------------------------
# parse — error cases
# ---------------------------------------------------------------------------

def test_parse_tool_error_no_crash():
    patch = parse(_ERROR_OUTPUT)
    assert isinstance(patch, dict)
    assert patch["indicators"]["blacklisted_imports"] == []
    assert patch["indicators"]["suspicious_apis"] == []
    # A failed tool must be loud in the state, not a quiet extra key the schema
    # rejects: an empty capability set that reads as "clean sample" is the classic
    # silent failure here. Same shape as the FLOSS size-cap note.
    assert any("BadFormat" in a for a in patch["critical_alerts"])


def test_parse_invalid_json_no_crash():
    patch = parse("not json at all !!!")
    assert isinstance(patch, dict)
    assert patch["indicators"]["blacklisted_imports"] == []
    assert any("peinfo" in a for a in patch["critical_alerts"])


def test_parse_empty_imports():
    output = json.dumps({"imports": [], "exports": [], "sections": [], "is_dotnet": False})
    patch = parse(output)
    assert patch["indicators"]["blacklisted_imports"] == []
    assert patch["indicators"]["suspicious_apis"] == []
    assert patch["indicators"]["capabilities"] == {}


# ---------------------------------------------------------------------------
# categorize_imports — new capability taxonomy (kernel_driver, credential_access,
# collection, discovery, ipc) and A/W/Ex variant matching via canonical()
# ---------------------------------------------------------------------------

def test_kernel_driver_capability():
    found = categorize_imports(["DeviceIoControl", "NtLoadDriver"])
    assert set(found["kernel_driver"]) == {"DeviceIoControl", "NtLoadDriver"}


def test_credential_access_capability_and_variants():
    found = categorize_imports(["OpenProcessToken", "LogonUserW", "CredReadA"])
    assert found["credential_access"] == ["OpenProcessToken", "LogonUserW", "CredReadA"]


def test_setwindowshookexw_maps_to_collection_not_keylogging():
    found = categorize_imports(["SetWindowsHookExW"])
    assert found["collection"] == ["SetWindowsHookExW"]
    assert "keylogging" not in found


def test_getforegroundwindow_stays_in_keylogging_only():
    found = categorize_imports(["GetForegroundWindow"])
    assert found["keylogging"] == ["GetForegroundWindow"]
    assert "collection" not in found


def test_discovery_capability_and_variants():
    found = categorize_imports(["CreateToolhelp32Snapshot", "Process32FirstW", "Process32NextW"])
    assert set(found["discovery"]) == {
        "CreateToolhelp32Snapshot", "Process32FirstW", "Process32NextW",
    }


def test_ipc_capability_and_variants():
    found = categorize_imports(["CreateNamedPipeW", "ConnectNamedPipe", "CreateMutexA"])
    assert set(found["ipc"]) == {"CreateNamedPipeW", "ConnectNamedPipe", "CreateMutexA"}


# 
# --- A10: canonical() lost the double ...ExW suffix ------------------------- #

@pytest.mark.parametrize(
    "spelling",
    ["RegCreateKeyEx", "RegCreateKeyExA", "RegCreateKeyExW", "RegCreateKeyW",
     "RegCreateKeyA", "regcreatekeyexw"],
)
def test_every_spelling_of_regcreatekey_reaches_persistence(spelling):
    # Stripping one suffix left "regcreatekeyex", which is not in the table, so
    # the most common spelling of the most common persistence API fell through
    # unmatched while its neighbour RegSetValueExW matched.
    assert categorize_imports([spelling])["persistence"] == [spelling]


def test_canonical_strips_stacked_suffixes():
    assert canonical("RegCreateKeyExW") == "regcreatekey"


def test_canonical_handles_the_underscore_ansi_wide_convention():
    assert canonical("DnsQuery_W") == "dnsquery"


def test_canonical_leaves_an_unknown_api_alone():
    # Unmatched names keep their full lowercase spelling; over-stripping would
    # invent a base name that is not what the binary imported.
    assert canonical("SomeVendorApiExW") == "somevendorapiexw"


def test_canonical_does_not_strip_a_suffix_that_is_the_whole_name():
    assert canonical("W") == "w"
    assert canonical("Ex") == "ex"


# --- A11: the techniques a static analyzer most needs ----------------------- #

def test_virtualalloc_and_virtualprotect_are_a_capability():
    # A packer that allocates, writes, marks RWX and jumps was invisible to the
    # taxonomy. For a static analyzer whose main adversary is packing, this is
    # the notable omission.
    found = categorize_imports(["VirtualAlloc", "VirtualProtect", "NtProtectVirtualMemory"])
    assert set(found["memory_manipulation"]) == {
        "VirtualAlloc", "VirtualProtect", "NtProtectVirtualMemory",
    }


def test_a_dropper_that_only_launches_a_binary_no_longer_scores_zero():
    found = categorize_imports(["CreateProcessW", "ShellExecuteExW", "WinExec"])
    assert set(found["execution"]) == {"CreateProcessW", "ShellExecuteExW", "WinExec"}


def test_dynamic_resolution_is_a_capability():
    # The signal that the import table is a lie. GhidraExport dedicates a whole
    # phase to it, so the two halves of the system used to disagree about
    # whether it mattered.
    found = categorize_imports(["LoadLibraryW", "GetProcAddress", "LdrLoadDll"])
    assert set(found["dynamic_resolution"]) == {
        "LoadLibraryW", "GetProcAddress", "LdrLoadDll",
    }


def test_file_staging_is_a_capability():
    found = categorize_imports(["CreateFileW", "WriteFile", "MoveFileExW",
                                "SetFileAttributesW"])
    assert set(found["file_manipulation"]) == {
        "CreateFileW", "WriteFile", "MoveFileExW", "SetFileAttributesW",
    }


def test_a_bind_backdoor_is_visible_not_just_a_reverse_one():
    # bind/listen/accept and connect/send/recv are different threats needing
    # different detection guidance; only the outbound half was in the table.
    found = categorize_imports(["bind", "listen", "accept"])
    assert set(found["network"]) == {"bind", "listen", "accept"}


def test_c2_domain_resolution_counts_as_network():
    found = categorize_imports(["getaddrinfo", "gethostbyname", "DnsQuery_W"])
    assert set(found["network"]) == {"getaddrinfo", "gethostbyname", "DnsQuery_W"}


def test_sandbox_timeout_evasion_counts_as_anti_analysis():
    found = categorize_imports(["Sleep", "SleepEx", "FindWindowW",
                                "NtQuerySystemInformation"])
    assert set(found["anti_analysis"]) == {
        "Sleep", "SleepEx", "FindWindowW", "NtQuerySystemInformation",
    }


def test_host_fingerprinting_counts_as_discovery():
    # ATT&CK files these under Discovery (T1082/T1033) rather than defense
    # evasion, even though sandbox fingerprinting is the malicious use.
    found = categorize_imports(["GetComputerNameW", "GetUserNameW"])
    assert set(found["discovery"]) == {"GetComputerNameW", "GetUserNameW"}


def test_every_capability_has_a_rank_weight():
    # A capability with no weight silently scores the unknown-capability 2, which
    # is below anti_analysis - a new capability must be weighted deliberately.
    from core.runner._rank_weights import WEIGHTS

    assert set(CAPABILITY_APIS) == set(WEIGHTS)


def test_every_capability_has_capa_corroboration_keywords():
    # Without keywords the +2 capa corroboration can never fire for it.
    from core.runner.rank import _CAPA_KEYWORDS

    assert set(CAPABILITY_APIS) <= set(_CAPA_KEYWORDS)


# ---------------------------------------------------------------------------
# run — orchestration
# ---------------------------------------------------------------------------

def test_run_returns_patch(cfg, case, sample_path):
    transport = FakeTransport(responses={"peinfo_helper.py": _GOOD_OUTPUT})
    patch = run(cfg, transport, case, sample_path)
    assert "indicators" in patch
    assert "process_injection" in patch["indicators"]["capabilities"]


def test_run_writes_raw_log(cfg, case, sample_path):
    transport = FakeTransport(responses={"peinfo_helper.py": _GOOD_OUTPUT})
    run(cfg, transport, case, sample_path)
    assert f"{case.tool_logs}/peinfo_raw.json" in transport.written
    assert transport.written[f"{case.tool_logs}/peinfo_raw.json"] == _GOOD_OUTPUT


def test_run_writes_parsed_log(cfg, case, sample_path):
    transport = FakeTransport(responses={"peinfo_helper.py": _GOOD_OUTPUT})
    run(cfg, transport, case, sample_path)
    assert f"{case.tool_logs}/peinfo_parsed.json" in transport.written
    parsed_back = json.loads(transport.written[f"{case.tool_logs}/peinfo_parsed.json"])
    assert "indicators" in parsed_back


def test_run_both_logs_written(cfg, case, sample_path):
    transport = FakeTransport(responses={"peinfo_helper.py": _GOOD_OUTPUT})
    run(cfg, transport, case, sample_path)
    assert len(transport.written) == 2


def test_parse_returns_a_schema_shaped_patch():
    from core.runner.state import AnalysisState

    AnalysisState.model_validate(parse(_GOOD_OUTPUT))


def test_an_error_patch_is_also_schema_shaped():
    from core.runner.state import AnalysisState

    AnalysisState.model_validate(parse(_ERROR_OUTPUT))


# --- A13: an anomalous section must say why it was flagged ------------------ #

def test_an_anomalous_section_names_every_rule_that_fired():
    # .evil trips two of the three rules. Reporting one would hide the other, and
    # "non-standard name" is a far weaker finding than "entropy 7.9 in a section
    # with no raw data" - the analyst has to be able to tell them apart.
    section = next(s for s in parse(_GOOD_OUTPUT)["indicators"]["anomalous_sections"]
                   if s["name"] == ".evil")
    assert section["entropy"] == 7.9
    joined = " | ".join(section["reasons"])
    assert "raw_size" in joined
    assert "entropy" in joined
    assert "non-standard name" in joined


def test_a_section_flagged_only_for_its_name_says_only_that():
    output = json.dumps({
        "imports": [], "exports": [], "is_dotnet": False,
        "sections": [{"name": ".xyz", "virtual_size": 100, "raw_size": 100,
                      "entropy": 5.0}],
    })
    section = parse(output)["indicators"]["anomalous_sections"][0]
    assert section["reasons"] == ["non-standard name"]


# --- A1: the four fields the helper already computed and shipped ------------ #

def test_parse_keeps_the_exports_the_helper_sent():
    # A malicious DLL is defined by its exports, and export-forwarding is a
    # proxy-DLL technique. These crossed the network and were dropped on arrival.
    assert parse(_GOOD_OUTPUT)["indicators"]["exports"] == ["DllMain"]


def test_parse_keeps_the_embedded_signature_flag():
    # Cross-checks triage's sigcheck verdict; disagreement is itself a signal.
    assert parse(_GOOD_OUTPUT)["sample_metadata"]["has_embedded_signature"] is True


def test_parse_keeps_the_image_base():
    output = json.dumps({"imports": [], "exports": [], "sections": [],
                         "is_dotnet": False, "image_base": 0x140000000})
    assert parse(output)["sample_metadata"]["image_base"] == 0x140000000


@pytest.mark.parametrize(
    "machine,expected",
    [
        ("0x8664", "x64"),
        ("0x14c", "x86"),
        ("0x1c0", "ARM"),
        ("0xaa64", "ARM64"),
        ("0x1c4", "ARM"),
    ],
)
def test_machine_populates_the_mandatory_architecture_field(machine, expected):
    # A24: the report template makes Target Architecture mandatory and nothing
    # produced it, so the line was filled from remembered tool output.
    output = json.dumps({"imports": [], "exports": [], "sections": [],
                         "is_dotnet": False, "machine": machine})
    assert parse(output)["sample_metadata"]["architecture"] == expected


def test_an_unrecognised_machine_is_reported_verbatim_not_guessed():
    output = json.dumps({"imports": [], "exports": [], "sections": [],
                         "is_dotnet": False, "machine": "0x5032"})
    assert parse(output)["sample_metadata"]["architecture"] == "unknown (0x5032)"


def test_a_missing_machine_leaves_architecture_empty():
    output = json.dumps({"imports": [], "exports": [], "sections": [],
                         "is_dotnet": False})
    assert parse(output)["sample_metadata"]["architecture"] == ""


# --- A2: the widened PE parse must survive into the state ------------------- #

_WIDE_OUTPUT = json.dumps({
    "imports": ["VirtualAllocEx", "socket"],
    "imports_by_dll": {
        "kernel32.dll": ["VirtualAllocEx", "#7"],
        "ws2_32.dll": ["socket (ordinal 23)"],
        "wininet.dll (delay-load)": ["InternetOpenW"],
    },
    "exports": [],
    "sections": [
        {"name": ".text", "virtual_size": 1000, "raw_size": 1024, "entropy": 6.1,
         "permissions": "r-x"},
        {"name": ".packed", "virtual_size": 5000, "raw_size": 4096, "entropy": 6.5,
         "permissions": "rwx"},
    ],
    "image_base": 0x140000000,
    "entry_point": 0x9100,
    "entry_point_section": ".packed",
    "has_embedded_signature": False,
    "is_dotnet": False,
    "is_dll": False,
    "machine": "0x8664",
    "magic": "0x20b",
    "timestamp": 1600000000,
    "imphash": "d41d8cd98f00b204e9800998ecf8427e",
    "tls_callbacks": ["0x140001800"],
    "pdb_path": r"C:\build\loader\Release\stage1.pdb",
    "version_info": {"CompanyName": "Microsoft Corporation"},
    "resources": ["RT_VERSION", "RT_RCDATA"],
    "resource_entries": [
        {"type": "RT_RCDATA", "name": "CABINET", "lang": 1033, "offset": 0x6110,
         "size": 0x40, "entropy": 6.0, "sha256": "ab" * 32},
        {"type": "RT_RCDATA", "name": "1", "lang": 0, "offset": None, "size": 0x10,
         "out_of_bounds": True},
    ],
    "rich_header_checksum": "0x75037cfd",
    "overlay": {"offset": 0x8000, "size": 0x1000},
    "partial_errors": [],
})


def test_the_widened_patch_is_still_schema_shaped():
    from core.runner.state import AnalysisState

    AnalysisState.model_validate(parse(_WIDE_OUTPUT))


def test_imports_are_attributable_in_the_state():
    ind = parse(_WIDE_OUTPUT)["indicators"]
    assert ind["imports_by_dll"]["ws2_32.dll"] == ["socket (ordinal 23)"]


def test_imphash_reaches_the_hashes_block():
    # The standard family-clustering datapoint, and triage fills the same block
    # with md5/sha1/sha256 - _deep_merge nests, so both survive.
    h = parse(_WIDE_OUTPUT)["sample_metadata"]["hashes"]
    assert h["imphash"] == "d41d8cd98f00b204e9800998ecf8427e"


def test_the_overlay_gives_decode_blob_an_offset_to_aim_at():
    assert parse(_WIDE_OUTPUT)["indicators"]["overlay"] == {"offset": 0x8000,
                                                            "size": 0x1000}


def test_tls_callbacks_reach_the_state():
    assert parse(_WIDE_OUTPUT)["indicators"]["tls_callbacks"] == ["0x140001800"]


def test_the_pdb_path_reaches_the_state():
    assert parse(_WIDE_OUTPUT)["sample_metadata"]["pdb_path"].endswith("stage1.pdb")


def test_version_info_reaches_the_state():
    vi = parse(_WIDE_OUTPUT)["sample_metadata"]["version_info"]
    assert vi["CompanyName"] == "Microsoft Corporation"


def test_resources_reach_the_state():
    assert "RT_RCDATA" in parse(_WIDE_OUTPUT)["indicators"]["resources"]


def test_resource_extents_reach_the_state():
    [cab, _] = parse(_WIDE_OUTPUT)["indicators"]["resource_entries"]
    assert (cab["name"], cab["offset"], cab["size"]) == ("CABINET", 0x6110, 0x40)


def test_the_rich_header_checksum_reaches_the_state():
    assert parse(_WIDE_OUTPUT)["sample_metadata"]["rich_header_checksum"] == "0x75037cfd"


# --- file_type: deferred from phase 2 because it needs the optional-header magic --- #

@pytest.mark.parametrize(
    "magic,is_dll,expected",
    [
        ("0x20b", False, "PE32+ executable"),
        ("0x10b", False, "PE32 executable"),
        ("0x20b", True, "PE32+ DLL"),
        ("0x10b", True, "PE32 DLL"),
    ],
)
def test_the_magic_and_dll_flag_populate_file_type(magic, is_dll, expected):
    output = json.dumps({"imports": [], "exports": [], "sections": [],
                         "is_dotnet": False, "magic": magic, "is_dll": is_dll})
    assert parse(output)["sample_metadata"]["file_type"] == expected


def test_an_unrecognised_magic_is_reported_verbatim_not_guessed():
    output = json.dumps({"imports": [], "exports": [], "sections": [],
                         "is_dotnet": False, "magic": "0x107", "is_dll": False})
    assert parse(output)["sample_metadata"]["file_type"] == "unknown (0x107)"


def test_a_missing_magic_leaves_file_type_empty():
    output = json.dumps({"imports": [], "exports": [], "sections": [],
                         "is_dotnet": False})
    assert parse(output)["sample_metadata"]["file_type"] == ""


# --- the compile timestamp has to be readable to be citable ----------------- #

def test_the_compile_timestamp_is_rendered_as_utc():
    assert parse(_WIDE_OUTPUT)["sample_metadata"]["compile_timestamp"].startswith(
        "2020-09-13"
    )


@pytest.mark.parametrize("timestamp", [0, -1, 1 << 40, "not-a-number", None])
def test_an_unusable_timestamp_leaves_the_field_empty_rather_than_lying(timestamp):
    # A zeroed or absurd TimeDateStamp is common (packers overwrite it) and is
    # itself a signal - but rendering it as a date would invent provenance.
    output = json.dumps({"imports": [], "exports": [], "sections": [],
                         "is_dotnet": False, "timestamp": timestamp})
    assert parse(output)["sample_metadata"]["compile_timestamp"] == ""


# --- new anomaly rules the widened section data makes possible -------------- #

def test_a_writable_executable_section_is_flagged():
    # A shellcode cave. Entropy cannot see it: the section can be low-entropy and
    # still be the write target.
    section = next(s for s in parse(_WIDE_OUTPUT)["indicators"]["anomalous_sections"]
                   if s["name"] == ".packed")
    assert any("writable and executable" in r for r in section["reasons"])


def test_the_entry_point_being_outside_text_is_flagged_on_that_section():
    section = next(s for s in parse(_WIDE_OUTPUT)["indicators"]["anomalous_sections"]
                   if s["name"] == ".packed")
    assert any("entry point" in r for r in section["reasons"])


def test_the_entry_point_in_text_is_not_flagged():
    output = json.dumps({
        "imports": [], "exports": [], "is_dotnet": False,
        "entry_point_section": ".text",
        "sections": [{"name": ".text", "virtual_size": 100, "raw_size": 100,
                      "entropy": 5.0, "permissions": "r-x"}],
    })
    assert parse(output)["indicators"]["anomalous_sections"] == []


# --- a partially-parsed PE must say so, not read as a clean one ------------- #

def test_a_partial_parse_raises_a_critical_alert_naming_what_was_lost():
    output = json.dumps({
        "imports": ["VirtualAllocEx"], "exports": [], "sections": [],
        "is_dotnet": False,
        "partial_errors": ["resources: ValueError: truncated resource tree"],
    })
    patch = parse(output)

    alert = " ".join(patch["critical_alerts"])
    assert "resources" in alert
    # the imports it did recover are still reported
    assert patch["indicators"]["blacklisted_imports"] == ["VirtualAllocEx"]


def test_a_clean_parse_raises_no_critical_alert():
    assert "critical_alerts" not in parse(_WIDE_OUTPUT)


def test_a_future_timestamp_is_rejected():
    # Observed live on winhttp.dll: its TimeDateStamp is a reproducible-build
    # hash that rendered as "2074-04-24 09:14:30 UTC" and reached the state as a
    # build date. A date after now is as much a lie as a zeroed one.
    from datetime import datetime, timedelta, timezone

    future = int((datetime.now(timezone.utc) + timedelta(days=400)).timestamp())
    output = json.dumps({"imports": [], "exports": [], "sections": [],
                         "is_dotnet": False, "timestamp": future})
    assert parse(output)["sample_metadata"]["compile_timestamp"] == ""


def test_a_timestamp_from_yesterday_is_accepted():
    from datetime import datetime, timedelta, timezone

    yesterday = int((datetime.now(timezone.utc) - timedelta(days=1)).timestamp())
    output = json.dumps({"imports": [], "exports": [], "sections": [],
                         "is_dotnet": False, "timestamp": yesterday})
    assert parse(output)["sample_metadata"]["compile_timestamp"].endswith("UTC")
