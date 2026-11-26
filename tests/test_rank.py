import pytest

from core.runner.rank import rank_signals


def test_orders_by_descending_score():
    ranked = rank_signals(
        capabilities={
            "anti_analysis": ["IsDebuggerPresent"],     # weight 3
            "persistence": ["RegSetValueEx"],            # weight 5
            "process_injection": ["WriteProcessMemory"], # weight 4
        }
    )
    scores = [r["score"] for r in ranked]
    assert scores == sorted(scores, reverse=True)
    assert ranked[0]["category"] == "persistence"


def test_capa_corroboration_adds_bonus():
    base = rank_signals(capabilities={"process_injection": ["CreateRemoteThread"]})
    boosted = rank_signals(
        capabilities={"process_injection": ["CreateRemoteThread"]},
        capa_capabilities=["host-interaction/process/inject"],
    )
    assert base[0]["score"] == 4
    assert boosted[0]["score"] == 6  # +2 capa bonus
    assert "corroborated by capa" in boosted[0]["rationale"]


def test_no_bonus_when_capa_unrelated():
    boosted = rank_signals(
        capabilities={"crypto": ["CryptDecrypt"]},
        capa_capabilities=["host-interaction/process/inject"],  # unrelated to crypto
    )
    assert boosted[0]["score"] == 3  # no bonus


def test_credential_access_weight_and_corroboration():
    base = rank_signals(capabilities={"credential_access": ["LogonUserW"]})
    boosted = rank_signals(
        capabilities={"credential_access": ["LogonUserW"]},
        capa_capabilities=["credential-access/lsass-token"],
    )
    assert base[0]["score"] == 4
    assert boosted[0]["score"] == 6
    assert "corroborated by capa" in boosted[0]["rationale"]


def test_discovery_and_ipc_weights():
    ranked = rank_signals(
        capabilities={
            "discovery": ["CreateToolhelp32Snapshot"],
            "ipc": ["CreateNamedPipeW"],
        }
    )
    scores = {r["category"]: r["score"] for r in ranked}
    assert scores["discovery"] == 3
    assert scores["ipc"] == 3


def test_yara_and_c2_signals_included():
    ranked = rank_signals(
        yara_matches=[{"rule": "RAT_Generic", "severity": "", "offsets": []}],
        extracted_strings={"urls": ["http://evil.example/c2"], "ips": ["10.0.0.5"]},
    )
    cats = {r["category"] for r in ranked}
    assert cats == {"yara", "network_c2"}
    c2 = [r for r in ranked if r["category"] == "network_c2"]
    assert {r["signal"] for r in c2} == {"http://evil.example/c2", "10.0.0.5"}
    assert all(r["score"] == 4 for r in c2)


def test_empty_capability_lists_are_ignored():
    ranked = rank_signals(capabilities={"network": [], "crypto": ["CryptEncrypt"]})
    assert [r["category"] for r in ranked] == ["crypto"]


def test_empty_input_returns_empty():
    assert rank_signals() == []


# --- gap 4: Go's statically-linked stdlib must not outrank the sample's code --- #

def test_a_capability_only_the_go_runtime_uses_is_demoted():
    # The live false positive: process_injection ranked #1 off SetThreadContext,
    # which only runtime.preemptM references - that is goroutine preemption, not
    # injection. Go statically links its stdlib, so the import table alone cannot
    # tell the sample's behaviour from its runtime's.
    ranked = rank_signals(
        capabilities={"process_injection": ["SetThreadContext"]},
        api_callers={"SetThreadContext": ["runtime.preemptM"]},
    )
    assert ranked[0]["score"] == 1
    assert "runtime.preemptM" in ranked[0]["rationale"]


def test_demotion_actually_reorders_the_queue():
    """The point is ordering, not the number: real sample code must come first."""
    ranked = rank_signals(
        capabilities={
            "process_injection": ["SetThreadContext"],  # weight 4, runtime-only
            "discovery": ["GetComputerNameW"],          # weight 3, sample code
        },
        api_callers={
            "SetThreadContext": ["runtime.preemptM"],
            "GetComputerNameW": ["main.fingerprint"],
        },
    )
    assert [r["category"] for r in ranked] == ["discovery", "process_injection"]


def test_a_capability_with_one_sample_caller_is_not_demoted():
    ranked = rank_signals(
        capabilities={"network": ["WSASend"]},
        api_callers={"WSASend": ["net.(*conn).Write", "main.beacon"]},
    )
    assert ranked[0]["score"] == 4
    assert "stdlib" not in ranked[0]["rationale"]


def test_demotion_overrides_a_capa_bonus():
    # capa matches the same statically-linked stdlib bytes, so corroboration from
    # it is not independent evidence - it is the same false positive twice.
    ranked = rank_signals(
        capabilities={"process_injection": ["SetThreadContext"]},
        capa_capabilities=["host-interaction/process/inject"],
        api_callers={"SetThreadContext": ["runtime.preemptM"]},
    )
    assert ranked[0]["score"] == 1


STDLIB_CALLERS = [
    "runtime.preemptM",
    "internal/poll.(*FD).Read",
    "os.openFileNolog",
    "syscall.Syscall6",
    "crypto/tls.(*Conn).Read",
    "net/http.(*Transport).dial",
]


@pytest.mark.parametrize("caller", STDLIB_CALLERS)
def test_known_go_stdlib_prefixes_are_recognised(caller):
    ranked = rank_signals(
        capabilities={"network": ["WSASend"]}, api_callers={"WSASend": [caller]}
    )
    assert ranked[0]["score"] == 1, f"{caller} should be classified as stdlib"


SAMPLE_CALLERS = [
    "main.main",
    "main.beacon",
    "github.com/attacker/impl.Run",
    "FUN_00401000",       # non-Go binary: Ghidra's default naming
    "WinMain",
    "sub_140001234",
]


@pytest.mark.parametrize("caller", SAMPLE_CALLERS)
def test_unrecognised_callers_are_treated_as_sample_code(caller):
    # Fail open. Under-demoting leaves a false positive to triage; over-demoting
    # buries a real capability, which is the failure that actually costs an analysis.
    ranked = rank_signals(
        capabilities={"network": ["WSASend"]}, api_callers={"WSASend": [caller]}
    )
    assert ranked[0]["score"] == 4, f"{caller} must not be treated as stdlib"


def test_an_api_absent_from_the_xrefs_is_never_demoted():
    # No xref data for an API means unknown, not innocent.
    ranked = rank_signals(
        capabilities={"process_injection": ["CreateRemoteThread"]},
        api_callers={"SomeOtherApi": ["runtime.preemptM"]},
    )
    assert ranked[0]["score"] == 4


def test_ranking_is_unchanged_when_no_xrefs_are_available():
    # Ghidra may not have run yet; ranking must behave exactly as before.
    caps = {"process_injection": ["SetThreadContext"]}
    assert rank_signals(capabilities=caps) == rank_signals(capabilities=caps, api_callers={})


def test_mixed_apis_demote_only_when_every_caller_is_stdlib():
    ranked = rank_signals(
        capabilities={"process_injection": ["SetThreadContext", "WriteProcessMemory"]},
        api_callers={
            "SetThreadContext": ["runtime.preemptM"],
            "WriteProcessMemory": ["main.inject"],
        },
    )
    assert ranked[0]["score"] == 4


def test_origin_demotes_a_capability_called_only_by_runtime():
    # Case 001: SetThreadContext ranked #1 on a Go binary, called only by
    # runtime.preemptM (goroutine preemption). The prefix list caught that one;
    # origin catches it for MSVC and Delphi runtimes too.
    signals = rank_signals(
        capabilities={"process_injection": ["SetThreadContext"]},
        api_callers={"SetThreadContext": ["scheduler_preempt"]},
        caller_origins={"scheduler_preempt": "runtime"},
    )
    injection = [s for s in signals if s["category"] == "process_injection"][0]
    assert injection["score"] == 1
    assert "demoted" in injection["rationale"]


def test_origin_does_not_demote_when_sample_code_calls_the_api():
    signals = rank_signals(
        capabilities={"process_injection": ["SetThreadContext"]},
        api_callers={"SetThreadContext": ["scheduler_preempt", "main.inject"]},
        caller_origins={"scheduler_preempt": "runtime", "main.inject": "sample"},
    )
    injection = [s for s in signals if s["category"] == "process_injection"][0]
    assert injection["score"] > 1


def test_unknown_origin_fails_open_as_sample_code():
    signals = rank_signals(
        capabilities={"network": ["connect"]},
        api_callers={"connect": ["mystery"]},
        caller_origins={"mystery": "unknown"},
    )
    assert [s for s in signals if s["category"] == "network"][0]["score"] > 1


def test_prefix_fallback_still_applies_without_an_origin_map():
    signals = rank_signals(
        capabilities={"process_injection": ["SetThreadContext"]},
        api_callers={"SetThreadContext": ["runtime.preemptM"]},
    )
    assert [s for s in signals if s["category"] == "process_injection"][0]["score"] == 1


# --- A9: rule severity reaches the ranking ---------------------------------- #

@pytest.mark.parametrize(
    "severity,expected",
    [("high", 4), ("medium", 3), ("low", 2), ("", 3), ("bogus", 3)],
)
def test_yara_severity_sets_the_score(severity, expected):
    # The bundled rules declared severity and parse_yara never read it, so a
    # high-severity injection hit and a third-party informational hit both scored
    # a flat 3. An unrecognised or absent severity keeps that old flat score
    # rather than guessing - the vendored sets declare none.
    ranked = rank_signals(
        yara_matches=[{"rule": "R", "severity": severity, "offsets": []}]
    )
    assert ranked[0]["score"] == expected


def test_a_yara_match_carries_its_offsets_into_the_rationale():
    # An offset is the handoff into decode_blob; a rationale that only says
    # "matched a rule" makes the analyst go re-run yara by hand to find it.
    ranked = rank_signals(
        yara_matches=[{"rule": "R", "severity": "high", "offsets": [0x1a2b, 0x2000]}]
    )
    assert "0x1a2b" in ranked[0]["rationale"]


# --- A12: inputs the ranker never saw, though the state already held them --- #

def test_a_packed_sample_outranks_an_unpacked_one():
    # Packing is arguably the strongest single triage signal and carried zero
    # weight: a UPX-packed dropper ranked exactly like a plain one.
    ranked = rank_signals(
        capabilities={"crypto": ["CryptEncrypt"]},
        triage_results={"is_packed": True, "packer_detected": "UPX 4.0",
                        "entropy": 7.85},
    )
    assert ranked[0]["category"] == "packing"
    assert "UPX" in ranked[0]["signal"]


def test_high_entropy_alone_is_still_a_packing_signal():
    ranked = rank_signals(
        triage_results={"is_packed": True, "packer_detected": "", "entropy": 7.85}
    )
    assert ranked[0]["category"] == "packing"
    assert "7.85" in ranked[0]["signal"]


def test_the_packing_signal_cites_the_code_section_entropy_when_triage_used_it():
    ranked = rank_signals(triage_results={"is_packed": True, "entropy": 6.1,
                                          "code_entropy": 7.91})
    assert "7.91" in ranked[0]["signal"]
    assert "executable-section" in ranked[0]["rationale"]


def test_a_flood_of_yara_offsets_is_cited_briefly_with_the_rest_counted():
    ranked = rank_signals(yara_matches=[{
        "rule": "R", "offsets": list(range(0, 200, 4)), "offsets_truncated": 950}])
    rationale = ranked[0]["rationale"]
    assert rationale.count("0x") == 5 and "(+995 more)" in rationale


def test_an_unpacked_sample_raises_no_packing_signal():
    ranked = rank_signals(triage_results={"is_packed": False, "entropy": 5.0})
    assert ranked == []


def test_signed_but_not_verified_outranks_merely_unsigned():
    # The report template asks for Valid / Invalid / Spoofed / Unsigned. A binary
    # carrying a signature that does not verify is a deliberate act; an unsigned
    # one is the default state of most software, malicious or not.
    spoofed = rank_signals(
        triage_results={"is_signed": False, "signature_status": "Untrusted"}
    )
    unsigned = rank_signals(
        triage_results={"is_signed": False, "signature_status": "Unsigned"}
    )
    assert spoofed[0]["score"] > unsigned[0]["score"]
    assert spoofed[0]["category"] == "signature"


def test_a_verified_signature_raises_no_signal():
    ranked = rank_signals(
        triage_results={"is_signed": True, "signature_status": "Signed"}
    )
    assert ranked == []


def test_no_sigcheck_output_raises_no_signature_signal():
    # "" means sigcheck did not run or said nothing, which is not a finding.
    assert rank_signals(triage_results={"is_signed": False, "signature_status": ""}) == []


def test_a_high_entropy_section_outranks_a_merely_odd_name():
    ranked = rank_signals(anomalous_sections=[
        {"name": ".evil", "reasons": ["entropy 7.9 > 7.2"], "entropy": 7.9},
        {"name": ".xdata", "reasons": ["non-standard name"], "entropy": 4.1},
    ])
    assert [s["signal"] for s in ranked] == [".evil", ".xdata"]
    assert ranked[0]["score"] > ranked[1]["score"]


def test_persistence_commands_and_registry_paths_are_ranked():
    # A schtasks /create string sitting in the state raised nothing at all; only
    # urls and ips were read out of extracted_strings.
    ranked = rank_signals(extracted_strings={
        "commands": ["schtasks /create /tn Updater"],
        "registry_paths": ["Software\\Microsoft\\Windows\\CurrentVersion\\Run"],
    })
    assert {s["category"] for s in ranked} == {"command", "registry"}


def test_c2_indicators_still_outrank_other_strings():
    ranked = rank_signals(extracted_strings={
        "urls": ["http://evil.example/c2"],
        "commands": ["schtasks /create"],
    })
    assert ranked[0]["category"] == "network_c2"


def test_a_runtime_resolved_api_outranks_the_same_one_imported():
    # Resolving VirtualAllocEx through GetProcAddress instead of importing it is
    # a deliberate act of hiding, so it should not score the same as declaring it.
    imported = rank_signals(capabilities={"process_injection": ["VirtualAllocEx"]})
    resolved = rank_signals(
        resolved_capabilities={"process_injection": ["VirtualAllocEx"]}
    )
    assert resolved[0]["score"] > imported[0]["score"]
    assert "resolved at runtime" in resolved[0]["rationale"]


def test_a_capability_both_imported_and_resolved_is_one_signal():
    ranked = rank_signals(
        capabilities={"process_injection": ["OpenProcess"]},
        resolved_capabilities={"process_injection": ["WriteProcessMemory"]},
    )
    assert len(ranked) == 1
    assert "OpenProcess" in ranked[0]["rationale"]
    assert "WriteProcessMemory" in ranked[0]["rationale"]


def test_a_resolved_capability_is_never_demoted_as_stdlib():
    # The stdlib demotion asks whether the sample's own code calls an imported
    # API. Nothing in a language runtime resolves an API by name at runtime, so
    # the question does not apply and a demotion here would hide a real finding.
    ranked = rank_signals(
        capabilities={"process_injection": ["SetThreadContext"]},
        resolved_capabilities={"process_injection": ["SetThreadContext"]},
        api_callers={"SetThreadContext": ["runtime.preemptM"]},
        caller_origins={"runtime.preemptM": "runtime"},
    )
    assert ranked[0]["score"] > 1


def test_attack_and_mbc_mappings_corroborate_a_capability():
    # Only the flat capa name list was used for the +2 corroboration; the richer
    # ATT&CK and MBC text the same tool produced was ignored.
    with_mapping = rank_signals(
        capabilities={"persistence": ["RegSetValueEx"]},
        attack_mappings=[{"tactic": "Persistence",
                          "technique_name": "Registry Run Keys"}],
    )
    without = rank_signals(capabilities={"persistence": ["RegSetValueEx"]})
    assert with_mapping[0]["score"] == without[0]["score"] + 2


def test_mbc_behaviour_text_corroborates_too():
    ranked = rank_signals(
        capabilities={"anti_analysis": ["IsDebuggerPresent"]},
        mbc_mappings=[{"objective": "Anti-Behavioral Analysis",
                       "behavior": "Debugger Detection", "id": "B0001"}],
    )
    assert "corroborated" in ranked[0]["rationale"]


def test_corroboration_is_counted_once_not_per_source():
    ranked = rank_signals(
        capabilities={"persistence": ["RegSetValueEx"]},
        capa_capabilities=["persistence/service"],
        attack_mappings=[{"tactic": "Persistence", "technique_name": "Service"}],
        mbc_mappings=[{"objective": "Persistence", "behavior": "Service"}],
    )
    assert ranked[0]["score"] == 5 + 2


# --- A6/A7: the new indicator categories must reach the queue -------------- #
# Adding a category the ranking cannot see would recreate exactly the A12 hole
# these inputs were wired in to close.

def test_a_scheme_less_domain_ranks_as_a_network_indicator():
    ranked = rank_signals(extracted_strings={"domains": ["evil.top"]})
    assert [(r["category"], r["score"]) for r in ranked] == [("network_c2", 4)]


@pytest.mark.parametrize(
    "key,category",
    [
        ("mutexes", "mutex"),
        ("named_pipes", "named_pipe"),
        ("user_agents", "user_agent"),
    ],
)
def test_the_new_string_artefacts_reach_the_queue(key, category):
    ranked = rank_signals(extracted_strings={key: ["evidence"]})
    assert [(r["category"], r["score"]) for r in ranked] == [(category, 3)]


def test_a_deobfuscated_indicator_outranks_the_same_one_in_plaintext():
    # A deobfuscated C2 is almost never a false positive; a plaintext one often
    # is. The distinction existed one line before parse() and was discarded.
    plain = rank_signals(extracted_strings={"urls": ["http://evil.example/c2"]})
    decoded = rank_signals(extracted_strings={
        "urls": ["http://evil.example/c2"],
        "deobfuscated_only": ["http://evil.example/c2"],
    })
    assert decoded[0]["score"] == plain[0]["score"] + 1
    assert "deobfuscat" in decoded[0]["rationale"]


def test_the_deobfuscation_bonus_applies_to_every_string_category():
    ranked = rank_signals(extracted_strings={
        "commands": ["vssadmin delete shadows /all"],
        "deobfuscated_only": ["vssadmin delete shadows /all"],
    })
    assert ranked[0]["score"] == 4  # 3 + 1
    assert "deobfuscat" in ranked[0]["rationale"]


def test_an_indicator_absent_from_the_deobfuscated_set_gets_no_bonus():
    ranked = rank_signals(extracted_strings={
        "urls": ["http://plain.example/a", "http://decoded.example/b"],
        "deobfuscated_only": ["http://decoded.example/b"],
    })
    by_signal = {r["signal"]: r["score"] for r in ranked}
    assert by_signal["http://plain.example/a"] == 4
    assert by_signal["http://decoded.example/b"] == 5


def test_file_paths_and_blobs_stay_out_of_the_queue():
    # Report content, not "look here first": every CRT path in a binary matches,
    # so ranking them would bury the signals above.
    ranked = rank_signals(extracted_strings={
        "file_paths": [r"C:\Users\v\a.exe"],
        "base64_blobs": ["QUJD" * 20],
        "pdb_paths": [r"C:\b\s.pdb"],
    })
    assert ranked == []


# --- A30: known-vendor infrastructure is demoted, never suppressed --------- #

@pytest.mark.parametrize(
    "indicator",
    [
        "http://www.microsoft.com/pki/certs/MicRooCerAut_2010-06-23.crt",
        "https://go.microsoft.com/fwlink/?LinkId=834783",
        "http://schemas.microsoft.com/SMI/2016/WindowsSettings",
        "crl.verisign.com",
        "http://ocsp.digicert.com",
        "www.msftconnecttest.com",
    ],
)
def test_a_vendor_domain_is_demoted_not_dropped(indicator):
    # Observed live: real notepad.exe and winhttp.dll yield Microsoft URLs, and
    # they outranked everything else in the queue. Suppressing them would be
    # wrong - living-off-the-land C2 through a vendor domain is real - so the
    # indicator stays and stops sorting above genuine infrastructure.
    ranked = rank_signals(extracted_strings={"urls": [indicator],
                                             "domains": [indicator]})
    assert ranked, "a vendor indicator must still be reported"
    for r in ranked:
        assert r["score"] < 4
        assert "vendor" in r["rationale"]


def test_a_real_c2_still_outranks_a_vendor_domain():
    ranked = rank_signals(extracted_strings={
        "urls": ["http://evil.top/gate.php", "https://go.microsoft.com/fwlink/x"],
    })
    assert ranked[0]["signal"] == "http://evil.top/gate.php"


def test_a_lookalike_of_a_vendor_domain_is_not_demoted():
    # microsoft.com.evil.top is the attack, not the vendor. Matching on a
    # substring would demote the very indicator that matters most.
    ranked = rank_signals(extracted_strings={
        "domains": ["microsoft.com.evil.top", "not-microsoft.com"],
    })
    assert ranked
    for r in ranked:
        assert r["score"] == 4
        assert "vendor" not in r["rationale"]


def test_a_vendor_subdomain_is_demoted():
    ranked = rank_signals(extracted_strings={"domains": ["telemetry.microsoft.com"]})
    assert "vendor" in ranked[0]["rationale"]


def test_a_deobfuscated_vendor_domain_is_not_demoted():
    # A sample that went to the trouble of HIDING a Microsoft URL is doing
    # something with it. The demotion is about noise, and a decoded indicator
    # is by definition not noise.
    ranked = rank_signals(extracted_strings={
        "urls": ["https://go.microsoft.com/fwlink/x"],
        "deobfuscated_only": ["https://go.microsoft.com/fwlink/x"],
    })
    assert ranked[0]["score"] == 5
    assert "vendor" not in ranked[0]["rationale"]


# --- W7: a YARA or capa hit is attributed to the function that holds it ----- #

# functions.json `size` is an address count, so "entry + size" misses a split
# function's second chunk; `ranges` is the real body.
_FUNCS = [
    {"name": "main", "origin": "sample", "ranges": [["140001000", "1400010ff"]]},
    {"name": "VmCheck", "origin": "library",
     "ranges": [["140002000", "1400020ff"], ["ram:140009000", "ram:14000900f"]]},
]
_SECTIONS = [{"virtual_address": 0x1000, "raw_offset": 0x400, "raw_size": 0x9000}]
_BASE = 0x140000000


def _yara(offsets):
    return rank_signals(
        yara_matches=[{"rule": "R", "severity": "", "offsets": offsets}],
        functions=_FUNCS, sections=_SECTIONS, image_base=_BASE,
    )[0]


@pytest.mark.parametrize(
    "offsets", [[0x1400], [0x8400]], ids=["first-chunk", "split-chunk"]
)
def test_a_yara_hit_only_in_library_code_is_demoted(offsets):
    signal = _yara(offsets)
    assert signal["score"] == 1 and "VmCheck (library)" in signal["rationale"]


@pytest.mark.parametrize(
    "offsets,needle",
    [([0x1400, 0x480], "main (sample)"), ([0x9800], "0x9800")],
    ids=["one-hit-in-sample-code", "outside-any-function"],
)
def test_a_yara_hit_not_confined_to_library_code_keeps_its_score(offsets, needle):
    signal = _yara(offsets)
    assert signal["score"] == 3 and needle in signal["rationale"]


def _capa_corroborated(address):
    ranked = rank_signals(
        capabilities={"anti_analysis": ["IsDebuggerPresent"]},
        capa_capabilities=["anti-analysis/anti-vm/vm-detection"],
        capa_matches=[{"rule": "check for VM", "namespace": "anti-analysis/anti-vm/vm-detection",
                       "addresses": [address]}],
        attack_mappings=[{"tactic": "Defense Evasion",
                          "technique_name": "Virtualization/Sandbox Evasion",
                          "artifact": "check for VM"}],
        functions=_FUNCS,
    )
    return "corroborated" in ranked[0]["rationale"]


@pytest.mark.parametrize(
    "address,corroborates",
    [("0x140002010", False), ("0x140001010", True), ("0x140005000", True)],
    ids=["library-only", "sample-code", "outside-any-function"],
)
def test_a_capa_rule_matched_only_in_library_code_does_not_corroborate(address, corroborates):
    # Case 011: capa's anti-VM hits came from a bundled library, not the sample.
    assert _capa_corroborated(address) is corroborates
