import json

import pytest

from core.runner.tools import triage
from core.runner.validate import assert_safe_command

SAMPLE = "C:/cases/001-aaaaaaaaaaaa/sample/" + "a" * 64 + ".bin"


def test_build_argvs_pass_the_guardrail(cfg):
    for argv in (
        triage.build_hash_argv(cfg, SAMPLE),
        triage.build_diec_argv(cfg, SAMPLE),
        triage.build_sigcheck_argv(cfg, SAMPLE),
    ):
        assert_safe_command("triage", argv, SAMPLE)


def test_parse_hash_reads_json():
    out = json.dumps({"md5": "m", "sha1": "s", "sha256": "x", "entropy": 7.9, "size": 10})
    h = triage.parse_hash(out)
    assert h["sha256"] == "x"
    assert h["entropy"] == 7.9


def test_parse_diec_json_detects_packer_and_compiler():
    out = json.dumps(
        {"detects": [{"values": [
            {"type": "Packer", "name": "UPX", "version": "4.0"},
            {"type": "Compiler", "name": "MinGW", "version": ""},
        ]}]}
    )
    d = triage.parse_diec(out)
    assert "UPX" in d["packer_detected"]
    assert "MinGW" in d["compiler"]


def test_parse_diec_text_fallback():
    d = triage.parse_diec("PE32\n  Compiler: Microsoft Visual C/C++\n  Packer: UPX(4.0)")
    assert "Visual" in d["compiler"]
    assert "UPX" in d["packer_detected"]


@pytest.mark.parametrize(
    "verified,expected_signed",
    [("Signed", True), ("Unsigned", False), ("Untrusted", False)],
)
def test_parse_sigcheck(verified, expected_signed):
    s = triage.parse_sigcheck(f"  Verified:\t{verified}\n  Date:\t2026")
    assert s["is_signed"] is expected_signed
    assert s["signature_status"] == verified


def test_sigcheck_argv_accepts_eula(cfg):
    # Bug 1: on a freshly-reverted VM, sigcheck's first run prints the EULA and exits
    # rc=1 with no signature data unless -accepteula is passed. Snapshot reverts wipe a
    # registry accept, so the flag must be in the argv.
    argv = triage.build_sigcheck_argv(cfg, SAMPLE)
    assert "-accepteula" in argv


def test_sigcheck_utf16_output_parses_after_decode():
    # Bug 2: sigcheck emits UTF-16LE. Before the transport decode fix, parse_sigcheck
    # saw NUL-interleaved text and returned an empty signature_status.
    from core.runner.transport import decode_output

    raw = (
        "\tVerified:\tA certificate chain processed, but terminated in a root "
        "certificate which is not trusted by the trust provider.\n"
    ).encode("utf-16-le")
    s = triage.parse_sigcheck(decode_output(raw))
    assert s["signature_status"].startswith("A certificate chain processed")
    assert s["is_signed"] is False


@pytest.mark.parametrize(
    "compiler,expected",
    [
        (".NET(v4.0)", "dotnet"),
        ("Mono", "dotnet"),
        ("MSIL", "dotnet"),
        ("Microsoft Visual C/C++", "native"),
        ("", "native"),
    ],
)
def test_routing(compiler, expected):
    assert triage.routing_for(compiler) == expected


def test_is_packed_via_high_entropy(cfg, case):
    responses = {
        "hash_helper.py": json.dumps({"md5": "m", "sha1": "s", "sha256": "x", "entropy": 7.85}),
        "diec.exe": json.dumps({"detects": []}),  # no packer
        "sigcheck.exe": "  Verified:\tUnsigned",
    }
    out = triage.run(cfg, _FakeT(responses), case, SAMPLE)
    assert out["triage_results"]["is_packed"] is True  # entropy > 7.2
    assert out["triage_results"]["is_signed"] is False
    assert out["triage_results"]["routing"] == "native"


def test_is_packed_via_packer_name(cfg, case):
    responses = {
        "hash_helper.py": json.dumps({"md5": "m", "sha1": "s", "sha256": "x", "entropy": 5.0}),
        "diec.exe": json.dumps({"detects": [{"values": [{"type": "Packer", "name": "Themida"}]}]}),
        "sigcheck.exe": "  Verified:\tSigned",
    }
    out = triage.run(cfg, _FakeT(responses), case, SAMPLE)
    assert out["triage_results"]["is_packed"] is True  # packer present despite low entropy
    assert "Themida" in out["triage_results"]["packer_detected"]


class _FakeT:
    def __init__(self, responses):
        self.responses = responses
        self.written = {}

    def run(self, argv, *, timeout=None):
        from core.runner.transport import Result

        joined = " ".join(argv)
        for key, out in self.responses.items():
            if key in joined:
                return Result(0, out, "")
        return Result(0, "", "")

    def write_text(self, path, text):
        self.written[path] = text


def test_run_returns_a_schema_shaped_patch(cfg, case):
    # A23: hashes used to come back top-level and routing was not in the schema at
    # all, so an agent copying the patch into update_state got it rejected and
    # sample_metadata stayed empty - which is why the report's SHA256 and
    # architecture lines were filled from remembered tool output.
    from core.runner.state import AnalysisState

    responses = {
        "hash_helper.py": json.dumps(
            {"md5": "m", "sha1": "s", "sha256": "x", "entropy": 5.0}
        ),
        "diec.exe": json.dumps(
            {"detects": [{"values": [{"type": "Compiler", "name": ".NET"}]}]}
        ),
        "sigcheck.exe": "  Verified:\tUnsigned",
    }

    out = triage.run(cfg, _FakeT(responses), case, SAMPLE)

    AnalysisState.model_validate(out)
    assert out["sample_metadata"]["hashes"] == {"md5": "m", "sha1": "s", "sha256": "x"}
    assert out["triage_results"]["routing"] == "dotnet"
    assert "hashes" not in out
    assert "routing" not in out


# --- A3: hash_helper computed these and parse_hash's whitelist dropped them - #

def test_the_fuzzy_hash_survives_into_the_patch():
    # hash_helper has computed ssdeep since it was written; the four-key
    # whitelist in parse_hash threw it away before it could reach the state.
    out = json.dumps({"md5": "m", "sha1": "s", "sha256": "x", "entropy": 6.0,
                      "size": 4096, "ssdeep": "3072:abc:def"})
    assert triage.parse_hash(out)["ssdeep"] == "3072:abc:def"


def test_the_file_size_survives_into_the_patch():
    # File size was recorded nowhere in the pipeline.
    out = json.dumps({"md5": "m", "sha1": "s", "sha256": "x", "size": 4096})
    assert triage.parse_hash(out)["size"] == 4096


def test_the_hash_patch_puts_size_and_fuzzy_hash_where_the_schema_wants_them(cfg, case):
    from core.runner.state import AnalysisState

    responses = {
        "hash_helper.py": json.dumps({
            "md5": "m", "sha1": "s", "sha256": "x", "entropy": 5.0,
            "size": 4096, "ssdeep": "3072:abc:def",
        }),
        "diec.exe": json.dumps({"detects": []}),
        "sigcheck.exe": "  Verified:\tUnsigned",
    }
    out = triage.run(cfg, _FakeT(responses), case, SAMPLE)

    AnalysisState.model_validate(out)
    assert out["sample_metadata"]["hashes"]["ssdeep"] == "3072:abc:def"
    assert out["sample_metadata"]["file_size"] == 4096


def test_a_missing_fuzzy_hash_is_omitted_rather_than_sent_empty(cfg, case):
    # ppdeep is optional on the VM. An empty string would overwrite whatever
    # another agent recorded, because _deep_merge replaces wholesale.
    responses = {
        "hash_helper.py": json.dumps({"md5": "m", "sha1": "s", "sha256": "x"}),
        "diec.exe": json.dumps({"detects": []}),
        "sigcheck.exe": "  Verified:\tUnsigned",
    }
    out = triage.run(cfg, _FakeT(responses), case, SAMPLE)
    assert "ssdeep" not in out["sample_metadata"]["hashes"]
    assert "file_size" not in out["sample_metadata"]


# --- A4: sigcheck -a prints more than one line ------------------------------ #

_SIGNED_OUTPUT = """c:\\sample.bin:
\tVerified:\tSigned
\tSigning date:\t7:00 PM 2/16/2026
\tPublisher:\tMicrosoft Windows
\tCompany:\tMicrosoft Corporation
\tDescription:\tWindows NT BASE API Client DLL
\tMachineType:\t64-bit
"""


def test_the_publisher_is_extracted_so_the_spoofed_verdict_is_reachable():
    # The report template demands Valid / Invalid / Spoofed / Unsigned, and
    # "spoofed" cannot be told from "signed by a real CA" without a signer name.
    assert triage.parse_sigcheck(_SIGNED_OUTPUT)["publisher"] == "Microsoft Windows"


def test_the_signing_date_is_extracted():
    s = triage.parse_sigcheck(_SIGNED_OUTPUT)
    assert s["signing_date"] == "7:00 PM 2/16/2026"


def test_the_verified_line_still_drives_is_signed():
    s = triage.parse_sigcheck(_SIGNED_OUTPUT)
    assert s["is_signed"] is True
    assert s["signature_status"] == "Signed"


def test_an_unsigned_binary_reports_no_publisher_rather_than_a_stale_one():
    s = triage.parse_sigcheck("c:\\sample.bin:\n\tVerified:\tUnsigned\n")
    assert s["publisher"] == ""
    assert s["signing_date"] == ""


def test_a_publisher_that_is_n_a_is_not_reported_as_a_signer():
    # sigcheck prints "n/a" for absent fields; treating that as a publisher name
    # would put "n/a" in the report's signature line.
    s = triage.parse_sigcheck("\tVerified:\tUnsigned\n\tPublisher:\tn/a\n")
    assert s["publisher"] == ""


# --- A5: DIE reports every detection and only the first survived ------------ #

_DIEC_MULTI = json.dumps({"detects": [{"values": [
    {"type": "linker", "name": "Microsoft Linker", "version": "14.38.33145",
     "info": "", "string": "Linker: Microsoft Linker(14.38.33145)"},
    {"type": "compiler", "name": "Microsoft Visual C/C++", "version": "19.38.33145",
     "info": "LTCG/C",
     "string": "Compiler: Microsoft Visual C/C++(19.38.33145)[LTCG/C]"},
    {"type": "packer", "name": "UPX", "version": "4.0", "info": "",
     "string": "Packer: UPX(4.0)"},
    {"type": "installer", "name": "Inno Setup", "version": "6.2", "info": "",
     "string": "Installer: Inno Setup(6.2)"},
    {"type": "protector", "name": "Themida", "version": "3.0", "info": "",
     "string": "Protector: Themida(3.0)"},
]}]})


def test_every_detection_is_kept_not_just_the_first_per_category():
    # A sample DIE reports as both an installer and a packer used to lose the
    # second, and the version and confidence detail with it.
    detections = triage.parse_diec(_DIEC_MULTI)["detections"]
    joined = " | ".join(detections)
    assert "Inno Setup" in joined
    assert "Themida" in joined
    assert "UPX" in joined


def test_a_detection_keeps_its_version_and_confidence_detail():
    detections = triage.parse_diec(_DIEC_MULTI)["detections"]
    assert any("19.38.33145" in d and "LTCG/C" in d for d in detections)


def test_the_first_packer_and_compiler_still_drive_the_headline_fields():
    # is_packed, routing and the ranking read these; the detections list is
    # additive, not a replacement.
    d = triage.parse_diec(_DIEC_MULTI)
    assert "UPX" in d["packer_detected"]
    assert "Microsoft Visual C/C++" in d["compiler"]


def test_the_text_fallback_also_produces_a_detections_list():
    d = triage.parse_diec("PE32\n  Compiler: Microsoft Visual C/C++\n  Packer: UPX(4.0)")
    assert d["detections"]
    assert any("UPX" in line for line in d["detections"])


def test_the_detections_reach_the_state(cfg, case):
    from core.runner.state import AnalysisState

    responses = {
        "hash_helper.py": json.dumps({"md5": "m", "sha1": "s", "sha256": "x"}),
        "diec.exe": _DIEC_MULTI,
        "sigcheck.exe": _SIGNED_OUTPUT,
    }
    out = triage.run(cfg, _FakeT(responses), case, SAMPLE)

    AnalysisState.model_validate(out)
    assert any("Themida" in d for d in out["triage_results"]["detections"])
    assert out["triage_results"]["publisher"] == "Microsoft Windows"


def test_a_compiler_detection_beats_a_linker_one_even_when_die_reports_it_second():
    # DIE lists the linker before the compiler for MSVC, and both used to race
    # for the same slot. routing_for reads that slot: a managed sample whose
    # linker line arrived first was routed to Ghidra instead of ilspycmd.
    out = json.dumps({"detects": [{"values": [
        {"type": "linker", "name": "Microsoft Linker", "version": "8.0"},
        {"type": "compiler", "name": ".NET", "version": "v4.0.30319"},
    ]}]})
    d = triage.parse_diec(out)
    assert ".NET" in d["compiler"]
    assert triage.routing_for(d["compiler"]) == "dotnet"


def test_a_linker_is_still_used_when_die_names_no_compiler():
    out = json.dumps({"detects": [{"values": [
        {"type": "linker", "name": "Turbo Linker", "version": "6.0"},
    ]}]})
    assert "Turbo Linker" in triage.parse_diec(out)["compiler"]


def test_the_text_fallback_also_prefers_a_compiler_over_a_linker():
    d = triage.parse_diec("PE32\n  Linker: Microsoft Linker(8.0)\n  Compiler: .NET(v4.0)")
    assert ".NET" in d["compiler"]
    assert triage.routing_for(d["compiler"]) == "dotnet"


def test_a_clr_library_detection_routes_dotnet_when_die_names_only_a_linker():
    # The real shape from d2c05ef0: DIE tags the CLR as type "library", not
    # "compiler", so the only compiler-ish slot left is the MSVC linker every
    # .NET assembly carries. Routing on the linker alone sent a managed sample
    # to Ghidra and the whole payload was missed.
    out = json.dumps({"detects": [{"values": [
        {"type": "linker", "name": "Microsoft Linker", "version": "8.0"},
        {"type": "library", "name": ".NET Framework", "version": "CLR 4.0.30319"},
    ]}]})
    d = triage.parse_diec(out)
    assert triage.routing_for(d["compiler"], d["library"]) == "dotnet"


def test_the_text_fallback_also_routes_a_clr_library_to_dotnet():
    d = triage.parse_diec(
        "PE64\n  Linker: Microsoft Linker(8.0)\n"
        "  Library: .NET Framework(CLR 4.0.30319)"
    )
    assert triage.routing_for(d["compiler"], d["library"]) == "dotnet"


def test_an_unmanaged_library_does_not_route_dotnet():
    d = triage.parse_diec(json.dumps({"detects": [{"values": [
        {"type": "linker", "name": "Microsoft Linker", "version": "14.0"},
        {"type": "library", "name": "zlib", "version": "1.2.11"},
    ]}]}))
    assert triage.routing_for(d["compiler"], d["library"]) == "native"


def test_run_routes_the_real_clr_library_sample_to_dotnet(cfg, case):
    from core.runner.state import AnalysisState

    responses = {
        "hash_helper.py": json.dumps({"md5": "m", "sha1": "s", "sha256": "x"}),
        "diec.exe": json.dumps({"detects": [{"values": [
            {"type": "linker", "name": "Microsoft Linker", "version": "8.0"},
            {"type": "library", "name": ".NET Framework", "version": "CLR 4.0.30319"},
        ]}]}),
        "sigcheck.exe": "  Verified:\tUnsigned",
    }
    out = triage.run(cfg, _FakeT(responses), case, SAMPLE)
    AnalysisState.model_validate(out)
    assert out["triage_results"]["routing"] == "dotnet"


# --- is_packed reads the code sections, not the whole file ------------------- #

def _triage(cfg, case, *, entropy, code_entropy=None, detects=()):
    hashes = {"md5": "m", "sha1": "s", "sha256": "x", "entropy": entropy}
    if code_entropy is not None:
        hashes["code_entropy"] = code_entropy
    return triage.run(cfg, _FakeT({
        "hash_helper.py": json.dumps(hashes),
        "diec.exe": json.dumps({"detects": [{"values": list(detects)}]}),
        "sigcheck.exe": "  Verified:\tUnsigned",
    }), case, SAMPLE)


@pytest.mark.parametrize("entropy,code_entropy,packed", [
    (7.9, 6.2, False),   # installer: compressed overlay, ordinary code
    (5.8, 7.8, True),    # packed stub carrying big plain resources
    (7.9, None, True),   # shellcode / no pefile: whole-file is the only basis
    (5.0, None, False),
], ids=["compressed-overlay", "packed-code", "fallback-high", "fallback-low"])
def test_is_packed_is_decided_on_code_section_entropy(cfg, case, entropy, code_entropy, packed):
    out = _triage(cfg, case, entropy=entropy, code_entropy=code_entropy)
    assert out["triage_results"]["is_packed"] is packed


def test_the_code_entropy_reaches_the_state(cfg, case):
    from core.runner.state import AnalysisState

    out = _triage(cfg, case, entropy=6.0, code_entropy=7.5)
    assert AnalysisState.model_validate(out).triage_results.code_entropy == 7.5


# --- every DIE hiding type counts; installers are flagged, not "packed" ------ #

@pytest.mark.parametrize("vtype", ["Packer", "Protector", "Cryptor", "Obfuscator", "Joiner"])
def test_every_die_hiding_type_marks_the_sample_packed(cfg, case, vtype):
    out = _triage(cfg, case, entropy=5.0, detects=[{"type": vtype, "name": "X"}])
    assert out["triage_results"]["is_packed"] is True


@pytest.mark.parametrize("vtype", ["Installer", "SFX"])
def test_an_installer_is_a_wrapper_with_an_alert_not_a_packer(cfg, case, vtype):
    out = _triage(cfg, case, entropy=5.0, detects=[{"type": vtype, "name": "Nullsoft"}])
    tr = out["triage_results"]
    assert (tr["wrapper_detected"], tr["packer_detected"], tr["is_packed"]) == (
        "Nullsoft", "", False)
    [alert] = out["critical_alerts"]
    assert "extract_child" in alert


def test_a_sample_with_no_wrapper_raises_no_alert(cfg, case):
    assert "critical_alerts" not in _triage(cfg, case, entropy=5.0)


def test_the_text_fallback_also_finds_a_wrapper():
    assert triage.parse_diec("Installer: Inno Setup(6.2)")["wrapper_detected"] == "Inno Setup(6.2)"


def test_the_text_fallback_counts_a_cryptor_as_packing():
    assert triage.parse_diec("Cryptor: Something")["packer_detected"] == "Something"
