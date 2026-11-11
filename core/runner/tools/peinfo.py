"""PE structure analysis wrapper.

Runs the ``peinfo_helper.py`` VM helper to extract imports, exports, sections,
and PE metadata, then categorises imports by capability.

Wrapper contract:
  * ``build_argv(cfg, sample_path) -> argv`` — pure; passes validate guardrail.
  * ``parse(stdout) -> patch``               — pure; tested with synthetic input.
  * ``run(cfg, transport, case, sample_path) -> patch`` — orchestration.
"""

from __future__ import annotations

import datetime
import json

from .. import runner
from ._signatures import categorize_imports

_STANDARD_SECTIONS = frozenset({
    ".text", ".rdata", ".data", ".rsrc", ".reloc",
    ".idata", ".edata", ".pdata", ".bss", ".tls", ".debug",
})

_HIGH_ENTROPY = 7.2

# IMAGE_FILE_MACHINE_* -> the report template's Target Architecture field. Only
# the values pefile actually emits for a PE; anything else is passed through
# verbatim rather than guessed at.
_MACHINE_ARCH: dict[int, str] = {
    0x014C: "x86",
    0x8664: "x64",
    0x01C0: "ARM",
    0x01C4: "ARM",
    0xAA64: "ARM64",
    0x0200: "IA64",
}

# IMAGE_NT_OPTIONAL_{HDR32,HDR64}_MAGIC. Anything else (ROM images) is reported
# verbatim rather than named.
_MAGIC_BITNESS: dict[int, str] = {0x10B: "PE32", 0x20B: "PE32+"}

# A TimeDateStamp before this is a packer artefact, not a build date. The upper
# bound is "now", plus a day of clock skew: a sample cannot have been built in
# the future. Observed live on winhttp.dll, whose reproducible-build hash of a
# TimeDateStamp rendered as 2074-04-24 and reached the state as a build date.
_TIMESTAMP_MIN = 631152000        # 1990-01-01
_CLOCK_SKEW_SECONDS = 86400


def build_argv(cfg, sample_path: str) -> list[str]:
    python = cfg.paths.tools.get("python", "python")
    helper = f"{cfg.paths.vm_helpers_dir}/peinfo_helper.py"
    return [python, helper, sample_path]


def _hex_field(value) -> int | None:
    """A helper hex string ("0x8664") or int as an int, or None if unusable."""
    if value in (None, ""):
        return None
    try:
        return int(str(value), 16) if isinstance(value, str) else int(value)
    except (TypeError, ValueError):
        return None


def _architecture(machine) -> str:
    """The machine field as an architecture name, or "" if the helper sent none."""
    if machine in (None, ""):
        return ""
    value = _hex_field(machine)
    if value is None:
        return f"unknown ({machine})"
    return _MACHINE_ARCH.get(value, f"unknown ({machine})")


def _file_type(magic, is_dll: bool) -> str:
    """"PE32+ DLL" and friends, from the optional-header magic.

    The report template makes this mandatory and it had no producer: the magic is
    the only field that distinguishes a 32- from a 64-bit image, and the helper
    did not send it.
    """
    if magic in (None, ""):
        return ""
    value = _hex_field(magic)
    bitness = _MAGIC_BITNESS.get(value) if value is not None else None
    if bitness is None:
        return f"unknown ({magic})"
    return f"{bitness} {'DLL' if is_dll else 'executable'}"


def _compile_timestamp(timestamp) -> str:
    """The build date as UTC, or "" when the stamp cannot be one.

    Zero, negative and future stamps are common - packers overwrite the field,
    and a reproducible build puts a content hash there - and are a signal in
    themselves. Rendering one as a date would invent provenance, so an unusable
    stamp yields nothing; the raw value stays in peinfo_raw.json.
    """
    if not isinstance(timestamp, int) or isinstance(timestamp, bool):
        return ""
    now = datetime.datetime.now(datetime.timezone.utc).timestamp()
    if not _TIMESTAMP_MIN <= timestamp <= now + _CLOCK_SKEW_SECONDS:
        return ""
    return datetime.datetime.fromtimestamp(
        timestamp, datetime.timezone.utc
    ).strftime("%Y-%m-%d %H:%M:%S UTC")


def _anomalous_sections(sections: list[dict], entry_point_section: str) -> list[dict]:
    """Flagged sections with every rule that fired and the entropy that drove it.

    A bare name is not a citable finding: five different rules reach this list
    and the analyst could not tell which one, nor read the entropy back without
    re-opening the raw helper output.
    """
    flagged = []
    for s in sections:
        name = s.get("name", "")
        # Coerce nulls - the parser must stay robust to a malformed/partial helper
        # payload (e.g. entropy: null) rather than TypeError on a None comparison.
        raw = s.get("raw_size") or 0
        virt = s.get("virtual_size") or 0
        entropy = s.get("entropy") or 0.0
        permissions = s.get("permissions") or ""
        reasons = []
        if raw == 0 and virt > 0:
            reasons.append(f"raw_size 0 with virtual_size {virt}")
        if entropy > _HIGH_ENTROPY:
            reasons.append(f"entropy {entropy} > {_HIGH_ENTROPY}")
        if "w" in permissions and "x" in permissions:
            reasons.append(f"writable and executable ({permissions})")
        if entry_point_section and name == entry_point_section and name != ".text":
            reasons.append("holds the entry point, which is not in .text")
        if name not in _STANDARD_SECTIONS:
            reasons.append("non-standard name")
        if reasons:
            flagged.append({"name": name, "reasons": reasons,
                            "entropy": s.get("entropy")})
    return flagged


def _failed(reason: str) -> dict:
    """A patch that says the PE parse produced nothing, and why.

    Never a bare empty result: an empty capability set reads as "clean sample",
    which is the silent failure this whole pipeline is built to avoid. Same shape
    as the FLOSS size-cap note.
    """
    return {
        "indicators": {"blacklisted_imports": [], "suspicious_apis": [],
                       "capabilities": {}, "anomalous_sections": []},
        "critical_alerts": [
            f"peinfo produced no PE structure ({reason}) - absence of suspicious "
            f"imports here is not evidence there are none"
        ],
    }


def parse(stdout: str) -> dict:
    try:
        data = json.loads(stdout)
    except ValueError:  # json.JSONDecodeError subclasses ValueError
        return _failed("invalid JSON from the helper")

    if "error" in data:
        return _failed(data["error"])

    imports: list[str] = data.get("imports", [])
    capabilities = categorize_imports(imports)

    # blacklisted_imports: sorted unique API names (original spelling) that matched any capability.
    # suspicious_apis: sorted list of capability names that were matched.
    matched_apis: list[str] = sorted(
        {api for apis in capabilities.values() for api in apis}
    )
    matched_caps: list[str] = sorted(capabilities.keys())

    metadata = {
        "is_dotnet": bool(data.get("is_dotnet", False)),
        "architecture": _architecture(data.get("machine")),
        "file_type": _file_type(data.get("magic"), bool(data.get("is_dll", False))),
        "image_base": int(data.get("image_base") or 0),
        "has_embedded_signature": bool(data.get("has_embedded_signature", False)),
        "compile_timestamp": _compile_timestamp(data.get("timestamp")),
        "entry_point_section": str(data.get("entry_point_section") or ""),
    }
    # Omitted rather than emitted empty: _deep_merge replaces wholesale, so an
    # empty value here would destroy whatever another agent recorded.
    for key, value in (
        ("pdb_path", data.get("pdb_path")),
        ("rich_header_checksum", data.get("rich_header_checksum")),
        ("version_info", data.get("version_info")),
    ):
        if value:
            metadata[key] = value
    if data.get("imphash"):
        metadata["hashes"] = {"imphash": data["imphash"]}

    indicators = {
        "blacklisted_imports": matched_apis,
        "suspicious_apis": matched_caps,
        "capabilities": capabilities,
        "anomalous_sections": _anomalous_sections(
            data.get("sections", []), str(data.get("entry_point_section") or "")
        ),
        "exports": list(data.get("exports", [])),
    }
    for key in ("imports_by_dll", "tls_callbacks", "resources", "resource_entries", "overlay"):
        if data.get(key):
            indicators[key] = data[key]

    patch = {"sample_metadata": metadata, "indicators": indicators}

    # A structure the helper could not read is a hole in the evidence, not a
    # clean result - same rule as a tool that skips entirely.
    partial = [str(e) for e in data.get("partial_errors") or []]
    if partial:
        patch["critical_alerts"] = [
            "peinfo parsed the PE only partially: " + "; ".join(partial)
            + " - absence of these findings is not evidence there are none"
        ]
    return patch


def run(cfg, transport, case, sample_path: str) -> dict:
    argv = build_argv(cfg, sample_path)
    res = runner.run_tool(cfg, transport, "peinfo", argv, sample_path)
    transport.write_text(f"{case.tool_logs}/peinfo_raw.json", res.stdout)
    patch = parse(res.stdout)
    transport.write_text(
        f"{case.tool_logs}/peinfo_parsed.json", json.dumps(patch, indent=2)
    )
    return patch
