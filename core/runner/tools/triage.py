"""Triage & signature step (replaces sigcheck + Detect It Easy GUI).

Runs three sub-commands on the VM:
  * a python hash/entropy helper (hashes + Shannon entropy),
  * ``diec`` (Detect It Easy console) for compiler/packer detection,
  * ``sigcheck`` for signature status,
then assembles a schema-shaped patch: ``sample_metadata.hashes`` plus
``triage_results``, whose ``routing`` field is the decompiler hint
(``"dotnet"`` for managed PEs, else ``"native"``).
"""

from __future__ import annotations

import json
import re

from .. import runner

ENTROPY_PACKED_THRESHOLD = 7.2


def build_hash_argv(cfg, sample_path: str) -> list[str]:
    python = cfg.paths.tools.get("python", "python")
    return [python, f"{cfg.paths.vm_helpers_dir}/hash_helper.py", sample_path]


def build_diec_argv(cfg, sample_path: str) -> list[str]:
    return [cfg.paths.tools["diec"], "-j", sample_path]


def build_sigcheck_argv(cfg, sample_path: str) -> list[str]:
    # -accepteula: a freshly-reverted VM has no accepted EULA, so without it sigcheck
    # prints the license and exits with no signature data (a registry accept is wiped
    # by the snapshot revert, so the flag is the durable fix).
    return [cfg.paths.tools["sigcheck"], "-accepteula", "-nobanner", "-a", sample_path]


def parse_hash(stdout: str) -> dict:
    """Every hash field the helper sent.

    It computed size and ssdeep from the start; the four-key whitelist here threw
    both away before they could reach the state.
    """
    try:
        data = json.loads(stdout)
    except ValueError:  # json.JSONDecodeError subclasses ValueError
        return {}
    keys = ("md5", "sha1", "sha256", "entropy", "size", "ssdeep", "code_entropy")
    return {k: data[k] for k in keys if k in data}


# Every DIE type whose job is to hide the real code. Cryptor, obfuscator and
# joiner hide it as surely as a packer does.
_PACKER_TYPES = ("packer", "protector", "cryptor", "obfuscator", "joiner")
# A stock install engine with the payload in its overlay or resources: Ghidra on
# it reads the engine, not the payload, but it is not packing.
_WRAPPER_TYPES = ("installer", "sfx")


def _scan_diec_text(stdout: str) -> tuple[str, str, str, str, list[str]]:
    compiler, linker, library, packer, wrapper = "", "", "", "", ""
    detections: list[str] = []
    for line in stdout.splitlines():
        low = line.lower()
        value = line.split(":", 1)[-1].strip() or line.strip()
        if any(t in low for t in _PACKER_TYPES):
            detections.append(line.strip())
            packer = packer or value
        elif any(t in low for t in _WRAPPER_TYPES):
            detections.append(line.strip())
            wrapper = wrapper or value
        elif "compiler" in low:
            detections.append(line.strip())
            compiler = compiler or value
        elif "linker" in low:
            detections.append(line.strip())
            linker = linker or value
        elif "library" in low:
            detections.append(line.strip())
            library = library or value
    return compiler or linker, library, packer, wrapper, detections


def _diec_label(value: dict) -> str:
    """DIE's own rendering of a detection, or one assembled from its parts.

    `string` already carries the type, name, version and confidence detail in
    the form an analyst cites - "Compiler: Microsoft Visual C/C++(19.38)[LTCG/C]"
    - so it is preferred over re-assembling them.
    """
    rendered = (value.get("string") or "").strip()
    if rendered:
        return rendered
    label = " ".join(p for p in (value.get("name"), value.get("version")) if p).strip()
    info = value.get("info") or ""
    if info:
        label = f"{label} [{info}]".strip()
    vtype = (value.get("type") or "").strip()
    return f"{vtype}: {label}" if vtype and label else label


def parse_diec(stdout: str) -> dict:
    """Every DIE detection, plus the first packer and compiler as headline fields.

    Accepts DIE JSON (`-j`) or falls back to text. The headline fields keep the
    first match per category because `is_packed`, `routing` and the ranking read
    them; `detections` is what stops a second packer - or the version and
    confidence detail - from vanishing.

    A `compiler` detection beats a `linker` one even when DIE reports the linker
    first, which it does for MSVC. Both used to race for the same slot, and
    `routing_for` reads it: a managed sample whose linker line arrived first
    would have been routed to Ghidra instead of the .NET decompiler.

    `library` is kept for the same reason. DIE tags the CLR as a library, so a
    .NET assembly can name no compiler at all - only the MSVC linker it carries
    - and `routing_for` needs the library slot to see that it is managed.

    `wrapper` is the first installer/SFX, kept apart from `packer_detected` so a
    signed NSIS installer is not scored as packed.
    """
    compiler, linker, library, packer, wrapper = "", "", "", "", ""
    detections: list[str] = []
    try:
        data = json.loads(stdout)
        for det in data.get("detects", []):
            for value in det.get("values", []) if isinstance(det, dict) else []:
                vtype = (value.get("type") or "").lower()
                label = f"{value.get('name') or ''} {value.get('version') or ''}".strip()
                detections.append(_diec_label(value))
                if vtype in _PACKER_TYPES and not packer:
                    packer = label
                elif vtype in _WRAPPER_TYPES and not wrapper:
                    wrapper = label
                elif vtype == "compiler" and not compiler:
                    compiler = label
                elif vtype == "linker" and not linker:
                    linker = label
                elif vtype == "library" and not library:
                    library = label
    except ValueError:  # json.JSONDecodeError subclasses ValueError
        compiler, library, packer, wrapper, detections = _scan_diec_text(stdout)
    return {
        "compiler": compiler or linker,
        "library": library,
        "packer_detected": packer,
        "wrapper_detected": wrapper,
        "detections": list(dict.fromkeys(d for d in detections if d)),
    }


def _sigcheck_field(stdout: str, label: str) -> str:
    """One `Label:<tab>value` line from sigcheck's output.

    "n/a" is sigcheck's own placeholder for an absent field, so returning it
    verbatim would put the literal string in the report's signature line.
    """
    m = re.search(rf"^\s*{label}:\s*(.+)$", stdout, re.IGNORECASE | re.MULTILINE)
    value = m.group(1).strip() if m else ""
    return "" if value.lower() == "n/a" else value


def parse_sigcheck(stdout: str) -> dict:
    """Signature status plus the signer identity `sigcheck -a` also prints.

    Only `Verified:` used to be read, so the report could not tell "signed by a
    real CA" from "signed by a look-alike publisher" - which is exactly the
    template's Spoofed case.

    Company / Description / Product / versions are deliberately not read here:
    sigcheck takes them from the PE's own VERSIONINFO, which peinfo now extracts
    at the source (`sample_metadata.version_info`), and MachineType duplicates
    the machine field.
    """
    status = _sigcheck_field(stdout, "Verified")
    return {
        "is_signed": status.lower() == "signed",
        "signature_status": status,
        "publisher": _sigcheck_field(stdout, "Publisher"),
        "signing_date": _sigcheck_field(stdout, "Signing date"),
    }


def routing_for(compiler: str, library: str = "") -> str:
    """`dotnet` when either DIE slot names a managed runtime.

    The library slot is not optional detail: DIE tags the CLR as a *library*,
    leaving the MSVC linker every .NET assembly carries as the only
    compiler-ish detection. Reading `compiler` alone routed a managed sample
    to Ghidra, which decompiles the stub and silently misses the payload.
    """
    low = f"{compiler} {library}".lower()
    if any(tok in low for tok in (".net", "mono", "managed", "msil", "clr")):
        return "dotnet"
    return "native"


def run(cfg, transport, case, sample_path: str, sample_format: str = "pe") -> dict:
    steps = {
        "hash": ("triage", build_hash_argv(cfg, sample_path)),
        "diec": ("triage", build_diec_argv(cfg, sample_path)),
        "sigcheck": ("triage", build_sigcheck_argv(cfg, sample_path)),
    }
    outputs: dict[str, str] = {}
    for name, (tool, argv) in steps.items():
        res = runner.run_tool(cfg, transport, tool, argv, sample_path)
        transport.write_text(f"{case.tool_logs}/triage_{name}_raw.txt", res.stdout)
        outputs[name] = res.stdout

    hashes = parse_hash(outputs["hash"])
    diec = parse_diec(outputs["diec"])
    sig = parse_sigcheck(outputs["sigcheck"])

    entropy = hashes.get("entropy")
    code_entropy = hashes.get("code_entropy")
    # Whole-file entropy counts a signed installer's compressed overlay as packing
    # and misses a packed stub carrying large plain resources; the code sections
    # are where packing shows. Whole-file stays the fallback for shellcode, whose
    # every byte is code.
    basis = code_entropy if code_entropy is not None else entropy
    is_packed = bool(diec.get("packer_detected")) or (
        basis is not None and basis > ENTROPY_PACKED_THRESHOLD
    )

    # Omitted, not sent empty: _deep_merge replaces wholesale, so an absent
    # ssdeep (ppdeep is optional on the VM) must not blank a recorded one.
    metadata = {
        "hashes": {
            k: hashes[k] for k in ("md5", "sha1", "sha256", "ssdeep") if hashes.get(k)
        },
    }
    if hashes.get("size"):
        metadata["file_size"] = hashes["size"]

    patch = {
        "sample_metadata": metadata,
        "triage_results": {
            "is_signed": sig["is_signed"],
            "signature_status": sig["signature_status"],
            "publisher": sig["publisher"],
            "signing_date": sig["signing_date"],
            "compiler": diec["compiler"],
            "packer_detected": diec["packer_detected"],
            "wrapper_detected": diec["wrapper_detected"],
            "detections": diec["detections"],
            "is_packed": is_packed,
            "entropy": entropy,
            "code_entropy": code_entropy,
            "routing": "native" if sample_format != "pe" else routing_for(diec["compiler"], diec["library"]),
        },
    }
    if diec["wrapper_detected"]:
        patch["critical_alerts"] = [
            f"DIE identifies an installer/SFX wrapper ({diec['wrapper_detected']}): "
            f"the code a decompiler reads is the stock install engine, not the "
            f"payload. The payload is in the overlay or resources - recover it with "
            f"extract_child (pe_info overlay / resource_entries give the extent) "
            f"before drawing conclusions from the decompiled code or capa."
        ]
    return patch
