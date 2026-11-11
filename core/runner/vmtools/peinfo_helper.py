"""Extract PE structure (imports, sections, exports, signature) as JSON.

Runs ON THE VM (needs ``pefile`` from requirements-vm.txt). Reads the sample as
DATA only — never executes it. This is the headless replacement for the
PEStudio / CFF Explorer manual inspection step.
Usage: python peinfo_helper.py <path>   ->  JSON on stdout
"""

from __future__ import annotations

import collections
import hashlib
import json
import math
import sys

# IMAGE_SCN_MEM_* — a writable+executable section is a shellcode-cave tell, and
# entropy alone cannot see it.
_SCN_EXECUTE = 0x20000000
_SCN_READ = 0x40000000
_SCN_WRITE = 0x80000000

_IMAGE_FILE_DLL = 0x2000
_DEBUG_TYPE_CODEVIEW = 2

# A malformed callback array can point anywhere; stop rather than walk the file.
_MAX_TLS_CALLBACKS = 64
# A hostile resource tree can hold thousands of leaves; past this the list is a
# flood, and the cap is reported as a partial error rather than hidden.
_MAX_RESOURCE_ENTRIES = 256


def _permissions(characteristics: int) -> str:
    return "".join(
        letter if characteristics & bit else "-"
        for bit, letter in ((_SCN_READ, "r"), (_SCN_WRITE, "w"), (_SCN_EXECUTE, "x"))
    )


def _text(value) -> str:
    """A pefile byte field as text, with the trailing NUL padding removed."""
    if isinstance(value, bytes):
        return value.rstrip(b"\x00").decode("utf-8", "replace")
    return str(value or "")


def _import_entries(descriptors, suffix: str) -> tuple[list[str], dict[str, list[str]]]:
    """Flat API names plus the same imports attributed to the DLL they came from.

    Two shapes because they have two consumers: the flat list feeds capability
    categorisation on the host, the per-DLL map is the citable record. An import
    with no name at all survives only as ``#<ordinal>`` — pefile resolves the
    ordinals it has a table for (ws2_32, oleaut32) and leaves the rest nameless,
    and dropping those loses the import entirely, which is the point of importing
    that way.
    """
    names: list[str] = []
    by_dll: dict[str, list[str]] = {}
    for entry in descriptors or []:
        dll = _text(getattr(entry, "dll", b"")) or "unknown"
        bucket = by_dll.setdefault(f"{dll}{suffix}", [])
        for imp in getattr(entry, "imports", None) or []:
            name = _text(imp.name) if imp.name else ""
            ordinal = getattr(imp, "ordinal", None)
            if name:
                names.append(name)
                bucket.append(f"{name} (ordinal {ordinal})" if ordinal else name)
            elif ordinal is not None:
                bucket.append(f"#{ordinal}")
    return names, by_dll


def _tls_callbacks(pe) -> list[str]:
    tls = getattr(pe, "DIRECTORY_ENTRY_TLS", None)
    address = getattr(getattr(tls, "struct", None), "AddressOfCallBacks", 0)
    if not address:
        return []
    pointer_size = 8 if pe.OPTIONAL_HEADER.Magic == 0x20B else 4
    read = pe.get_qword_at_rva if pointer_size == 8 else pe.get_dword_at_rva
    rva = address - pe.OPTIONAL_HEADER.ImageBase

    callbacks: list[str] = []
    while len(callbacks) < _MAX_TLS_CALLBACKS:
        value = read(rva + len(callbacks) * pointer_size)
        if not value:
            break
        callbacks.append(hex(value))
    return callbacks


def _pdb_path(pe) -> str:
    for entry in getattr(pe, "DIRECTORY_ENTRY_DEBUG", None) or []:
        if getattr(entry.struct, "Type", None) != _DEBUG_TYPE_CODEVIEW:
            continue
        pdb = getattr(getattr(entry, "entry", None), "PdbFileName", None)
        if pdb:
            return _text(pdb)
    return ""


def _version_info(pe) -> dict[str, str]:
    out: dict[str, str] = {}
    for group in getattr(pe, "FileInfo", None) or []:
        for struct in group or []:
            for table in getattr(struct, "StringTable", None) or []:
                for key, value in (getattr(table, "entries", None) or {}).items():
                    out.setdefault(_text(key), _text(value))
    return out


def _resources(pe, pefile) -> list[str]:
    root = getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None)
    types: list[str] = []
    for entry in getattr(root, "entries", None) or []:
        rid = getattr(entry.struct, "Id", None)
        name = pefile.RESOURCE_TYPE.get(rid)
        types.append(str(name if name else rid))
    return list(dict.fromkeys(types))


def _entropy(buf: bytes) -> float:
    n = len(buf)
    if not n:
        return 0.0
    return -sum(c / n * math.log2(c / n) for c in collections.Counter(buf).values())


def _resource_entries(pe, pefile) -> list[dict]:
    """Every resource leaf with the file offset decode_blob and extract_child take.

    Returns at most one entry past the cap, so compute() can tell a full list
    from a capped one.
    """
    data = pe.__data__
    entries: list[dict] = []
    root = getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None)
    for type_entry in getattr(root, "entries", None) or []:
        rid = type_entry.struct.Id
        rtype = str(pefile.RESOURCE_TYPE.get(rid) or rid)
        for name_entry in getattr(getattr(type_entry, "directory", None), "entries", None) or []:
            name = _text(name_entry.name) if name_entry.name else str(name_entry.id)
            for lang_entry in getattr(getattr(name_entry, "directory", None), "entries", None) or []:
                if len(entries) > _MAX_RESOURCE_ENTRIES:
                    return entries
                struct = lang_entry.data.struct
                entry = {"type": rtype, "name": name, "lang": lang_entry.id,
                         "offset": None, "size": struct.Size}
                try:
                    entry["offset"] = pe.get_offset_from_rva(struct.OffsetToData)
                except Exception:
                    pass
                if entry["offset"] is None or entry["offset"] + struct.Size > len(data):
                    entry["out_of_bounds"] = True
                else:
                    blob = bytes(data[entry["offset"]:entry["offset"] + struct.Size])
                    entry["entropy"] = round(_entropy(blob), 4)
                    entry["sha256"] = hashlib.sha256(blob).hexdigest()
                entries.append(entry)
    return entries


def compute(path: str) -> dict:
    import pefile

    pe = pefile.PE(path, fast_load=True)
    pe.parse_data_directories(
        directories=[
            pefile.DIRECTORY_ENTRY[name]
            for name in (
                "IMAGE_DIRECTORY_ENTRY_IMPORT",
                "IMAGE_DIRECTORY_ENTRY_EXPORT",
                "IMAGE_DIRECTORY_ENTRY_SECURITY",
                "IMAGE_DIRECTORY_ENTRY_TLS",
                "IMAGE_DIRECTORY_ENTRY_DEBUG",
                "IMAGE_DIRECTORY_ENTRY_RESOURCE",
                "IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT",
            )
        ]
    )

    imports, by_dll = _import_entries(
        getattr(pe, "DIRECTORY_ENTRY_IMPORT", None), ""
    )
    delay_imports, delay_by_dll = _import_entries(
        getattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT", None), " (delay-load)"
    )

    exports: list[str] = []
    for exp in getattr(getattr(pe, "DIRECTORY_ENTRY_EXPORT", None), "symbols", []) or []:
        if exp.name:
            exports.append(_text(exp.name))

    # virtual_address (RVA) + raw_offset make a VA->file-offset mapping possible from
    # this JSON alone: offset = va - image_base - section.virtual_address + raw_offset.
    # Ints, not hex strings: they exist to be subtracted.
    sections = [
        {
            "name": _text(s.Name),
            "virtual_address": s.VirtualAddress,
            "virtual_size": s.Misc_VirtualSize,
            "raw_offset": s.PointerToRawData,
            "raw_size": s.SizeOfRawData,
            "entropy": round(s.get_entropy(), 4),
            "characteristics": hex(s.Characteristics),
            "permissions": _permissions(s.Characteristics),
        }
        for s in pe.sections
    ]

    security = pe.OPTIONAL_HEADER.DATA_DIRECTORY[
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]
    ]
    has_signature = bool(security.VirtualAddress and security.Size)

    is_dotnet = bool(
        pe.OPTIONAL_HEADER.DATA_DIRECTORY[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR"]
        ].VirtualAddress
    )

    entry_rva = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    entry_section = pe.get_section_by_rva(entry_rva)

    result = {
        "imports": list(dict.fromkeys(imports + delay_imports)),
        "imports_by_dll": {**by_dll, **delay_by_dll},
        "exports": exports,
        "sections": sections,
        "image_base": pe.OPTIONAL_HEADER.ImageBase,
        "entry_point": entry_rva,
        "entry_point_section": _text(entry_section.Name) if entry_section else "",
        "has_embedded_signature": has_signature,
        "is_dotnet": is_dotnet,
        "is_dll": bool(pe.FILE_HEADER.Characteristics & _IMAGE_FILE_DLL),
        "machine": hex(pe.FILE_HEADER.Machine),
        "magic": hex(pe.OPTIONAL_HEADER.Magic),
        "timestamp": pe.FILE_HEADER.TimeDateStamp,
    }

    # Each of these reads a structure a hostile sample can malform. Losing the
    # imports because the resource tree is truncated would be the worse failure,
    # so they are attempted individually and a failure is NAMED rather than
    # leaving the field silently absent.
    errors: list[str] = []
    optional = {
        "imphash": lambda: pe.get_imphash(),
        "tls_callbacks": lambda: _tls_callbacks(pe),
        "pdb_path": lambda: _pdb_path(pe),
        "version_info": lambda: _version_info(pe),
        "resources": lambda: _resources(pe, pefile),
        "resource_entries": lambda: _resource_entries(pe, pefile),
        "rich_header_checksum": lambda: _rich_header_checksum(pe),
        "overlay": lambda: _overlay(pe),
    }
    for key, read in optional.items():
        try:
            value = read()
        except Exception as exc:
            errors.append(f"{key}: {type(exc).__name__}: {exc}")
            continue
        if value:
            result[key] = value

    if len(result.get("resource_entries", [])) > _MAX_RESOURCE_ENTRIES:
        del result["resource_entries"][_MAX_RESOURCE_ENTRIES:]
        errors.append(f"resource_entries: more than {_MAX_RESOURCE_ENTRIES} resources, "
                      f"only the first {_MAX_RESOURCE_ENTRIES} are listed")
    result["partial_errors"] = errors
    return result


def _rich_header_checksum(pe) -> str:
    rich = pe.parse_rich_header()
    checksum = (rich or {}).get("checksum")
    return hex(checksum) if checksum else ""


def _overlay(pe) -> dict:
    """Where the bytes past the last section start, and how many there are.

    Droppers and installers stash payloads here, and it is the offset decode_blob
    wants. An authenticode signature also lives in the overlay, so a non-zero
    size is not on its own suspicious.
    """
    offset = pe.get_overlay_data_start_offset()
    if offset is None:
        return {}
    size = len(pe.__data__) - offset
    return {"offset": offset, "size": size} if size > 0 else {}


def main() -> int:
    if len(sys.argv) != 2:
        print(json.dumps({"error": "usage: peinfo_helper.py <path>"}))
        return 2
    try:
        print(json.dumps(compute(sys.argv[1])))
    except Exception as exc:  # surface parse failures as data, don't crash the pipeline
        print(json.dumps({"error": f"{type(exc).__name__}: {exc}"}))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
