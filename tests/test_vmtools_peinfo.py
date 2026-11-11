"""Tests for the peinfo VM helper (core/runner/vmtools/peinfo_helper.py).

``pefile`` is a VM-only dependency (requirements-vm.txt), so it is not installed
on the host. ``compute()`` imports it inside the function body, so injecting a
fake ``sys.modules`` entry is enough to exercise the real mapping logic offline -
the same trick ``test_transport.py`` uses for paramiko.
"""

from __future__ import annotations

import hashlib
import sys
import types

import pytest

from core.runner.vmtools.peinfo_helper import compute

_DIRECTORY_ENTRY = {
    "IMAGE_DIRECTORY_ENTRY_IMPORT": 1,
    "IMAGE_DIRECTORY_ENTRY_EXPORT": 0,
    "IMAGE_DIRECTORY_ENTRY_SECURITY": 4,
    "IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR": 14,
    "IMAGE_DIRECTORY_ENTRY_TLS": 9,
    "IMAGE_DIRECTORY_ENTRY_DEBUG": 6,
    "IMAGE_DIRECTORY_ENTRY_RESOURCE": 2,
    "IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT": 13,
}

_RESOURCE_TYPE = {16: "RT_VERSION", 10: "RT_RCDATA"}

# IMAGE_SCN_MEM_{EXECUTE,READ,WRITE} combined with CNT_CODE / CNT_INITIALIZED_DATA
_RX = 0x60000020
_RWX = 0xE0000020
_R = 0x40000040


class _FakeSection:
    def __init__(self, name, virtual_address, virtual_size, raw_offset, raw_size,
                 entropy, characteristics=_RX):
        self.Name = name
        self.VirtualAddress = virtual_address
        self.Misc_VirtualSize = virtual_size
        self.PointerToRawData = raw_offset
        self.SizeOfRawData = raw_size
        self.Characteristics = characteristics
        self._entropy = entropy

    def get_entropy(self):
        return self._entropy


class _FakeDataDirEntry:
    def __init__(self, virtual_address=0, size=0):
        self.VirtualAddress = virtual_address
        self.Size = size


class _FakeImport:
    def __init__(self, name=None, ordinal=None):
        self.name = name
        self.ordinal = ordinal


class _FakeImportDescriptor:
    def __init__(self, dll, imports):
        self.dll = dll
        self.imports = imports


class _FakeDebugEntry:
    def __init__(self, type_, pdb=None):
        self.struct = types.SimpleNamespace(Type=type_)
        self.entry = types.SimpleNamespace(PdbFileName=pdb) if pdb else None


class _FakeResourceDir:
    def __init__(self, ids):
        self.entries = [types.SimpleNamespace(struct=types.SimpleNamespace(Id=i))
                        for i in ids]


def _resource_tree(*leaves):
    """pefile's three-level type/name/language tree, one leaf per resource.

    Each leaf is (type_id, name, lang, rva, size); a str name is a named resource,
    an int is an ID.
    """
    types_ = []
    for type_id, name, lang, rva, size in leaves:
        lang_entry = types.SimpleNamespace(
            id=lang,
            data=types.SimpleNamespace(struct=types.SimpleNamespace(OffsetToData=rva, Size=size)),
        )
        name_entry = types.SimpleNamespace(
            id=None if isinstance(name, str) else name,
            name=name if isinstance(name, str) else None,
            directory=types.SimpleNamespace(entries=[lang_entry]),
        )
        types_.append(types.SimpleNamespace(
            struct=types.SimpleNamespace(Id=type_id),
            directory=types.SimpleNamespace(entries=[name_entry]),
        ))
    return types.SimpleNamespace(entries=types_)


class _FakeStringTable:
    def __init__(self, entries):
        self.entries = entries


class _FakeFileInfoStruct:
    def __init__(self, key, string_table=None):
        self.Key = key
        if string_table is not None:
            self.StringTable = string_table


class _FakePE:
    """A PE carrying every structure the helper reads, shaped like pefile's."""

    # A NUL-terminated qword callback array at RVA 0x7100.
    _TLS_ARRAY = {0x7100: 0x140001800, 0x7108: 0x140002400, 0x7110: 0}
    _RESOURCE_TREE = None

    def __init__(self, path, fast_load=False):
        self.path = path
        self.parsed_directories = None
        # 0x8000 of sections + 0x1000 of overlay; position-dependent bytes so a
        # hash proves which range was read.
        self.__data__ = bytes(range(256)) * 0x90
        self.sections = [
            _FakeSection(b".text\x00\x00\x00", 0x1000, 0x5A2C, 0x400, 0x5C00, 6.1, _RX),
            _FakeSection(b".rdata\x00\x00", 0x7000, 0x1F40, 0x6000, 0x2000, 4.8, _R),
            # raw_size 0 with a non-zero virtual_size is the classic packer tell
            _FakeSection(b".evil\x00\x00\x00", 0x9000, 0x10000, 0x0, 0x0, 7.9, _RWX),
        ]
        self.OPTIONAL_HEADER = types.SimpleNamespace(
            ImageBase=0x140000000,
            Magic=0x20B,
            AddressOfEntryPoint=0x9100,  # inside .evil, not .text
            DATA_DIRECTORY=[_FakeDataDirEntry() for _ in range(16)],
        )
        self.FILE_HEADER = types.SimpleNamespace(
            Machine=0x8664, TimeDateStamp=0x5F000000, Characteristics=0x2022,
        )
        self.DIRECTORY_ENTRY_IMPORT = [
            _FakeImportDescriptor(b"kernel32.dll", [
                _FakeImport(name=b"VirtualAllocEx"),
                _FakeImport(name=None, ordinal=7),  # ordlookup could not name it
            ]),
            _FakeImportDescriptor(b"ws2_32.dll", [
                # pefile resolves known ordinals itself, so a named import can
                # still have arrived by ordinal.
                _FakeImport(name=b"socket", ordinal=23),
            ]),
        ]
        self.DIRECTORY_ENTRY_DELAY_IMPORT = [
            _FakeImportDescriptor(b"wininet.dll", [_FakeImport(name=b"InternetOpenW")]),
        ]
        self.DIRECTORY_ENTRY_EXPORT = types.SimpleNamespace(
            symbols=[types.SimpleNamespace(name=b"DllMain")]
        )
        self.DIRECTORY_ENTRY_TLS = types.SimpleNamespace(
            struct=types.SimpleNamespace(AddressOfCallBacks=0x140007100)
        )
        self.DIRECTORY_ENTRY_DEBUG = [
            _FakeDebugEntry(2, b"C:\\build\\loader\\Release\\stage1.pdb\x00"),
            _FakeDebugEntry(13),
        ]
        self.DIRECTORY_ENTRY_RESOURCE = self._RESOURCE_TREE or _FakeResourceDir([16, 10, 160])
        self.FileInfo = [[
            _FakeFileInfoStruct(b"StringFileInfo", [_FakeStringTable({
                b"CompanyName": b"Microsoft Corporation",
                b"OriginalFilename": b"svchost.exe",
            })]),
            _FakeFileInfoStruct(b"VarFileInfo"),
        ]]

    def parse_data_directories(self, directories=None):
        self.parsed_directories = directories

    def get_imphash(self):
        return "d41d8cd98f00b204e9800998ecf8427e"

    def get_overlay_data_start_offset(self):
        return 0x8000

    def parse_rich_header(self):
        return {"checksum": 0x75037CFD, "values": [16875897, 4, 9664521, 209]}

    def get_qword_at_rva(self, rva):
        return self._TLS_ARRAY.get(rva, 0)

    def get_dword_at_rva(self, rva):
        return self._TLS_ARRAY.get(rva, 0)

    def get_offset_from_rva(self, rva):
        s = self.get_section_by_rva(rva)
        if s is None:
            raise ValueError(f"RVA {rva:#x} is in no section")
        return rva - s.VirtualAddress + s.PointerToRawData

    def get_section_by_rva(self, rva):
        for s in self.sections:
            if s.VirtualAddress <= rva < s.VirtualAddress + s.Misc_VirtualSize:
                return s
        return None


@pytest.fixture
def fake_pefile(monkeypatch):
    mod = types.SimpleNamespace(
        PE=_FakePE,
        DIRECTORY_ENTRY=dict(_DIRECTORY_ENTRY),
        RESOURCE_TYPE=dict(_RESOURCE_TYPE),
    )
    monkeypatch.setitem(sys.modules, "pefile", mod)
    return mod


@pytest.fixture
def info(fake_pefile):
    return compute("sample.bin")


# --- gap 5: a VA must be mappable to a file offset without re-parsing the PE --- #

def test_sections_carry_virtual_address_and_raw_offset(info):
    text = info["sections"][0]
    assert text["name"] == ".text"
    assert text["virtual_address"] == 0x1000
    assert text["raw_offset"] == 0x400


def test_image_base_is_reported_so_an_absolute_va_can_be_resolved(info):
    # Ghidra reports absolute VAs (0x140001234), but a file offset needs
    # ImageBase to get back to an RVA first. Without it the mapping is guesswork.
    assert info["image_base"] == 0x140000000


def test_an_absolute_va_maps_to_the_right_file_offset(info):
    """The whole point of gap 5: this arithmetic must be possible from the JSON alone."""
    va = 0x140001100  # inside .text

    rva = va - info["image_base"]
    section = next(
        s for s in info["sections"]
        if s["virtual_address"] <= rva < s["virtual_address"] + s["virtual_size"]
    )
    file_offset = rva - section["virtual_address"] + section["raw_offset"]

    assert section["name"] == ".text"
    assert file_offset == 0x500


def test_offsets_are_ints_not_hex_strings(info):
    # They exist to be subtracted; emitting "0x1000" would push parsing onto
    # every consumer.
    section = info["sections"][0]
    assert isinstance(section["virtual_address"], int)
    assert isinstance(section["raw_offset"], int)


def test_existing_section_fields_are_unchanged(info):
    section = info["sections"][2]
    assert section["name"] == ".evil"
    assert section["virtual_size"] == 0x10000
    assert section["raw_size"] == 0
    assert section["entropy"] == 7.9


# --- A2: imports are attributable, and an unnamed ordinal is not dropped ---- #

def test_a_named_import_still_reaches_the_flat_name_list(info):
    assert "VirtualAllocEx" in info["imports"]


def test_every_import_is_attributable_to_its_dll(info):
    # The old loop read entry.imports and never entry.dll, so no import could be
    # traced back to the library it came from.
    assert "VirtualAllocEx" in info["imports_by_dll"]["kernel32.dll"]
    assert "socket (ordinal 23)" in info["imports_by_dll"]["ws2_32.dll"]


def test_an_ordinal_import_pefile_could_not_name_is_recorded_not_dropped(info):
    # `if imp.name:` dropped these silently. Importing by ordinal so the API name
    # never appears as a string is a standard evasion; the ordinal is then all the
    # evidence there is, so losing it loses the import entirely.
    assert "#7" in info["imports_by_dll"]["kernel32.dll"]


def test_an_ordinal_import_pefile_did_name_says_it_came_by_ordinal(info):
    # pefile runs ordlookup itself, so ws2_32/oleaut32 ordinals arrive already
    # named - but "imported by ordinal" is itself the evasion signal and has to
    # survive alongside the name.
    assert info["imports_by_dll"]["ws2_32.dll"] == ["socket (ordinal 23)"]
    assert "socket" in info["imports"]


def test_delay_load_imports_reach_the_capability_categoriser(info):
    # Another way to keep capability APIs out of the import table.
    assert "InternetOpenW" in info["imports"]


def test_a_delay_load_import_is_labelled_as_one(info):
    assert "InternetOpenW" in info["imports_by_dll"]["wininet.dll (delay-load)"]


# --- A2: the structures the old helper never parsed ------------------------- #

def test_imphash_is_reported(info):
    assert info["imphash"] == "d41d8cd98f00b204e9800998ecf8427e"


def test_overlay_offset_and_size_locate_a_stashed_payload(info):
    # There is a decode_blob tool and, before this, no way to discover the offset
    # to point it at. Bytes past the last section are where droppers hide payloads.
    assert info["overlay"] == {"offset": 0x8000, "size": 0x1000}


def test_no_overlay_is_reported_as_absent_not_as_zero_bytes(fake_pefile, monkeypatch):
    monkeypatch.setattr(_FakePE, "get_overlay_data_start_offset", lambda self: None)
    assert "overlay" not in compute("sample.bin")


def test_tls_callbacks_are_walked_to_the_null_terminator(info):
    # Code that runs before the entry point: classic anti-debug and early
    # execution. Ghidra already extracted these; the host was blind to them.
    assert info["tls_callbacks"] == ["0x140001800", "0x140002400"]


def test_section_characteristics_expose_a_writable_executable_section(info):
    assert info["sections"][0]["permissions"] == "r-x"
    assert info["sections"][2]["permissions"] == "rwx"


def test_the_pdb_path_is_extracted_from_the_debug_directory(info):
    # One of the highest-value single strings in a sample: it leaks build paths
    # and usernames.
    assert info["pdb_path"] == "C:\\build\\loader\\Release\\stage1.pdb"


def test_version_info_strings_are_extracted(info):
    # A fake CompanyName is cheap attribution signal.
    assert info["version_info"]["CompanyName"] == "Microsoft Corporation"
    assert info["version_info"]["OriginalFilename"] == "svchost.exe"


def test_resource_types_are_named_where_pefile_knows_them(info):
    assert "RT_VERSION" in info["resources"]
    assert "RT_RCDATA" in info["resources"]


def test_an_unknown_resource_type_is_reported_by_id_not_dropped(info):
    assert "160" in info["resources"]


# --- resource extents: where each resource's bytes are, for decode_blob ---- #

_CABINET = (10, "CABINET", 1033, 0x7110, 0x40)  # IExpress keeps its CAB here


def test_a_resource_entry_gives_its_file_offset_size_and_identity(fake_pefile, monkeypatch):
    monkeypatch.setattr(_FakePE, "_RESOURCE_TREE", _resource_tree(_CABINET))
    [entry] = compute("sample.bin")["resource_entries"]

    assert entry["type"] == "RT_RCDATA"
    assert entry["name"] == "CABINET"
    assert entry["lang"] == 1033
    # RVA 0x7110 sits in .rdata (RVA 0x7000 -> raw 0x6000)
    assert entry["offset"] == 0x6110
    assert entry["size"] == 0x40


def test_a_resource_entry_hashes_the_bytes_at_its_offset(fake_pefile, monkeypatch):
    monkeypatch.setattr(_FakePE, "_RESOURCE_TREE", _resource_tree(_CABINET))
    [entry] = compute("sample.bin")["resource_entries"]

    data = bytes(range(256)) * 0x90
    assert entry["sha256"] == hashlib.sha256(data[0x6110:0x6150]).hexdigest()
    assert entry["entropy"] == 6.0  # 64 distinct bytes


def test_a_resource_with_an_id_name_is_named_by_its_id(fake_pefile, monkeypatch):
    monkeypatch.setattr(_FakePE, "_RESOURCE_TREE", _resource_tree((10, 101, 0, 0x7110, 0x10)))
    assert compute("sample.bin")["resource_entries"][0]["name"] == "101"


@pytest.mark.parametrize(
    "rva,size",
    [
        (0x7F00, 0x5000),     # starts in .rdata, runs past the end of the file
        (0x20000, 0x10),      # RVA in no section at all
    ],
    ids=["past-eof", "unmapped-rva"],
)
def test_a_resource_outside_the_file_is_flagged_not_hashed(fake_pefile, monkeypatch, rva, size):
    monkeypatch.setattr(_FakePE, "_RESOURCE_TREE", _resource_tree((10, 1, 0, rva, size)))
    [entry] = compute("sample.bin")["resource_entries"]

    assert entry["out_of_bounds"] is True
    assert "sha256" not in entry


def test_a_resource_flood_is_capped_and_the_cap_is_named(fake_pefile, monkeypatch):
    leaves = [(10, i, 0, 0x7110, 0x10) for i in range(300)]
    monkeypatch.setattr(_FakePE, "_RESOURCE_TREE", _resource_tree(*leaves))
    result = compute("sample.bin")

    assert len(result["resource_entries"]) == 256
    assert any("resource_entries" in e and "256" in e for e in result["partial_errors"])


def test_a_malformed_resource_tree_costs_only_the_resource_entries(fake_pefile, monkeypatch):
    broken = types.SimpleNamespace(entries=[types.SimpleNamespace(struct=None, directory=None)])
    monkeypatch.setattr(_FakePE, "_RESOURCE_TREE", broken)
    result = compute("sample.bin")

    assert "resource_entries" not in result
    assert any(e.startswith("resource_entries:") for e in result["partial_errors"])
    assert "VirtualAllocEx" in result["imports"]


def test_the_rich_header_checksum_is_reported(info):
    # The build fingerprint MSVC leaves behind. Ghidra already reads the Rich
    # header to detect MSVC and the host never saw it.
    assert info["rich_header_checksum"] == "0x75037cfd"


def test_the_compile_timestamp_is_reported(info):
    assert info["timestamp"] == 0x5F000000


def test_the_entry_point_section_is_named(info):
    # "the entry point is not in .text" is a packer tell that AddressOfEntryPoint
    # alone cannot express.
    assert info["entry_point_section"] == ".evil"
    assert info["entry_point"] == 0x9100


def test_the_optional_header_magic_is_sent_so_file_type_has_a_producer(info):
    assert info["magic"] == "0x20b"
    assert info["is_dll"] is True


def test_existing_top_level_fields_are_unchanged(info):
    assert info["exports"] == ["DllMain"]
    assert info["machine"] == "0x8664"
    assert info["is_dotnet"] is False
    assert info["has_embedded_signature"] is False


# --- one malformed structure must not cost the whole parse ------------------ #

def test_a_structure_that_fails_to_parse_is_named_rather_than_silently_absent(
    fake_pefile, monkeypatch
):
    def boom(self):
        raise ValueError("truncated rich header")

    monkeypatch.setattr(_FakePE, "parse_rich_header", boom)
    result = compute("sample.bin")

    assert "rich_header_checksum" not in result
    assert any("rich_header" in e for e in result["partial_errors"])
    # and everything else still arrived
    assert result["imphash"]
    assert "VirtualAllocEx" in result["imports"]


def test_a_clean_parse_reports_no_partial_errors(info):
    assert info["partial_errors"] == []
