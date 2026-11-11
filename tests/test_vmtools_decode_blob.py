"""Tests for the decode_blob VM helper (core/runner/vmtools/decode_blob.py).

``pefile`` is a VM-only dependency (requirements-vm.txt), so ``resolve_offset``
imports it inside the function body and these tests inject a fake into
sys.modules - the same trick tests/test_vmtools_peinfo.py uses.

The fake PE deliberately carries the case-002 geometry (image base 0x400000,
.data at RVA 0x12000 with raw offset 0x10C00), so the mapping test doubles as a
regression check on the one address translation that has been done for real.
"""

from __future__ import annotations

import hashlib
import sys
import types

import pytest

from core.runner.vmtools.decode_blob import (
    add_bytes,
    analyze,
    aplib_depack,
    apply_chain,
    apply_key,
    chacha20,
    extract_strings,
    hexdump,
    inflate_bytes,
    parse_key,
    rc4,
    read_slice,
    resolve_offset,
    rotate,
)


class _FakeSection:
    def __init__(self, name, va, vsize, raw_offset, raw_size):
        self.Name = name
        self.VirtualAddress = va
        self.Misc_VirtualSize = vsize
        self.PointerToRawData = raw_offset
        self.SizeOfRawData = raw_size


class _FakePE:
    def __init__(self, path, fast_load=False):
        self.sections = [
            _FakeSection(b".text\x00\x00\x00", 0x1000, 0x1F40, 0x400, 0x2000),
            _FakeSection(b".data\x00\x00\x00", 0x12000, 0x1000, 0x10C00, 0x1000),
            # no raw data on disk: a VA here has no file offset at all
            _FakeSection(b".bss\x00\x00\x00\x00", 0x13000, 0x1000, 0x0, 0x0),
            # partially backed: virtual size 0x2000 but only 0x1000 bytes on disk,
            # the zero-padded-tail shape a .data section commonly has
            _FakeSection(b".tail\x00\x00\x00", 0x20000, 0x2000, 0x1F000, 0x1000),
        ]
        self.OPTIONAL_HEADER = types.SimpleNamespace(ImageBase=0x400000)


@pytest.fixture
def fake_pefile(monkeypatch):
    monkeypatch.setitem(sys.modules, "pefile", types.SimpleNamespace(PE=_FakePE))


@pytest.fixture
def blob_file(tmp_path):
    """A file whose .data region holds a known plaintext, stored XOR 0xFF.

    Built here rather than committed: a binary fixture would match .gitignore
    and must never enter the repo.
    """
    path = tmp_path / "sample.bin"
    plaintext = b"MZ\x90\x00hello from the payload"
    body = bytearray(b"\x00" * 0x11000)
    body[0x10C00:0x10C00 + len(plaintext)] = bytes(b ^ 0xFF for b in plaintext)
    path.write_bytes(bytes(body))
    return str(path), plaintext


# --- parse_key -------------------------------------------------------------- #

@pytest.mark.parametrize("text,expected", [
    ("ff", b"\xff"),
    ("FF", b"\xff"),
    ("0xff", b"\xff"),
    ("0XFF", b"\xff"),
    ("deadbeef", b"\xde\xad\xbe\xef"),
])
def test_parse_key_accepts_hex(text, expected):
    assert parse_key(text) == expected


@pytest.mark.parametrize("text", ["f", "fff", "zz", "0x", "", "0xgg", "ff ff"])
def test_parse_key_rejects_non_hex_and_odd_lengths(text):
    with pytest.raises(ValueError):
        parse_key(text)


# --- apply_key -------------------------------------------------------------- #

def test_apply_key_round_trips_a_single_byte_key():
    assert apply_key(apply_key(b"secret", b"\xff"), b"\xff") == b"secret"


def test_apply_key_repeats_a_multi_byte_key():
    assert apply_key(b"\x00\x00\x00\x00", b"\x01\x02") == b"\x01\x02\x01\x02"


def test_an_empty_key_is_the_identity():
    assert apply_key(b"abc", b"") == b"abc"


# --- resolve_offset --------------------------------------------------------- #

def test_a_va_maps_to_the_case_002_file_offset(fake_pefile):
    # The real translation from case 002: DAT_00412000 lives at file offset 0x10C00.
    offset, section = resolve_offset("sample.bin", 0x412000)
    assert (offset, section) == (0x10C00, ".data")


def test_a_va_inside_text_maps_correctly(fake_pefile):
    assert resolve_offset("sample.bin", 0x401100) == (0x500, ".text")


def test_a_va_in_no_section_is_an_error(fake_pefile):
    with pytest.raises(ValueError, match="no section"):
        resolve_offset("sample.bin", 0x499000)


def test_a_va_below_the_image_base_is_an_error(fake_pefile):
    with pytest.raises(ValueError, match="image base"):
        resolve_offset("sample.bin", 0x1000)


def test_a_va_in_a_section_with_no_raw_data_is_an_error(fake_pefile):
    # .bss is allocated at runtime and has nothing on disk. Silently returning
    # offset 0 here would hand back unrelated header bytes as "the blob".
    with pytest.raises(ValueError, match="no raw data"):
        resolve_offset("sample.bin", 0x413000)


def test_a_va_in_the_backed_part_of_a_partially_backed_section_still_resolves(fake_pefile):
    assert resolve_offset("sample.bin", 0x420500) == (0x1F500, ".tail")


class _FakeOvershootPE:
    """.a's SizeOfRawData overshoots its own VA span far enough to reach into
    .b's VA range. Membership must be capped at the next section's start, or
    .a wins addresses that actually belong to .b."""

    def __init__(self, path, fast_load=False):
        self.sections = [
            _FakeSection(b".a\x00\x00\x00\x00\x00\x00", 0x1000, 0x100, 0x400, 0x2000),
            _FakeSection(b".b\x00\x00\x00\x00\x00\x00", 0x2000, 0x1000, 0x2400, 0x1000),
        ]
        self.OPTIONAL_HEADER = types.SimpleNamespace(ImageBase=0x400000)


@pytest.fixture
def fake_pefile_overshoot(monkeypatch):
    monkeypatch.setitem(sys.modules, "pefile", types.SimpleNamespace(PE=_FakeOvershootPE))


def test_an_oversized_section_does_not_swallow_the_next_sections_va(fake_pefile_overshoot):
    assert resolve_offset("sample.bin", 0x402100) == (0x2500, ".b")


def test_a_va_in_a_sections_virtual_only_tail_is_an_error(fake_pefile):
    # .tail declares 0x2000 of virtual size but only 0x1000 bytes on disk - the
    # zero-padded-tail shape a .data section commonly has. A VA past the raw
    # 0x1000 bytes must fail, not resolve to an offset past this section's data.
    with pytest.raises(ValueError, match="virtual-only tail"):
        resolve_offset("sample.bin", 0x421500)


# --- read_slice: bounds are errors, never short reads ----------------------- #

def test_read_slice_returns_the_exact_range(blob_file):
    path, _ = blob_file
    assert len(read_slice(path, 0x10C00, 0x20)) == 0x20


def test_an_offset_past_eof_is_an_error(blob_file):
    path, _ = blob_file
    with pytest.raises(ValueError, match="past EOF"):
        read_slice(path, 0x20000, 0x10)


def test_a_length_running_past_eof_is_an_error(blob_file):
    """The failure mode this guards: a truncated blob decodes to plausible
    garbage, and an analyst may conclude the payload is inert."""
    path, _ = blob_file
    with pytest.raises(ValueError, match="past EOF"):
        read_slice(path, 0x10FF0, 0x100)


@pytest.mark.parametrize("offset,length", [(-1, 0x10), (0x100, 0), (0x100, -5)])
def test_nonsense_ranges_are_errors(blob_file, offset, length):
    path, _ = blob_file
    with pytest.raises(ValueError):
        read_slice(path, offset, length)


# --- analyze: the composed operation --------------------------------------- #

def test_analyze_by_va_decodes_the_blob(fake_pefile, blob_file):
    path, plaintext = blob_file
    result = analyze(path, va=0x412000, length=len(plaintext), xor="ff")

    assert result["starts_with_mz"] is True
    assert result["length"] == len(plaintext)
    assert result["source"]["offset"] == 0x10C00
    assert result["source"]["section"] == ".data"
    assert result["source"]["xor"] == "ff"


def test_analyze_by_offset_needs_no_pe_parse(blob_file):
    # No fake_pefile fixture here on purpose: --offset must work on a file that
    # is not a parseable PE at all, e.g. raw shellcode dumped from a resource.
    path, plaintext = blob_file
    result = analyze(path, offset=0x10C00, length=len(plaintext), xor="ff")

    assert result["starts_with_mz"] is True
    assert result["source"]["section"] is None


def test_analyze_requires_exactly_one_address_form(blob_file):
    path, _ = blob_file
    with pytest.raises(ValueError, match="exactly one"):
        analyze(path, length=0x10)
    with pytest.raises(ValueError, match="exactly one"):
        analyze(path, va=0x412000, offset=0x10C00, length=0x10)


def test_no_key_means_a_raw_slice(blob_file):
    path, plaintext = blob_file
    result = analyze(path, offset=0x10C00, length=len(plaintext))
    # Still encoded, so it must NOT look like a PE.
    assert result["starts_with_mz"] is False


def test_analyze_never_writes_anything(tmp_path, blob_file):
    """The decoded payload of a dropper is live code. It must exist only in
    memory - no temp file, no sibling artifact, on the VM or the host."""
    path, plaintext = blob_file
    before = set(tmp_path.iterdir())

    analyze(path, offset=0x10C00, length=len(plaintext), xor="ff")

    assert set(tmp_path.iterdir()) == before


# --- hexdump ---------------------------------------------------------------- #

def test_hexdump_renders_offset_hex_and_ascii():
    out = hexdump(b"MZ\x90\x00hello", 256)
    assert out.startswith("00000000  4d 5a 90 00 68 65 6c 6c 6f")
    assert out.rstrip().endswith("MZ..hello")


def test_hexdump_honours_the_limit():
    assert len(hexdump(b"\x00" * 4096, 16).splitlines()) == 1


def test_hexdump_of_an_empty_buffer_is_empty():
    assert hexdump(b"", 256) == ""


# --- extract_strings -------------------------------------------------------- #

def test_ascii_runs_are_found_forward():
    found = extract_strings(b"\x01\x02codemark\xff\xfe")
    assert "codemark" in found["forward"]["ascii"]


def test_short_runs_are_ignored():
    assert extract_strings(b"\x00abc\x00")["forward"]["ascii"] == []


def test_utf16le_runs_are_found_forward():
    buf = "ntdll.dll".encode("utf-16-le")
    assert "ntdll.dll" in extract_strings(buf)["forward"]["utf16le"]


def test_a_character_reversed_utf16_config_is_recovered():
    """The case-002 C2 config was stored with its CHARACTERS reversed.

    Byte-reversing that buffer restores character order but flips the byte order
    of every code unit, so the recovered text is UTF-16BE, not LE. That is why
    the reversed pass scans a BE pattern too - without it, the config stays
    invisible and the C2 address is never recovered.
    """
    plain = "|o1:8886|p1:203.0.113.93"
    stored = plain[::-1].encode("utf-16-le")

    found = extract_strings(stored)

    assert plain in found["reversed"]["utf16be"]
    assert not any(plain in s for s in found["forward"]["utf16le"])


def test_a_reversed_ascii_string_is_recovered():
    stored = b"\x00" + b"kramedoc" + b"\x00"
    assert "codemark" in extract_strings(stored)["reversed"]["ascii"]


def test_both_passes_are_always_reported():
    found = extract_strings(b"\x00" * 32)
    assert set(found) == {"forward", "reversed"}
    for pass_result in found.values():
        assert set(pass_result) == {"ascii", "utf16le", "utf16be"}


# --- analyze wires the report in ------------------------------------------- #

def test_analyze_reports_a_hexdump_and_both_string_passes(blob_file):
    path, plaintext = blob_file
    result = analyze(path, offset=0x10C00, length=len(plaintext), xor="ff", head=32)

    assert result["hexdump"].startswith("00000000  4d 5a 90 00")
    assert "hello from the payload" in result["strings"]["forward"]["ascii"]
    assert set(result["strings"]) == {"forward", "reversed"}


def test_the_head_limit_bounds_the_hexdump_not_the_decode(blob_file):
    # A small --head must not shorten the blob: sha256 and the strings still
    # cover the whole range, only the dump is truncated.
    path, plaintext = blob_file
    small = analyze(path, offset=0x10C00, length=len(plaintext), xor="ff", head=16)
    full = analyze(path, offset=0x10C00, length=len(plaintext), xor="ff", head=256)

    assert small["sha256"] == full["sha256"]
    assert len(small["hexdump"]) < len(full["hexdump"])
    assert small["strings"] == full["strings"]


# --- AES ------------------------------------------------------------------- #
#
# Key and IV are case 007's real recovered pair, the same way the resolve_offset
# tests carry case 002's real geometry: if the transform regresses, it regresses
# against a blob that was actually met in an engagement.

CASE_007_KEY = "c26db93183191ddc6c1e1ae3a8da13e1573bd880681e1beb5782a96f92d9db2b"
CASE_007_IV = "e8b445efbe6ef7d82fca4e99b61b52fe"


def _encrypt(plaintext: bytes, key: bytes, iv: bytes | None) -> bytes:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    mode = modes.ECB() if iv is None else modes.CBC(iv)
    enc = Cipher(algorithms.AES(key), mode).encryptor()
    return enc.update(plaintext) + enc.finalize()


@pytest.fixture
def aes_blob_file(tmp_path):
    """A file holding AES-256-CBC ciphertext at offset 0x1000.

    Block-aligned plaintext on purpose: the helper does not strip padding, so a
    32-byte plaintext keeps the round-trip byte-exact.
    """
    plaintext = b"MZ\x90\x00c2=158.174.50.97" + b"\x00" * 12
    assert len(plaintext) == 32
    ct = _encrypt(plaintext, bytes.fromhex(CASE_007_KEY), bytes.fromhex(CASE_007_IV))

    path = tmp_path / "aes_sample.bin"
    body = bytearray(b"\x00" * 0x2000)
    body[0x1000:0x1000 + len(ct)] = ct
    path.write_bytes(bytes(body))
    return str(path), plaintext, len(ct)


def test_aes_cbc_decrypts_the_blob(aes_blob_file):
    path, plaintext, ct_len = aes_blob_file

    result = analyze(path, offset=0x1000, length=ct_len,
                     aes_key=CASE_007_KEY, aes_iv=CASE_007_IV, aes_mode="cbc")

    assert result["starts_with_mz"] is True
    assert "c2=158.174.50.97" in result["strings"]["forward"]["ascii"]
    assert result["sha256"] == hashlib.sha256(plaintext).hexdigest()


def test_aes_ecb_decrypts_without_an_iv(tmp_path):
    # set_Mode was called explicitly on this sample, so the mode is NOT the .NET
    # CBC default. ECB is the likely alternative and must be reachable.
    plaintext = b"MZ\x90\x00ecb payload here" + b"\x00" * 12
    ct = _encrypt(plaintext, bytes.fromhex(CASE_007_KEY), None)
    path = tmp_path / "ecb.bin"
    path.write_bytes(ct)

    result = analyze(path=str(path), offset=0, length=len(ct),
                     aes_key=CASE_007_KEY, aes_mode="ecb")

    assert result["starts_with_mz"] is True


def test_the_wrong_key_does_not_yield_the_plaintext(aes_blob_file):
    """A wrong key must produce garbage, never a partial or plausible decode."""
    path, plaintext, ct_len = aes_blob_file
    wrong = "00" * 32

    result = analyze(path, offset=0x1000, length=ct_len,
                     aes_key=wrong, aes_iv=CASE_007_IV, aes_mode="cbc")

    assert result["starts_with_mz"] is False
    assert result["sha256"] != hashlib.sha256(plaintext).hexdigest()


def test_cbc_without_an_iv_is_an_error(aes_blob_file):
    path, _, ct_len = aes_blob_file
    with pytest.raises(ValueError, match="iv"):
        analyze(path, offset=0x1000, length=ct_len,
                aes_key=CASE_007_KEY, aes_mode="cbc")


def test_ecb_with_an_iv_is_an_error(aes_blob_file):
    """Silently ignoring an IV would let an analyst believe a wrong-mode decode
    succeeded. ECB takes no IV, so passing one is a contradiction, not a nicety."""
    path, _, ct_len = aes_blob_file
    with pytest.raises(ValueError, match="ECB takes no iv"):
        analyze(path, offset=0x1000, length=ct_len,
                aes_key=CASE_007_KEY, aes_iv=CASE_007_IV, aes_mode="ecb")


@pytest.mark.parametrize("key_hex", ["00" * 8, "00" * 15, "00" * 20, "00" * 33])
def test_a_key_that_is_not_an_aes_key_length_is_an_error(aes_blob_file, key_hex):
    path, _, ct_len = aes_blob_file
    with pytest.raises(ValueError, match="16, 24, or 32"):
        analyze(path, offset=0x1000, length=ct_len,
                aes_key=key_hex, aes_iv=CASE_007_IV, aes_mode="cbc")


@pytest.mark.parametrize("iv_hex", ["00" * 8, "00" * 15, "00" * 17, "00" * 32])
def test_an_iv_that_is_not_one_block_is_an_error(aes_blob_file, iv_hex):
    path, _, ct_len = aes_blob_file
    with pytest.raises(ValueError, match="iv for cbc must be 16 bytes"):
        analyze(path, offset=0x1000, length=ct_len,
                aes_key=CASE_007_KEY, aes_iv=iv_hex, aes_mode="cbc")


def test_a_ciphertext_that_is_not_block_aligned_is_an_error(aes_blob_file):
    """The case-007 blob extent was bracketed by entropy probing, so the first
    length tried will not be block-aligned. That must fail loudly: AES over a
    misaligned range is exactly the 'plausible garbage' read_slice refuses."""
    path, _, ct_len = aes_blob_file
    with pytest.raises(ValueError, match="multiple of the 16-byte AES block"):
        analyze(path, offset=0x1000, length=ct_len - 1,
                aes_key=CASE_007_KEY, aes_iv=CASE_007_IV, aes_mode="cbc")


def test_an_unknown_mode_is_an_error(aes_blob_file):
    # This used "gcm" until gcm became a supported mode. Any mode the helper
    # does not implement must be refused rather than silently defaulted, so the
    # stand-in has to be a mode that is genuinely absent.
    path, _, ct_len = aes_blob_file
    with pytest.raises(ValueError, match="aes_mode"):
        analyze(path, offset=0x1000, length=ct_len,
                aes_key=CASE_007_KEY, aes_iv=CASE_007_IV, aes_mode="xts")


def test_xor_and_aes_together_are_an_error(aes_blob_file):
    """Two transforms in one call has no defined order. The helper's doctrine is
    to compose transforms into one key, not to stack differently-typed ones."""
    path, _, ct_len = aes_blob_file
    with pytest.raises(ValueError, match="one transform per call"):
        analyze(path, offset=0x1000, length=ct_len, xor="ff",
                aes_key=CASE_007_KEY, aes_iv=CASE_007_IV, aes_mode="cbc")


def test_an_iv_without_a_key_is_an_error(aes_blob_file):
    path, _, ct_len = aes_blob_file
    with pytest.raises(ValueError, match="aes_key"):
        analyze(path, offset=0x1000, length=ct_len, aes_iv=CASE_007_IV)


def test_the_report_echoes_the_aes_parameters(aes_blob_file):
    # The key and IV are themselves IOCs for this family, so the report records
    # which pair produced this decode.
    path, _, ct_len = aes_blob_file

    source = analyze(path, offset=0x1000, length=ct_len, aes_key=CASE_007_KEY,
                     aes_iv=CASE_007_IV, aes_mode="cbc")["source"]

    assert source["xor"] is None
    assert source["aes"] == {
        "mode": "cbc", "key": CASE_007_KEY, "iv": CASE_007_IV, "tag": None,
        # CBC carries no integrity claim to make, so this is not "unverified" -
        # only gcm-without-a-tag is.
        "authenticated": True,
    }
    assert source["transform"] == "aes-cbc"


def test_a_plain_slice_reports_no_aes_block(blob_file):
    path, plaintext = blob_file
    result = analyze(path, offset=0x10C00, length=len(plaintext), xor="ff")
    assert result["source"]["aes"] is None


def test_aes_padding_is_left_in_place(tmp_path):
    """PKCS7 is not stripped: set_Padding was called explicitly on this sample,
    so the padding mode is unknown, and a wrong unpad either throws or silently
    eats real payload bytes. The trailing block stays visible in the hexdump."""
    plaintext = b"MZ\x90\x00payload" + bytes([5]) * 5
    assert len(plaintext) == 16
    ct = _encrypt(plaintext, bytes.fromhex(CASE_007_KEY), None)
    path = tmp_path / "padded.bin"
    path.write_bytes(ct)

    result = analyze(path=str(path), offset=0, length=len(ct),
                     aes_key=CASE_007_KEY, aes_mode="ecb")

    assert result["length"] == 16
    assert result["sha256"] == hashlib.sha256(plaintext).hexdigest()


def test_aes_never_writes_anything(tmp_path, aes_blob_file):
    path, _, ct_len = aes_blob_file
    before = set(tmp_path.iterdir())

    analyze(path, offset=0x1000, length=ct_len,
            aes_key=CASE_007_KEY, aes_iv=CASE_007_IV, aes_mode="cbc")

    assert set(tmp_path.iterdir()) == before


# ---------------------------------------------------------------------------
# A20: the report template lists RC4 first and it could not be decoded at all
# ---------------------------------------------------------------------------

def _rc4_reference(key: bytes, data: bytes) -> bytes:
    """Textbook RC4, written out here so the test does not trust the implementation."""
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) % 256
        s[i], s[j] = s[j], s[i]
    out = bytearray()
    i = j = 0
    for byte in data:
        i = (i + 1) % 256
        j = (j + s[i]) % 256
        s[i], s[j] = s[j], s[i]
        out.append(byte ^ s[(s[i] + s[j]) % 256])
    return bytes(out)


def test_rc4_matches_a_reference_implementation():
    key, plain = b"Secret", b"config: c2=http://evil.example/gate.php"
    assert rc4(key, _rc4_reference(key, plain)) == plain


def test_rc4_is_its_own_inverse():
    key, plain = bytes.fromhex("deadbeef"), b"x" * 64
    assert rc4(key, rc4(key, plain)) == plain


def test_rc4_with_an_empty_key_is_refused():
    # A zero-length key would divide by zero in the KSA; refusing beats a crash.
    with pytest.raises(ValueError):
        rc4(b"", b"data")


@pytest.mark.parametrize("shift", [1, 3, 7])
def test_rol_round_trips_through_ror(shift):
    data = bytes(range(256))
    assert rotate(rotate(data, shift), 8 - shift) == data


def test_rol_of_zero_is_the_identity():
    assert rotate(b"abc", 0) == b"abc"


def test_rol_rotates_within_the_byte():
    # 0x81 rol 1 == 0x03: the high bit wraps to the low one rather than being lost.
    assert rotate(b"\x81", 1) == b"\x03"


@pytest.mark.parametrize("shift", [-1, 8, 9])
def test_a_rotation_outside_one_byte_is_refused(shift):
    with pytest.raises(ValueError):
        rotate(b"a", shift)


def test_add_wraps_modulo_256():
    assert add_bytes(b"\xff\x00", 1) == b"\x00\x01"


def test_add_of_the_complement_is_a_subtraction():
    # sub 0x10 is add 0xf0, which is why there is no --sub flag: one operation
    # covers both, the same composition rule --xor already relies on.
    assert add_bytes(add_bytes(b"hello", 0x10), 0xF0) == b"hello"


def test_inflate_round_trips_zlib():
    import zlib

    payload = b"MZ" + b"config data " * 40
    assert inflate_bytes(zlib.compress(payload), "zlib") == payload


def test_inflate_round_trips_gzip():
    import gzip

    payload = b"MZ" + b"config data " * 40
    assert inflate_bytes(gzip.compress(payload), "gzip") == payload


def test_inflate_round_trips_raw_deflate():
    import zlib

    payload = b"config data " * 40
    comp = zlib.compressobj(wbits=-15)
    raw = comp.compress(payload) + comp.flush()
    assert inflate_bytes(raw, "raw") == payload


def test_inflate_refuses_an_unnamed_container():
    # Auto-detecting the container would be guessing, which is the one thing
    # this tool does not do.
    with pytest.raises(ValueError):
        inflate_bytes(b"\x78\x9c", "guess")


def test_inflate_reports_corrupt_input_rather_than_returning_garbage():
    with pytest.raises(ValueError, match="zlib"):
        inflate_bytes(b"not compressed at all", "zlib")


def _compress(payload: bytes, container: str) -> bytes:
    import gzip
    import zlib

    if container == "gzip":
        return gzip.compress(payload)
    comp = zlib.compressobj(wbits=15 if container == "zlib" else -15)
    return comp.compress(payload) + comp.flush()


@pytest.fixture
def small_cap(monkeypatch):
    import core.runner.vmtools.decode_blob as helper

    monkeypatch.setattr(helper, "DECOMPRESS_MAX_BYTES", 1024)


@pytest.mark.parametrize("container", ["zlib", "gzip", "raw"])
def test_inflate_refuses_output_past_the_cap(small_cap, container):
    with pytest.raises(ValueError, match="cap"):
        inflate_bytes(_compress(bytes(2048), container), container)


def test_inflate_allows_output_exactly_at_the_cap(small_cap):
    assert inflate_bytes(_compress(bytes(1024), "zlib"), "zlib") == bytes(1024)


def test_inflate_refuses_a_truncated_stream():
    with pytest.raises(ValueError, match="zlib"):
        inflate_bytes(_compress(b"config data " * 40, "zlib")[:-4], "zlib")


def test_a_chain_inflate_step_honours_the_cap(small_cap):
    with pytest.raises(ValueError, match="cap"):
        apply_chain(_compress(bytes(2048), "zlib"), [{"inflate": "zlib"}])


class _APStream:
    """Emits aPLib tokens in the depacker's read order: a tag byte is reserved at
    the point its first bit is needed, so tag and data bytes interleave."""

    def __init__(self, first: int):
        self.out = bytearray([first])
        self._tag = self._left = 0

    def bit(self, b: int):
        if not self._left:
            self._tag, self._left = len(self.out), 8
            self.out.append(0)
        self._left -= 1
        self.out[self._tag] |= b << self._left
        return self

    def byte(self, v: int):
        self.out.append(v)
        return self

    def gamma(self, v: int):
        tail = bin(v)[3:]
        for i, c in enumerate(tail):
            self.bit(int(c)).bit(int(i < len(tail) - 1))
        return self

    def literal(self, v: int):
        return self.bit(0).byte(v)

    def nibble(self, offs: int):
        for b in (1, 1, 1, *((offs >> i) & 1 for i in (3, 2, 1, 0))):
            self.bit(b)
        return self

    def short(self, offs: int, length: int):
        return self.bit(1).bit(1).bit(0).byte((offs << 1) | (length - 2))

    def match(self, high: int, low: int, length: int):
        return self.bit(1).bit(0).gamma(high).byte(low).gamma(length)

    def rep(self, length: int):
        return self.bit(1).bit(0).gamma(2).gamma(length)

    def end(self) -> bytes:
        return bytes(self.short(0, 2).out)


def _every_token() -> _APStream:
    return (_APStream(ord("A")).literal(ord("B")).literal(ord("C"))
            .match(3, 3, 2)          # LWM 0: offset (3-3)<<8|3, short-offset length +2
            .literal(ord("x"))
            .rep(3)                  # LWM 0 and high 2: reuse the last offset
            .match(2, 1, 2)          # LWM 1: offset (2-2)<<8|1
            .nibble(0).nibble(5)
            .short(4, 3))


def test_aplib_depacks_every_token_kind():
    assert aplib_depack(_every_token().end()) == b"ABCABCAxCAxxxxx\x00xxx\x00"


@pytest.mark.parametrize("offs, bonus", [(1300, 1), (32005, 2)])
def test_aplib_far_matches_get_their_length_bonus(offs, bonus):
    lits = bytes((i * 7 + 3) & 0xFF for i in range(offs))
    s = _APStream(lits[0])
    for b in lits[1:]:
        s.literal(b)
    stream = s.match((offs >> 8) + 3, offs & 0xFF, 2).end()
    assert aplib_depack(stream) == lits + lits[:2 + bonus]


def test_aplib_ignores_bytes_after_the_end_marker():
    assert aplib_depack(_every_token().end() + b"\xcc" * 16) == b"ABCABCAxCAxxxxx\x00xxx\x00"


BAD_APLIB = {
    "empty": b"",
    "no end marker": bytes(_every_token().out),
    "offset before output start": _APStream(ord("A")).nibble(5).end(),
    "zero offset": _APStream(ord("A")).literal(1).match(3, 0, 2).end(),
    "repeat before any match": _APStream(ord("A")).rep(2).end(),
}


@pytest.mark.parametrize("stream", BAD_APLIB.values(), ids=BAD_APLIB)
def test_aplib_refuses_a_malformed_stream(stream):
    with pytest.raises(ValueError, match="aplib"):
        aplib_depack(stream)


def test_aplib_refuses_output_past_the_cap(small_cap):
    with pytest.raises(ValueError, match="cap"):
        aplib_depack(_APStream(0).literal(0).match(3, 1, 2000).end())


def test_aplib_refuses_a_runaway_gamma_without_building_it(small_cap):
    s = _APStream(0).literal(0).bit(1).bit(0).gamma(3).byte(1)
    for _ in range(100_000):
        s.bit(1).bit(1)
    with pytest.raises(ValueError, match="cap"):
        aplib_depack(s.end())


def test_a_chain_aplib_step_depacks():
    assert apply_chain(_every_token().end(), [{"aplib": True}]) == b"ABCABCAxCAxxxxx\x00xxx\x00"


# --- analyze(): each transform reachable, and still one per call ------------ #

def test_analyze_applies_rc4(tmp_path):
    plain = b"MZ\x90\x00rc4 payload here"
    path = tmp_path / "s.bin"
    path.write_bytes(b"\x00" * 0x100 + _rc4_reference(b"key", plain))

    out = analyze(str(path), offset=0x100, length=len(plain), rc4_key="6b6579")

    assert out["strings"]["forward"]["ascii"][0].endswith("rc4 payload here")
    assert out["starts_with_mz"] is True
    assert out["source"]["transform"] == "rc4"


def test_analyze_applies_base64(tmp_path):
    import base64 as b64

    blob = b64.b64encode(b"MZ\x90\x00base64 wrapped payload")
    path = tmp_path / "s.bin"
    path.write_bytes(blob)

    out = analyze(str(path), offset=0, length=len(blob), base64=True)

    assert out["starts_with_mz"] is True
    assert out["source"]["transform"] == "base64"


def test_base64_rejects_input_that_is_not_base64(tmp_path):
    path = tmp_path / "s.bin"
    path.write_bytes(b"!!!! not base64 !!!!")
    with pytest.raises(ValueError):
        analyze(str(path), offset=0, length=20, base64=True)


def test_analyze_applies_add(tmp_path):
    plain = b"added payload"
    path = tmp_path / "s.bin"
    path.write_bytes(bytes((b + 0x10) % 256 for b in plain))

    out = analyze(str(path), offset=0, length=len(plain), add="f0")

    assert plain.decode() in out["strings"]["forward"]["ascii"][0]


def test_analyze_applies_rol(tmp_path):
    plain = b"rotated payload"
    stored = bytes(((b >> 3) | (b << 5)) & 0xFF for b in plain)  # ror 3
    path = tmp_path / "s.bin"
    path.write_bytes(stored)

    out = analyze(str(path), offset=0, length=len(plain), rol=3)

    assert plain.decode() in out["strings"]["forward"]["ascii"][0]


def test_analyze_applies_inflate(tmp_path):
    import zlib

    plain = b"MZ" + b"inflated config " * 20
    blob = zlib.compress(plain)
    path = tmp_path / "s.bin"
    path.write_bytes(blob)

    out = analyze(str(path), offset=0, length=len(blob), inflate="zlib")

    assert out["length"] == len(plain)
    assert out["source"]["transform"] == "inflate:zlib"


@pytest.mark.parametrize(
    "kwargs",
    [
        {"xor": "ff", "rc4_key": "aa"},
        {"xor": "ff", "base64": True},
        {"rc4_key": "aa", "add": "10"},
        {"rol": 3, "inflate": "zlib"},
        {"base64": True, "aes_key": "00" * 16, "aes_mode": "ecb"},
        {"add": "10", "rol": 1},
        {"rc4_key": "aa", "chacha20_key": "00" * 32, "chacha20_nonce": "00" * 8,
         "chacha20_counter": 0},
    ],
)
def test_two_transforms_in_one_call_are_refused(tmp_path, kwargs):
    # The whole design: two differently-typed transforms have no defined order,
    # so the analyst composes them or calls twice.
    path = tmp_path / "s.bin"
    path.write_bytes(b"\x00" * 64)
    with pytest.raises(ValueError, match="one transform"):
        analyze(str(path), offset=0, length=32, **kwargs)


def test_no_transform_is_still_a_raw_slice(tmp_path):
    path = tmp_path / "s.bin"
    path.write_bytes(b"raw bytes here!!")
    out = analyze(str(path), offset=0, length=16)
    assert out["source"]["transform"] is None


# --- AES: the stream modes, and block alignment applying only to block modes - #

def _aes(key: bytes, mode, data: bytes) -> bytes:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms

    enc = Cipher(algorithms.AES(key), mode).encryptor()
    return enc.update(data) + enc.finalize()


def test_aes_ctr_decrypts_a_stream(tmp_path):
    from cryptography.hazmat.primitives.ciphers import modes

    key, nonce = bytes(range(16)), bytes(range(16, 32))
    plain = b"MZ\x90\x00ctr payload, not block aligned"
    path = tmp_path / "s.bin"
    path.write_bytes(_aes(key, modes.CTR(nonce), plain))

    out = analyze(str(path), offset=0, length=len(plain), aes_key=key.hex(),
                  aes_iv=nonce.hex(), aes_mode="ctr")

    assert out["starts_with_mz"] is True
    assert out["length"] == len(plain)  # no padding invented, no truncation


def test_aes_cfb_decrypts_a_stream(tmp_path):
    # Encrypt through the same lookup the helper uses: CFB moved to
    # hazmat.decrepit, and importing it from primitives warns on the way out.
    from core.runner.vmtools.decode_blob import _cfb_mode

    key, iv = bytes(range(16)), bytes(range(16, 32))
    plain = b"cfb payload of 37 bytes exactly!!!!!!"
    path = tmp_path / "s.bin"
    path.write_bytes(_aes(key, _cfb_mode()(iv), plain))

    out = analyze(str(path), offset=0, length=len(plain), aes_key=key.hex(),
                  aes_iv=iv.hex(), aes_mode="cfb")

    assert plain.decode() in out["strings"]["forward"]["ascii"][0]


def test_aes_gcm_decrypts_without_a_tag_and_says_it_is_unverified(tmp_path):
    from cryptography.hazmat.primitives.ciphers import modes

    key, nonce = bytes(range(16)), bytes(range(12))
    plain = b"MZ\x90\x00gcm config payload"
    enc_mode = modes.GCM(nonce)
    path = tmp_path / "s.bin"
    path.write_bytes(_aes(key, enc_mode, plain))

    out = analyze(str(path), offset=0, length=len(plain), aes_key=key.hex(),
                  aes_iv=nonce.hex(), aes_mode="gcm")

    # Recovering the config matters; authenticating it does not, and claiming
    # a verified decrypt without the tag would be the lie.
    assert out["starts_with_mz"] is True
    assert out["source"]["aes"]["authenticated"] is False


@pytest.mark.parametrize("mode", ["ctr", "cfb", "gcm"])
def test_a_stream_mode_does_not_require_block_alignment(tmp_path, mode):
    path = tmp_path / "s.bin"
    path.write_bytes(b"\x00" * 64)
    # 37 bytes: refusing this for a stream cipher would be wrong, the alignment
    # rule belongs to CBC and ECB alone.
    out = analyze(str(path), offset=0, length=37, aes_key="00" * 16,
                  aes_iv="00" * 16, aes_mode=mode)
    assert out["length"] == 37


@pytest.mark.parametrize("mode", ["cbc", "ecb"])
def test_a_block_mode_still_refuses_a_misaligned_range(tmp_path, mode):
    path = tmp_path / "s.bin"
    path.write_bytes(b"\x00" * 64)
    kwargs = {"aes_iv": "00" * 16} if mode == "cbc" else {}
    with pytest.raises(ValueError, match="block"):
        analyze(str(path), offset=0, length=37, aes_key="00" * 16,
                aes_mode=mode, **kwargs)


@pytest.mark.parametrize("mode", ["ctr", "cfb"])
def test_a_stream_mode_still_requires_its_iv(tmp_path, mode):
    path = tmp_path / "s.bin"
    path.write_bytes(b"\x00" * 64)
    with pytest.raises(ValueError, match="iv"):
        analyze(str(path), offset=0, length=32, aes_key="00" * 16, aes_mode=mode)


def test_the_transform_is_named_in_the_report(tmp_path):
    # The report template asks for the algorithm; the analyst should be able to
    # copy it out of the artifact rather than remember which call produced it.
    path = tmp_path / "s.bin"
    path.write_bytes(b"\x00" * 64)
    out = analyze(str(path), offset=0, length=32, xor="ff")
    assert out["source"]["transform"] == "xor"
    assert out["source"]["xor"] == "ff"


def test_the_spec_parser_rejects_an_abbreviated_flag():
    from core.runner.vmtools.decode_blob import _build_spec_parser

    with pytest.raises(SystemExit):
        _build_spec_parser().parse_args(["x.bin", "--spec", "s.json", "--sav", "o.tmp"])


def test_the_legacy_parser_rejects_an_abbreviated_flag():
    from core.runner.vmtools.decode_blob import _build_parser

    with pytest.raises(SystemExit):
        _build_parser().parse_args(["x.bin", "--offset", "0", "--le", "8"])


# --- ChaCha20 ---------------------------------------------------------------- #

RFC8439_KEY = bytes(range(32))
RFC8439_NONCE = bytes.fromhex("000000000000004a00000000")
RFC8439_PLAIN = (b"Ladies and Gentlemen of the class of '99: If I could offer you only "
                 b"one tip for the future, sunscreen would be it.")
# RFC 8439 section 2.4.2, counter 1.
RFC8439_CIPHER = bytes.fromhex(
    "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b"
    "f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8"
    "07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736"
    "5af90bbf74a35be6b40b8eedf2785e42874d"
)
# All-zero key, nonce and counter: the keystream both layouts share.
ZERO_KEYSTREAM = bytes.fromhex(
    "76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7"
    "da41597c5157488d7724e03fb8d84a376a43b8f41518a11cc387b669b2ee6586"
)
NONCE8 = bytes(range(8))


def test_chacha20_matches_rfc8439():
    assert chacha20(RFC8439_KEY, RFC8439_NONCE, 1, RFC8439_CIPHER) == RFC8439_PLAIN


def test_chacha20_original_layout_matches_the_zero_vector():
    assert chacha20(bytes(32), bytes(8), 0, bytes(64)) == ZERO_KEYSTREAM


def test_the_original_layout_puts_the_counter_in_words_12_and_13():
    # In RFC 8439 the nonce's first word is state word 13, so an original-layout
    # counter's high half there must give the same keystream.
    counter = 0x1_00000002
    djb = chacha20(RFC8439_KEY, NONCE8, counter, bytes(128))
    ietf = chacha20(RFC8439_KEY, (counter >> 32).to_bytes(4, "little") + NONCE8,
                    counter & 0xFFFFFFFF, bytes(128))
    assert djb == ietf


def test_entries_decrypted_in_order_equal_one_range_at_counter_zero():
    # Case 005's shape: FUN_140004020 writes the counter back after every
    # 0x40-byte entry, so entry i is block i of one continuous keystream.
    plain = b"".join(f"https://c2-{i}.example/gate".ljust(64, "\0").encode() for i in range(3))
    table = chacha20(RFC8439_KEY, NONCE8, 0, plain)
    entries = b"".join(chacha20(RFC8439_KEY, NONCE8, i, table[i * 64:(i + 1) * 64])
                       for i in range(3))
    assert entries == plain


@pytest.mark.parametrize(
    "key,nonce,counter",
    [
        (bytes(16), NONCE8, 0),             # 128-bit key
        (bytes(32), bytes(16), 0),          # cryptography's counter+nonce form
        (bytes(32), bytes(24), 0),          # XChaCha20
        (bytes(32), NONCE8, -1),
        (bytes(32), NONCE8, True),
        (bytes(32), RFC8439_NONCE, 1 << 32),  # past RFC 8439's 32-bit counter
        (bytes(32), NONCE8, 1 << 64),
    ],
)
def test_chacha20_refuses_bad_parameters(key, nonce, counter):
    with pytest.raises(ValueError):
        chacha20(key, nonce, counter, bytes(64))


def test_chacha20_refuses_a_range_that_wraps_the_low_counter_word():
    assert len(chacha20(bytes(32), NONCE8, 0xFFFFFFFF, bytes(64))) == 64
    with pytest.raises(ValueError, match="wraps"):
        chacha20(bytes(32), NONCE8, 0xFFFFFFFF, bytes(65))


def test_analyze_applies_chacha20(tmp_path):
    plain = b"MZ\x90\x00chacha20 payload here"
    path = tmp_path / "s.bin"
    path.write_bytes(b"\x00" * 0x100 + chacha20(RFC8439_KEY, NONCE8, 0, plain))

    out = analyze(str(path), offset=0x100, length=len(plain),
                  chacha20_key=RFC8439_KEY.hex(), chacha20_nonce=NONCE8.hex(),
                  chacha20_counter=0)

    assert out["starts_with_mz"] is True
    assert out["source"]["transform"] == "chacha20"
    assert out["source"]["chacha20"] == {"key": RFC8439_KEY.hex(), "nonce": NONCE8.hex(),
                                         "counter": 0, "layout": "djb"}


@pytest.mark.parametrize(
    "kwargs",
    [
        {"chacha20_key": "00" * 32, "chacha20_counter": 0},
        {"chacha20_key": "00" * 32, "chacha20_nonce": "00" * 8},
        {"chacha20_nonce": "00" * 8, "chacha20_counter": 0},
        {"chacha20_counter": 0},
    ],
)
def test_analyze_chacha20_parameters_travel_together(tmp_path, kwargs):
    path = tmp_path / "s.bin"
    path.write_bytes(b"\x00" * 64)
    with pytest.raises(ValueError, match="chacha20"):
        analyze(str(path), offset=0, length=64, **kwargs)


def test_a_chain_step_applies_chacha20():
    step = {"chacha20": {"key": RFC8439_KEY.hex(), "nonce": RFC8439_NONCE.hex(), "counter": 1}}
    assert apply_chain(RFC8439_CIPHER, [step]) == RFC8439_PLAIN


STANDARD_DIAGONALS = [[0, 5, 10, 15], [1, 6, 11, 12], [2, 7, 8, 13], [3, 4, 9, 14]]
# Case 003's cipher core: the last two diagonal quarter-rounds reuse words 12 and 13.
CASE003_DIAGONALS = [[0, 5, 10, 15], [1, 6, 11, 12], [2, 7, 12, 13], [3, 4, 13, 14]]
# RFC8439_PLAIN under CASE003_DIAGONALS, computed by emulating the sample's own x86
# round loop, so the oracle is independent of the Python implementation.
CASE003_CIPHER = bytes.fromhex(
    "5eb919d8e90415bca8d9419eba4d85093c74766ff1efd05a683ca03fe7fcc2a2"
    "e10439f853bf719d248d49344fca39f995fe6ba23f5dbe4f45795b08ba9f8d3e"
    "2b5d9d7b86bc5b0caf2375981f4b6c97e3973fd6529346a97f0aed2eb64f03e0"
    "e889509fa2353bc1a64f31868f3da4d48651"
)


@pytest.mark.parametrize("diagonals, cipher", [
    (STANDARD_DIAGONALS, RFC8439_CIPHER),
    (CASE003_DIAGONALS, CASE003_CIPHER),
], ids=["standard reproduces rfc8439", "case003 matches the emulated decoder"])
def test_chacha20_with_explicit_diagonals(diagonals, cipher):
    assert chacha20(RFC8439_KEY, RFC8439_NONCE, 1, cipher, diagonals=diagonals) == RFC8439_PLAIN


def test_explicit_diagonals_keep_the_original_layout_counter():
    assert chacha20(bytes(32), bytes(8), 0, bytes(64), diagonals=STANDARD_DIAGONALS) \
        == ZERO_KEYSTREAM


def test_a_chain_step_applies_custom_diagonals():
    step = {"chacha20": {"key": RFC8439_KEY.hex(), "nonce": RFC8439_NONCE.hex(), "counter": 1,
                         "diagonals": CASE003_DIAGONALS}}
    assert apply_chain(CASE003_CIPHER, [step]) == RFC8439_PLAIN


@pytest.mark.parametrize("diagonals", [
    STANDARD_DIAGONALS[:3],
    [[0, 5, 10], *STANDARD_DIAGONALS[1:]],
    [[0, 5, 10, 16], *STANDARD_DIAGONALS[1:]],
    [[0, 5, 5, 15], *STANDARD_DIAGONALS[1:]],
])
def test_chacha20_refuses_malformed_diagonals(diagonals):
    with pytest.raises(ValueError, match="diagonal"):
        chacha20(bytes(32), bytes(12), 0, bytes(64), diagonals=diagonals)


def test_the_cli_parses_the_chacha20_flags():
    from core.runner.vmtools.decode_blob import _build_parser

    args = _build_parser().parse_args([
        "x.bin", "--offset", "0", "--len", "0x40", "--chacha20-key", "00" * 32,
        "--chacha20-nonce", "00" * 8, "--chacha20-counter", "0x1",
    ])
    assert (args.chacha20_key, args.chacha20_nonce, args.chacha20_counter) == ("00" * 32, "00" * 8, 1)


# --- custom chain steps ------------------------------------------------------ #

CUSTOM_SRC = "def decode(data, params):\n    return data\n"


def _custom(key="ff"):
    return {"custom": {"name": "xor_fake", "source": CUSTOM_SRC, "params": {"key": key}}}


class _FakeRunner:
    instances: list = []
    fail_on_call: int | None = None

    def __init__(self):
        self.calls = []
        type(self).instances.append(self)

    job_limits = {"active_processes": 1, "memory_bytes": 123, "kill_on_close": True}

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        return None

    def run(self, source, params, data):
        from core.runner.vmtools.custom_step import CustomStepError

        self.calls.append(data)
        if len(self.calls) == type(self).fail_on_call:
            raise CustomStepError("boom")
        key = bytes.fromhex(params["key"])
        return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


@pytest.fixture
def fake_runner(monkeypatch):
    from core.runner.vmtools import custom_step

    _FakeRunner.instances = []
    _FakeRunner.fail_on_call = None
    monkeypatch.setattr(custom_step, "CustomStepRunner", _FakeRunner)
    return _FakeRunner


def _spec_file(tmp_path, steps, ranges=((0, 4),), batch=False):
    path = tmp_path / "s.bin"
    path.write_bytes(bytes(range(16)))
    spec = {"steps": steps, "batch": batch, "head": 16,
            "ranges": [{"offset": o, "length": n} for o, n in ranges]}
    return str(path), spec


def test_a_chain_step_applies_a_custom_decoder():
    assert apply_chain(b"\x01", [_custom()], runner=_FakeRunner()) == b"\xfe"


def test_a_custom_step_without_a_runner_is_a_value_error():
    with pytest.raises(ValueError, match="custom"):
        apply_chain(b"\x01", [_custom()])


def test_custom_step_after_inflate_gets_inflated_bytes():
    import zlib

    runner = _FakeRunner()
    apply_chain(zlib.compress(b"AB"), [{"inflate": "zlib"}, _custom()], runner=runner)
    assert runner.calls == [b"AB"]


def test_analyze_spec_uses_one_runner_per_call(tmp_path, fake_runner):
    from core.runner.vmtools.decode_blob import analyze_spec

    path, spec = _spec_file(tmp_path, [_custom(), _custom("01")], ((0, 4), (4, 4), (8, 4)), batch=True)
    analyze_spec(path, spec)
    assert len(fake_runner.instances) == 1
    assert len(fake_runner.instances[0].calls) == 6


def test_analyze_spec_without_custom_builds_no_runner(tmp_path, fake_runner):
    from core.runner.vmtools.decode_blob import analyze_spec

    path, spec = _spec_file(tmp_path, [{"xor": "ff"}])
    analyze_spec(path, spec)
    assert fake_runner.instances == []


def test_custom_echo_has_hash_not_source(tmp_path, fake_runner):
    from core.runner.vmtools.custom_step import source_sha256
    from core.runner.vmtools.decode_blob import analyze_spec

    path, spec = _spec_file(tmp_path, [_custom()])
    echoed = analyze_spec(path, spec)["source"]["transform"][0]
    assert echoed == {"custom": {"name": "xor_fake", "source_sha256": source_sha256(CUSTOM_SRC),
                                 "params": {"key": "ff"}}}


def test_one_failing_custom_range_does_not_fail_the_batch(tmp_path, fake_runner):
    from core.runner.vmtools.decode_blob import analyze_spec

    fake_runner.fail_on_call = 2
    path, spec = _spec_file(tmp_path, [_custom()], ((0, 4), (4, 4), (8, 4)), batch=True)
    results = analyze_spec(path, spec)["results"]
    assert ["error" in r for r in results] == [False, True, False]
    assert "boom" in results[1]["error"]


def test_custom_report_names_the_job_limits(tmp_path, fake_runner):
    from core.runner.vmtools.decode_blob import analyze_spec

    path, spec = _spec_file(tmp_path, [_custom()], ((0, 4), (4, 4)), batch=True)
    batch = analyze_spec(path, spec)["results"]
    assert all(r["source"]["custom_job"] == fake_runner.job_limits for r in batch)
    path, spec = _spec_file(tmp_path, [{"xor": "ff"}])
    assert "custom_job" not in analyze_spec(path, spec)["source"]


def test_save_writes_a_custom_then_xor_chain_and_echoes_it_hash_only(tmp_path, fake_runner):
    from core.runner.vmtools.custom_step import source_sha256
    from core.runner.vmtools.decode_blob import analyze_spec

    path, spec = _spec_file(tmp_path, [_custom("ff"), {"xor": "0f"}])
    saved = tmp_path / "out.tmp"
    source = analyze_spec(path, spec, save=str(saved))["source"]
    assert saved.read_bytes() == bytes([0xF0, 0xF1, 0xF2, 0xF3])
    assert source["transform"] == [
        {"custom": {"name": "xor_fake", "source_sha256": source_sha256(CUSTOM_SRC),
                    "params": {"key": "ff"}}},
        {"xor": "0f"}]
    assert source["custom_job"] == fake_runner.job_limits


def test_custom_step_module_is_importable_from_the_package(tmp_path, fake_runner):
    from core.runner.vmtools import decode_blob

    path, spec = _spec_file(tmp_path, [_custom()])
    decode_blob.analyze_spec(path, spec)
    assert decode_blob.custom_step.CustomStepRunner


@pytest.fixture
def no_custom_step(monkeypatch):
    from core.runner.vmtools import decode_blob

    import core.runner.vmtools as package

    monkeypatch.setattr(decode_blob, "custom_step", None, raising=False)
    monkeypatch.delattr(package, "custom_step", raising=False)
    for name in ("core.runner.vmtools.custom_step", "custom_step"):
        monkeypatch.setitem(sys.modules, name, None)


def test_built_in_spec_works_when_custom_step_cannot_be_imported(tmp_path, no_custom_step):
    from core.runner.vmtools.decode_blob import analyze_spec

    path, spec = _spec_file(tmp_path, [{"xor": "ff"}])
    assert analyze_spec(path, spec)["length"] == 4


def test_custom_spec_without_custom_step_module_fails_clearly(tmp_path, no_custom_step):
    from core.runner.vmtools.decode_blob import analyze_spec

    path, spec = _spec_file(tmp_path, [_custom()])
    with pytest.raises(ValueError, match="custom_step"):
        analyze_spec(path, spec)


@pytest.mark.parametrize("steps", [
    [{"xor": "ff"}, {"rol": 1}],
    [{"xor": {"custom": 1}}],
])
def test_only_a_step_keyed_custom_opens_a_runner(tmp_path, fake_runner, steps):
    from core.runner.vmtools.decode_blob import analyze_spec

    path, spec = _spec_file(tmp_path, steps)
    try:
        analyze_spec(path, spec)
    except Exception:
        pass
    assert fake_runner.instances == []


def _run_isolated_script(tmp_path, steps):
    import json
    import shutil
    import subprocess

    from core.runner.vmtools import decode_blob

    helper_dir = tmp_path / "helpers"
    helper_dir.mkdir()
    shutil.copy(decode_blob.__file__, helper_dir / "decode_blob.py")
    data = tmp_path / "data.bin"
    data.write_bytes(b"\x01\x02\x03\x04")
    spec = tmp_path / "spec.json"
    spec.write_text(json.dumps({"steps": steps, "batch": False, "head": 16,
                                "ranges": [{"offset": 0, "length": 4}]}))
    proc = subprocess.run([sys.executable, str(helper_dir / "decode_blob.py"), str(data),
                           "--spec", str(spec)], capture_output=True, text=True, timeout=30)
    return proc, json.loads(proc.stdout)


def test_script_without_custom_step_sibling_still_runs_a_built_in_spec(tmp_path):
    proc, out = _run_isolated_script(tmp_path, [{"xor": "ff"}])
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert out["sha256"] == hashlib.sha256(b"\xfe\xfd\xfc\xfb").hexdigest()


def test_script_without_custom_step_sibling_refuses_a_custom_spec(tmp_path):
    proc, out = _run_isolated_script(tmp_path, [_custom()])
    assert proc.returncode != 0
    assert "custom steps need custom_step.py" in out["error"]
