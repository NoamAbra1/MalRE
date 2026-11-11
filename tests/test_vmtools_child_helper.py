"""child_helper.py: adopt an _incoming payload as a read-only <sha256>.bin child."""

import hashlib
import json
import os
import stat
import sys

import pytest

from core.runner.vmtools import child_helper as ch


def _pe() -> bytes:
    head = bytearray(0x80)
    head[:2] = b"MZ"
    head[0x3C:0x40] = (0x40).to_bytes(4, "little")
    head[0x40:0x44] = b"PE\x00\x00"
    return bytes(head)


def _tmp(tmp_path, data: bytes, name="0" * 32):
    d = tmp_path / "_incoming"
    d.mkdir(exist_ok=True)
    p = d / f"{name}.tmp"
    p.write_bytes(data)
    return str(p)


def _parent(tmp_path, data=b"parent bytes"):
    p = tmp_path / ("f" * 64 + ".bin")
    p.write_bytes(data)
    return str(p)


def test_inspect_reports_a_pe_child(tmp_path):
    tmp = _tmp(tmp_path, _pe())
    out = ch.inspect(tmp, "pe", _parent(tmp_path))
    assert out["sha256"] == hashlib.sha256(_pe()).hexdigest()
    assert out["starts_with_mz"] is True and out["format"] == "pe"


def test_shellcode_needs_no_header(tmp_path):
    tmp = _tmp(tmp_path, b"\xb8\x01\x00\x00\x00\xc3")
    assert ch.inspect(tmp, "sc32", _parent(tmp_path))["size"] == 6


REFUSALS = {
    "pe without MZ": (b"\x90" * 128, "pe"),
    "MZ without PE signature": (b"MZ" + b"\x00" * 126, "pe"),
    "empty": (b"", "sc64"),
    "unknown format": (b"x", "elf"),
}


@pytest.mark.parametrize("data,fmt", REFUSALS.values(), ids=REFUSALS)
def test_a_refused_payload_is_deleted(tmp_path, data, fmt):
    tmp = _tmp(tmp_path, data)
    with pytest.raises(ValueError):
        ch.inspect(tmp, fmt, _parent(tmp_path))
    assert not os.path.exists(tmp)


def test_an_oversize_payload_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(ch, "MAX_CHILD_BYTES", 4)
    tmp = _tmp(tmp_path, b"12345")
    with pytest.raises(ValueError, match="bytes"):
        ch.inspect(tmp, "sc32", _parent(tmp_path))
    assert not os.path.exists(tmp)


def test_a_payload_identical_to_its_parent_is_refused(tmp_path):
    tmp = _tmp(tmp_path, b"same bytes")
    with pytest.raises(ValueError, match="the sample itself"):
        ch.inspect(tmp, "sc32", _parent(tmp_path, b"same bytes"))
    assert not os.path.exists(tmp)


def test_place_moves_and_seals_the_child(tmp_path):
    data = b"\xc3" * 8
    tmp = _tmp(tmp_path, data)
    sha = hashlib.sha256(data).hexdigest()
    dest = tmp_path / "002-x" / "sample" / f"{sha}.bin"

    out = ch.place(tmp, str(dest))

    assert out == {"sha256": sha, "path": str(dest), "reused": False}
    assert dest.read_bytes() == data and not os.path.exists(tmp)
    assert not os.stat(dest).st_mode & stat.S_IWRITE


def test_place_reuses_an_existing_child_and_drops_the_duplicate(tmp_path):
    data = b"\xc3" * 8
    sha = hashlib.sha256(data).hexdigest()
    dest = tmp_path / "sample" / f"{sha}.bin"
    dest.parent.mkdir()
    dest.write_bytes(data)
    tmp = _tmp(tmp_path, data)

    assert ch.place(tmp, str(dest))["reused"] is True
    assert not os.path.exists(tmp)


def test_place_refuses_a_dest_that_is_not_the_payload_hash(tmp_path):
    tmp = _tmp(tmp_path, b"\xc3")
    with pytest.raises(ValueError, match="sha256"):
        ch.place(tmp, str(tmp_path / "sample" / ("e" * 64 + ".bin")))
    assert not os.path.exists(tmp)


def test_main_reports_errors_as_json(tmp_path, monkeypatch, capsys):
    tmp = _tmp(tmp_path, b"")
    monkeypatch.setattr(sys, "argv", ["child_helper.py", "inspect", tmp, "--format", "pe",
                                      "--parent", _parent(tmp_path)])
    assert ch.main() == 1
    assert "error" in json.loads(capsys.readouterr().out)


@pytest.mark.parametrize("argv", [
    ["inspect", "t", "--format", "pe", "--par", "p"],
    ["place", "t", "d", "--par", "p"],
])
def test_abbreviated_flags_are_rejected(argv):
    with pytest.raises(SystemExit):
        ch._build_parser().parse_args(argv)


def test_place_refuses_an_existing_dest_with_different_content(tmp_path):
    data = b"\xc3" * 8
    sha = hashlib.sha256(data).hexdigest()
    dest = tmp_path / "sample" / f"{sha}.bin"
    dest.parent.mkdir()
    dest.write_bytes(b"truncated")
    tmp = _tmp(tmp_path, data)
    with pytest.raises(ValueError, match="does not match"):
        ch.place(tmp, str(dest))
    assert not os.path.exists(tmp)
    assert dest.read_bytes() == b"truncated"


def test_place_refuses_an_existing_dest_that_is_a_directory(tmp_path):
    data = b"\xc3" * 8
    sha = hashlib.sha256(data).hexdigest()
    dest = tmp_path / "sample" / f"{sha}.bin"
    dest.mkdir(parents=True)
    tmp = _tmp(tmp_path, data)
    with pytest.raises(ValueError):
        ch.place(tmp, str(dest))
    assert not os.path.exists(tmp)


def test_a_reused_dest_is_resealed_read_only(tmp_path):
    data = b"\xc3" * 8
    sha = hashlib.sha256(data).hexdigest()
    dest = tmp_path / "sample" / f"{sha}.bin"
    dest.parent.mkdir()
    dest.write_bytes(data)
    assert os.stat(dest).st_mode & stat.S_IWRITE
    ch.place(_tmp(tmp_path, data), str(dest))
    assert not os.stat(dest).st_mode & stat.S_IWRITE


def _stray(tmp_path, where, name):
    d = tmp_path / where
    d.mkdir(exist_ok=True)
    p = d / name
    p.write_bytes(b"\xc3" * 8)
    return str(p)


STRAYS = {
    "outside _incoming": ("elsewhere", "0" * 32 + ".tmp"),
    "non-uuid name": ("_incoming", "payload.tmp"),
    "short hex name": ("_incoming", "0" * 31 + ".tmp"),
    "wrong extension": ("_incoming", "0" * 32 + ".bin"),
}


@pytest.mark.parametrize("where,name", STRAYS.values(), ids=STRAYS)
def test_inspect_refuses_a_tmp_that_is_not_an_incoming_payload(tmp_path, where, name):
    tmp = _stray(tmp_path, where, name)
    with pytest.raises(ValueError, match="_incoming"):
        ch.inspect(tmp, "sc32", _parent(tmp_path))
    assert os.path.exists(tmp)


@pytest.mark.parametrize("where,name", STRAYS.values(), ids=STRAYS)
def test_place_refuses_a_tmp_that_is_not_an_incoming_payload(tmp_path, where, name):
    tmp = _stray(tmp_path, where, name)
    sha = hashlib.sha256(b"\xc3" * 8).hexdigest()
    with pytest.raises(ValueError, match="_incoming"):
        ch.place(tmp, str(tmp_path / "sample" / f"{sha}.bin"))
    assert os.path.exists(tmp)


def test_place_refuses_and_discards_an_oversize_payload(tmp_path, monkeypatch):
    monkeypatch.setattr(ch, "MAX_CHILD_BYTES", 4)
    data = b"12345"
    tmp = _tmp(tmp_path, data)
    with pytest.raises(ValueError, match="bytes"):
        ch.place(tmp, str(tmp_path / "sample" / f"{hashlib.sha256(data).hexdigest()}.bin"))
    assert not os.path.exists(tmp)
