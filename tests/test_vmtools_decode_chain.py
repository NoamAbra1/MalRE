"""The VM helper's ordered chains, batches and --save. Synthetic bytes only."""

import hashlib
import json
import sys

import pytest

from core.runner.vmtools import decode_blob as h

KEY = bytes(range(32))
XK = bytes([0x5A] * 16)


def _aes_cbc_encrypt(plain: bytes, key: bytes, iv: bytes) -> bytes:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return enc.update(plain) + enc.finalize()


def _case_011_blob(plain: bytes, iv: bytes) -> bytes:
    # Case 011's config: reverse, XOR with a 16-byte key, then AES-256-CBC.
    # The decoder therefore runs AES, XOR, reverse.
    stage = bytes(b ^ XK[i % 16] for i, b in enumerate(plain[::-1]))
    return _aes_cbc_encrypt(stage, KEY, iv)


CHAIN = [{"aes": {"key": KEY.hex(), "mode": "cbc"}}, {"xor": XK.hex()}, {"reverse": True}]


def test_apply_chain_runs_steps_in_order():
    plain = b"C2=203.0.113.9:8443;".ljust(32, b"#")
    iv = b"\x01" * 16
    assert h.apply_chain(_case_011_blob(plain, iv), CHAIN, iv.hex()) == plain


def test_apply_chain_names_the_failing_step():
    with pytest.raises(ValueError, match=r"step 1 \(base64\)"):
        h.apply_chain(b"!!!!", [{"reverse": True}, {"base64": True}])


def test_a_misaligned_block_step_after_a_length_change_is_refused_on_the_vm():
    import base64
    with pytest.raises(ValueError, match=r"step 1 \(aes\)"):
        h.apply_chain(base64.b64encode(b"x" * 20),
                      [{"base64": True}, {"aes": {"key": KEY.hex(), "mode": "cbc", "iv": "00" * 16}}])


def _write(tmp_path, data: bytes):
    p = tmp_path / ("a" * 64 + ".bin")
    p.write_bytes(data)
    return str(p)


def test_a_batch_decodes_each_range_with_its_own_iv(tmp_path):
    p1, p2 = b"first-config-entry".ljust(32, b"."), b"second-entry".ljust(32, b".")
    iv1, iv2 = b"\x01" * 16, b"\x02" * 16
    blob1, blob2 = _case_011_blob(p1, iv1), _case_011_blob(p2, iv2)
    path = _write(tmp_path, blob1 + blob2)
    spec = {"steps": CHAIN, "batch": True, "head": 64, "ranges": [
        {"offset": 0, "length": 32, "iv": iv1.hex()},
        {"offset": 32, "length": 32, "iv": iv2.hex()},
    ]}

    out = h.analyze_spec(path, spec)

    assert out["batch"] is True
    assert [r["sha256"] for r in out["results"]] == [
        hashlib.sha256(p1).hexdigest(), hashlib.sha256(p2).hexdigest()]
    assert out["results"][1]["source"]["transform"][0]["aes"]["iv"] == iv2.hex()


def test_one_failing_range_does_not_fail_the_batch(tmp_path):
    path = _write(tmp_path, b"A" * 32)
    spec = {"steps": [{"xor": "ff"}], "batch": True, "head": 64, "ranges": [
        {"offset": 0, "length": 16}, {"offset": 30, "length": 16}]}

    out = h.analyze_spec(path, spec)

    assert "sha256" in out["results"][0]
    assert "EOF" in out["results"][1]["error"]


def test_a_single_range_spec_returns_the_familiar_report(tmp_path):
    path = _write(tmp_path, b"\x00" * 8)
    spec = {"steps": [{"xor": "41"}, {"reverse": True}], "batch": False, "head": 256,
            "ranges": [{"offset": 0, "length": 8}]}

    out = h.analyze_spec(path, spec)

    assert out["sha256"] == hashlib.sha256(b"A" * 8).hexdigest()
    assert out["source"]["transform"] == [{"xor": "41"}, {"reverse": True}]
    assert set(out) == {"source", "sha256", "length", "entropy", "starts_with_mz",
                        "hexdump", "strings"}


def test_save_writes_the_decoded_bytes_once(tmp_path):
    path = _write(tmp_path, b"\x0c" * 8)
    tmp = tmp_path / "_incoming" / ("0" * 32 + ".tmp")
    tmp.parent.mkdir()
    spec = {"steps": [{"xor": "41"}], "batch": False, "head": 16,
            "ranges": [{"offset": 0, "length": 8}]}

    h.analyze_spec(path, spec, save=str(tmp))

    assert tmp.read_bytes() == b"M" * 8
    with pytest.raises(FileExistsError):
        h.analyze_spec(path, spec, save=str(tmp))


def test_save_refuses_a_batch(tmp_path):
    path = _write(tmp_path, b"\x00" * 32)
    spec = {"steps": [], "batch": True, "head": 16, "ranges": [{"offset": 0, "length": 8}]}
    with pytest.raises(ValueError, match="single range"):
        h.analyze_spec(path, spec, save=str(tmp_path / "x.tmp"))


def test_main_runs_a_spec_file(tmp_path, monkeypatch, capsys):
    path = _write(tmp_path, b"\x00" * 4)
    spec_file = tmp_path / "decode_spec_0123456789abcdef.json"
    spec_file.write_text(json.dumps({"steps": [{"xor": "41"}], "batch": False, "head": 16,
                                     "ranges": [{"offset": 0, "length": 4}]}))
    monkeypatch.setattr(sys, "argv", ["decode_blob.py", path, "--spec", str(spec_file)])

    assert h.main() == 0
    assert json.loads(capsys.readouterr().out)["sha256"] == hashlib.sha256(b"AAAA").hexdigest()


def test_main_still_runs_the_one_step_flags(tmp_path, monkeypatch, capsys):
    path = _write(tmp_path, b"\x00" * 4)
    monkeypatch.setattr(sys, "argv", ["decode_blob.py", path, "--offset", "0", "--len", "4",
                                      "--xor", "41"])

    assert h.main() == 0
    assert json.loads(capsys.readouterr().out)["source"]["transform"] == "xor"


def _spec(ranges, steps=None, batch=False):
    return {"steps": steps if steps is not None else [{"xor": "41"}], "batch": batch,
            "head": 16, "ranges": ranges}


def test_save_refuses_an_empty_decode_and_leaves_no_file(tmp_path):
    import zlib
    empty = zlib.compress(b"")
    path = _write(tmp_path, empty)
    tmp = tmp_path / "out.tmp"
    spec = _spec([{"offset": 0, "length": len(empty)}], [{"inflate": "zlib"}])
    with pytest.raises(ValueError, match="empty decode"):
        h.analyze_spec(path, spec, save=str(tmp))
    assert not tmp.exists()


def test_a_non_batch_spec_with_two_ranges_is_refused(tmp_path):
    path = _write(tmp_path, b"\x00" * 8)
    with pytest.raises(ValueError, match="exactly one range"):
        h.analyze_spec(path, _spec([{"offset": 0, "length": 4}, {"offset": 4, "length": 4}]))


def test_an_unknown_step_kind_names_its_step():
    with pytest.raises(ValueError, match=r"step 0 \(rot13\)"):
        h.apply_chain(b"x", [{"rot13": True}])


def test_a_malformed_step_names_its_index():
    with pytest.raises(ValueError, match=r"step 0"):
        h.apply_chain(b"x", [{"xor": "ff", "rol": 1}])


def test_main_spec_failure_returns_1_with_json_error(tmp_path, monkeypatch, capsys):
    path = _write(tmp_path, b"\x00" * 4)
    spec_file = tmp_path / "spec.json"
    spec_file.write_text(json.dumps(_spec([{"offset": 2, "length": 8}])))
    monkeypatch.setattr(sys, "argv", ["decode_blob.py", path, "--spec", str(spec_file)])

    assert h.main() == 1
    assert "EOF" in json.loads(capsys.readouterr().out)["error"]


def test_main_spec_save_onto_an_existing_file_returns_1(tmp_path, monkeypatch, capsys):
    path = _write(tmp_path, b"\x00" * 4)
    spec_file = tmp_path / "spec.json"
    spec_file.write_text(json.dumps(_spec([{"offset": 0, "length": 4}])))
    tmp = tmp_path / "x.tmp"
    tmp.write_bytes(b"old")
    monkeypatch.setattr(sys, "argv", ["decode_blob.py", path, "--spec", str(spec_file),
                                      "--save", str(tmp)])

    assert h.main() == 1
    assert "FileExistsError" in json.loads(capsys.readouterr().out)["error"]
    assert tmp.read_bytes() == b"old"
