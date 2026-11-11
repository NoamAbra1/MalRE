"""Running a checked custom decoder, and the framed child that serves it.

The decoder is hostile until proven otherwise, so these tests pin what it runs
with (only the curated builtins and a refusing __import__) and that the child
reports its failures as data instead of dying.
"""

import io
import struct

import pytest

from core.runner.vmtools.custom_step import (
    SAFE_BUILTINS,
    child_main,
    compile_decoder,
    read_frame,
    write_frame,
)
from tests.test_custom_step_check import ROLLING_XOR, body


def test_compiled_decoder_runs():
    decode = compile_decoder(ROLLING_XOR)
    assert decode(bytes([1, 2, 3]), {"key": "ff"}) == bytes([0xFE, 0xFD, 0xFC])


def test_compile_decoder_rechecks_the_source():
    with pytest.raises(ValueError, match="open"):
        compile_decoder(body('return open("x")'))


def test_decoder_sees_only_curated_builtins():
    decode = compile_decoder(body("return data"))
    assert set(decode.__wrapped__.__globals__["__builtins__"]) == SAFE_BUILTINS | {"__import__"}


def test_restricted_import_refuses_unlisted_modules():
    restricted = compile_decoder(body("return data")).__wrapped__.__globals__["__builtins__"]
    with pytest.raises(ImportError):
        restricted["__import__"]("os")


@pytest.mark.parametrize("name, args", [
    ("unlisted module", ("os",)),
    ("dotted name under an allowed root", ("struct.os",)),
    ("relative import of an allowed name", ("struct", None, None, (), 1)),
])
def test_restricted_import_refusals(name, args):
    restricted = compile_decoder(body("return data")).__wrapped__.__globals__["__builtins__"]
    with pytest.raises(ImportError):
        restricted["__import__"](*args)


def test_restricted_import_returns_allowed_modules():
    restricted = compile_decoder(body("return data")).__wrapped__.__globals__["__builtins__"]
    assert restricted["__import__"]("struct", None, None, ("pack",), 0) is struct


def test_class_statement_has_no_builder(monkeypatch):
    import core.runner.vmtools.custom_step as custom_step

    # The check refuses class statements; this proves the runtime holds even if it did not.
    monkeypatch.setattr(custom_step, "check_source", lambda source: None)
    decode = compile_decoder(body("class A:", "    pass", "return data"))
    with pytest.raises(NameError):
        decode(b"", {})


@pytest.mark.parametrize("expr", ["bytearray(data)", "memoryview(data)"])
def test_bytes_like_results_come_back_as_bytes(expr):
    out = compile_decoder(body(f"return {expr}"))(b"ab", {})
    assert type(out) is bytes and out == b"ab"


@pytest.mark.parametrize("expr, type_name", [('"str"', "str"), ("None", "NoneType"),
                                             ("123", "int")])
def test_other_results_are_refused_by_type(expr, type_name):
    with pytest.raises(ValueError, match=type_name):
        compile_decoder(body(f"return {expr}"))(b"ab", {})


def test_frame_roundtrip():
    stream = io.BytesIO()
    payload = bytes(range(256)) * 4096
    write_frame(stream, {"source": "x", "params": {"k": [1, 2]}}, payload)
    stream.seek(0)
    assert read_frame(stream) == ({"source": "x", "params": {"k": [1, 2]}}, payload)


def test_read_frame_at_clean_eof_raises_eoferror():
    with pytest.raises(EOFError):
        read_frame(io.BytesIO())


def _frame(header: bytes, tail: bytes = b"") -> bytes:
    return struct.pack(">I", len(header)) + header + tail


MALFORMED_FRAMES = [
    ("truncated length prefix", b"\x00\x00", "length prefix"),
    ("truncated header", struct.pack(">I", 10) + b"{}", "truncated frame: header"),
    ("oversize header", struct.pack(">I", 2 ** 31), "over the"),
    ("header not json", _frame(b"{x"), "not JSON"),
    ("header nested too deeply", _frame(b'{"a": ' + b"[" * 200_000 + b"]" * 200_000 + b"}"),
     "nest"),
    ("header not an object", _frame(b"[]"), "not a JSON object"),
    ("length missing", _frame(b"{}"), "None"),
    ("length not an int", _frame(b'{"length": "5"}'), "'5'"),
    ("length negative", _frame(b'{"length": -1}'), "-1"),
    ("length oversize", _frame(b'{"length": 999999999}'), "999999999"),
    ("truncated payload", _frame(b'{"length": 5}', b"ab"), "truncated frame: payload"),
]


@pytest.mark.parametrize("name, raw, reason", MALFORMED_FRAMES,
                         ids=[row[0] for row in MALFORMED_FRAMES])
def test_read_frame_refuses_malformed_frames(name, raw, reason):
    with pytest.raises(ValueError, match=reason):
        read_frame(io.BytesIO(raw))


def _requests(*items):
    stream = io.BytesIO()
    for source, params, data in items:
        write_frame(stream, {"source": source, "params": params}, data)
    stream.seek(0)
    return stream


def _responses(stream):
    stream.seek(0)
    out = []
    while True:
        try:
            out.append(read_frame(stream))
        except EOFError:
            return out


def test_child_main_decodes_two_requests():
    stdout = io.BytesIO()
    stdin = _requests((ROLLING_XOR, {"key": "ff"}, bytes([1, 2, 3])),
                      (body("return data[::-1]"), {}, b"abc"))
    assert child_main(stdin, stdout) == 0
    assert _responses(stdout) == [({"ok": True}, bytes([0xFE, 0xFD, 0xFC])),
                                  ({"ok": True}, b"cba")]


def test_child_main_reports_a_decoder_exception_as_data():
    stdout = io.BytesIO()
    stdin = _requests((body('raise ValueError("bad")'), {}, b""),
                      (body("return data"), {}, b"next"))
    assert child_main(stdin, stdout) == 0
    assert _responses(stdout) == [({"ok": False, "error": "ValueError: bad"}, b""),
                                  ({"ok": True}, b"next")]


def test_child_main_reports_a_refused_source_as_data():
    stdout = io.BytesIO()
    child_main(_requests((body('return open("x")'), {}, b"")), stdout)
    [(header, payload)] = _responses(stdout)
    assert header["ok"] is False and "open" in header["error"] and payload == b""


def test_child_main_stops_on_a_malformed_frame():
    stdout = io.BytesIO()
    assert child_main(io.BytesIO(b"\x00\x00"), stdout) != 0
    [(header, _)] = _responses(stdout)
    assert header["ok"] is False


def test_a_decoder_cannot_patch_the_childs_framing_or_cache(monkeypatch):
    import hashlib

    import core.runner.vmtools.custom_step as custom_step

    # The check refuses attribute assignment; this proves the child holds even if it did not.
    monkeypatch.setattr(custom_step, "check_source", lambda source: None)
    monkeypatch.setattr(hashlib, "sha256", hashlib.sha256)
    monkeypatch.setattr(struct, "pack", struct.pack)
    monkeypatch.setattr(struct, "unpack", struct.unpack)
    patcher = ("import hashlib\nimport struct\n"
               + body("same = hashlib.md5(b'')", "hashlib.sha256 = lambda d: same",
                      "struct.pack = lambda f, n: bytes(4)",
                      "struct.unpack = lambda f, b: (0,)", "return b'one'"))
    stdout = io.BytesIO()
    stdin = _requests((patcher, {}, b""), (body("return b'two'"), {}, b""))
    child_main(stdin, stdout)
    monkeypatch.undo()
    assert _responses(stdout) == [({"ok": True}, b"one"), ({"ok": True}, b"two")]


@pytest.mark.parametrize("error", [RecursionError, MemoryError])
def test_compile_decoder_turns_a_compiler_failure_into_valueerror(monkeypatch, error):
    import core.runner.vmtools.custom_step as custom_step

    def failing_compile(*args, **kwargs):
        raise error("compiler gave up")

    monkeypatch.setattr(custom_step, "compile", failing_compile, raising=False)
    with pytest.raises(ValueError, match="compile"):
        compile_decoder(body("return data"))


def test_child_main_survives_an_exception_whose_str_fails():
    deep = body("x = []", "for i in range(100000):", "    x = [x]", "raise KeyError(x)")
    stdout = io.BytesIO()
    stdin = _requests((deep, {}, b""), (body("return data"), {}, b"next"))
    assert child_main(stdin, stdout) == 0
    assert _responses(stdout) == [({"ok": False, "error": "KeyError"}, b""),
                                  ({"ok": True}, b"next")]


def test_child_main_escapes_a_lone_surrogate_in_error_text():
    stdout = io.BytesIO()
    child_main(_requests((body('raise ValueError("bad \\udc80")'), {}, b"")), stdout)
    [(header, _)] = _responses(stdout)
    assert header["error"] == "ValueError: bad \\udc80"
    header["error"].encode("utf-8")
