"""Adversarial tests for the custom decode step's source check.

The source is written by the analysis agent during a run, and text inside the
sample may steer that agent. The point of these tests is rejection: every row
in ESCAPES is a path to files, processes, introspection or the real builtins,
and each must be refused for the reason named next to it.
"""

import builtins
import hashlib

import pytest

from core.runner.vmtools.custom_step import (
    ALLOWED_ATTRIBUTES,
    MAX_SOURCE_BYTES,
    SAFE_BUILTINS,
    check_source,
    source_sha256,
)


def body(*lines: str) -> str:
    return "def decode(data, params):\n" + "".join(f"    {line}\n" for line in lines)


ESCAPES = {
    "import os": ("import os\n" + body("return data"), "import"),
    "import operator": ("import operator\n" + body("return data"), "import"),
    "star import": ("from struct import *\n" + body("return data"), "'\\*'"),
    "import importlib": ("import importlib\n" + body("return data"), "import"),
    "dotted import of an allowed root": ("import struct.os\n" + body("return data"), "import"),
    "relative import of an allowed name": ("from .struct import pack\n" + body("return data"),
                                           "relative"),
    "from import off the attribute list": ("from functools import partial\n"
                                           + body("return data"), "partial"),
    "attrgetter dunder": ("import operator\n"
                          + body('return operator.attrgetter("__globals__")(decode)'), "import"),
    "generator frame walk": (body("def g():", "    yield 1", "gen = g()",
                                  'return gen.gi_frame.f_back.f_globals["x"]'), "f_globals"),
    "generator frame": (body("def g():", "    yield 1", "return g().gi_frame"), "gi_frame"),
    "class of a tuple": (body("return ().__class__"), "__class__"),
    "subclasses": (body("x = data", "return x.__subclasses__()"), "__subclasses__"),
    "format string attribute walk": (body('return "{0.__class__}".format(data)'), "format"),
    "dunder string constant": (body('return "__globals__"'), "__globals__"),
    "open": (body('return open("x")'), "open"),
    "eval": (body('return eval("1")'), "eval"),
    "exec": (body('return exec("1")'), "exec"),
    "compile": (body('return compile("1", "", "eval")'), "compile"),
    "getattr": (body('return getattr(data, "hex")'), "getattr"),
    "globals": (body("return globals()"), "globals"),
    "vars": (body("return vars()"), "vars"),
    "breakpoint": (body("return breakpoint()"), "breakpoint"),
    "type": (body("return type(data)"), "type"),
    "builtin as a decode default": ("def decode(data, params, f=open):\n    return f\n",
                                    "two positional"),
    "builtin as a nested default": (body("def h(f=open):", "    return f", "return h()"),
                                    "open"),
    "builtin through a lambda": (body("f = lambda: open", "return f"), "open"),
    "builtin through a walrus": (body("return (f := open)"), "open"),
    "builtin as an annotation": (body("x: open = 1", "return data"), "open"),
    "builtins dunder name": (body("return __builtins__"), "__builtins__"),
    "import dunder": (body('return __import__("os")'), "__import__"),
    "fullwidth open normalizes to open": (body('return \uff4f\uff50\uff45\uff4e("x")'), "open"),
    "fullwidth attribute normalizes": (body("return data.\uff47i_frame"), "gi_frame"),
    "global": (body("global x", "return data"), "global"),
    "nonlocal": (body("x = 1", "def h():", "    nonlocal x", "    x = 2", "return data"),
                 "nonlocal"),
    "dunder method on a nested class": (body("class A:", "    def __init__(self):",
                                             "        pass", "return data"), "class definition"),
    "underscore parameter": (body("def h(_x):", "    return _x", "return data"), "_x"),
    "underscore keyword argument": (body("return int(data, __x=1)"), "__x"),
    "underscore import alias": ("import struct as _s\n" + body("return data"), "_s"),
    "underscore except name": (body("try:", "    pass", "except Exception as _e:",
                                    "    pass", "return data"), "_e"),
    "match class reads a dunder": (body("match data:", "    case bytes(__class__=c):",
                                        "        return c", "return data"), "__class__"),
    "match class reads an attribute off the list": (body("match data:",
                                                         "    case bytes(gi_frame=f):",
                                                         "        return f", "return data"),
                                                    "gi_frame"),
    "traceback frame walk": (body("try:", "    1 / 0", "except Exception as e:",
                                  "    return e.with_traceback"), "with_traceback"),
    "extra top-level statement": ("x = 1\n" + body("return data"), "top level"),
    "module docstring": ('"""doc"""\n' + body("return data"), "top level"),
    "two top-level functions": (body("return data") + "def helper():\n    return 1\n",
                                "exactly one"),
    "no decode": ("def decoder(data, params):\n    return data\n", "exactly one"),
    "async decode": ("async def decode(data, params):\n    return data\n", "top level"),
    "decode with one parameter": ("def decode(data):\n    return data\n", "two positional"),
    "decode with three parameters": ("def decode(data, params, extra):\n    return data\n",
                                     "two positional"),
    "decode with varargs": ("def decode(data, params, *rest):\n    return data\n",
                            "two positional"),
    "decode with kwargs": ("def decode(data, params, **kw):\n    return data\n",
                           "two positional"),
    "oversize source": (body("return data") + "#" * MAX_SOURCE_BYTES, "bytes"),
    "syntax error": ("def decode(data, params)\n    return data\n", "syntax"),
    "null byte": (body("return data") + "\0", "null|syntax"),
    "method off the list": (body("return data.translate(bytes(256))"), "translate"),
    "attribute assignment": ("import zlib\n" + body("zlib.decompress = len", "return data"),
                             "attribute assignment"),
    "attribute augmented assignment": ("import struct\n"
                                       + body("struct.pack += 1", "return data"),
                                       "attribute assignment"),
    "attribute annotated assignment": ("import zlib\n"
                                       + body("zlib.decompress: int = 1", "return data"),
                                       "attribute assignment"),
    "attribute deletion": (body("del data.hex", "return data"), "attribute assignment"),
    "attribute as a for target": ("import zlib\n" + body("for zlib.decompress in [len]:",
                                                         "    pass", "return data"),
                                  "attribute assignment"),
    "attribute as a comprehension target": ("import zlib\n"
                                            + body("x = [1 for zlib.decompress in [len]]",
                                                   "return data"), "attribute assignment"),
    "attribute as a with target": ("import zlib\n"
                                   + body("with zlib.decompressobj() as zlib.decompress:",
                                          "    pass", "return data"), "attribute assignment"),
    "attribute in a tuple-unpacking target": ("import zlib\n"
                                              + body("a, zlib.decompress = 1, len",
                                                     "return data"), "attribute assignment"),
    "attribute in a starred target": ("import zlib\n"
                                      + body("a, *zlib.decompress = 1, len", "return data"),
                                      "attribute assignment"),
    "class definition": (body("class A:", "    pass", "return data"), "class definition"),
    "excessive nesting":(body("return " + "+".join(["data"] * 4000)), "nest"),
    "coding cookie on line 1": ("# coding: utf-7\n" + body("return data"), "coding"),
    "coding cookie on line 2": ("#!x\n# -*- coding=latin-1 -*-\n" + body("return data"),
                                "coding"),
    "coding cookie after a bare CR": ("#!x\r# vim: set fileencoding=utf-7 :\n"
                                      + body("return data"), "coding"),
}


@pytest.mark.parametrize("source, reason", ESCAPES.values(), ids=ESCAPES.keys())
def test_escapes_are_refused(source, reason):
    with pytest.raises(ValueError, match=reason):
        check_source(source)


def test_a_refusal_names_its_line():
    with pytest.raises(ValueError, match="line 3"):
        check_source(body("x = data", 'return open("x")'))


def test_a_non_string_source_is_refused():
    with pytest.raises(ValueError):
        check_source(b"def decode(data, params):\n    return data\n")


CASE003_CHACHA20 = '''
import struct


def decode(data, params):
    key = bytes.fromhex(params["key"])
    nonce = bytes.fromhex(params["nonce"])
    diagonals = ((0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 12, 13), (3, 4, 13, 14))
    columns = ((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15))

    def rotl(v, n):
        return ((v << n) | (v >> (32 - n))) & 0xFFFFFFFF

    def quarter(x, a, b, c, d):
        x[a] = (x[a] + x[b]) & 0xFFFFFFFF
        x[d] = rotl(x[d] ^ x[a], 16)
        x[c] = (x[c] + x[d]) & 0xFFFFFFFF
        x[b] = rotl(x[b] ^ x[c], 12)
        x[a] = (x[a] + x[b]) & 0xFFFFFFFF
        x[d] = rotl(x[d] ^ x[a], 8)
        x[c] = (x[c] + x[d]) & 0xFFFFFFFF
        x[b] = rotl(x[b] ^ x[c], 7)

    key_words = [int.from_bytes(key[i:i + 4], "little") for i in range(0, 32, 4)]
    init = list(struct.unpack("<4I", b"expand 32-byte k")) + key_words
    init += [params["counter"]] + list(struct.unpack("<3I", nonce))
    out = bytearray()
    for blk in range(0, len(data), 64):
        x = list(init)
        for rnd in range(10):
            for a, b, c, d in columns + diagonals:
                quarter(x, a, b, c, d)
        stream = struct.pack("<16I", *((p + q) & 0xFFFFFFFF for p, q in zip(x, init)))
        out += bytes(p ^ q for p, q in zip(data[blk:blk + 64], stream))
        init[12] = (init[12] + 1) & 0xFFFFFFFF
    return bytes(out)
'''

ROLLING_XOR = '''
import itertools


def decode(data, params):
    key = bytes.fromhex(params["key"])
    return bytes(b ^ k for b, k in zip(data, itertools.cycle(key)))
'''

ZLIB_WRAPPER = '''
import zlib


def decode(data, params):
    return zlib.decompress(data[params["skip"]:])
'''

ACCEPTED = {
    "case003 diagonal chacha20": CASE003_CHACHA20,
    "rolling xor": ROLLING_XOR,
    "zlib wrapper": ZLIB_WRAPPER,
    "hex method": body("return data.hex()"),
    "subscript writes": body("buf = bytearray(data)", "buf[0] = 1", "buf[1:2] = b'xy'",
                             "buf[0] ^= 3", "del buf[0]", "return bytes(buf)"),
}


@pytest.mark.parametrize("source", ACCEPTED.values(), ids=ACCEPTED.keys())
def test_real_decoders_pass(source):
    assert check_source(source) is None


def test_every_safe_builtin_exists():
    assert SAFE_BUILTINS <= set(vars(builtins))


def test_no_allowed_attribute_starts_with_an_underscore():
    assert not [a for a in ALLOWED_ATTRIBUTES if a.startswith("_")]


def test_source_sha256_is_stable():
    assert source_sha256("a") == hashlib.sha256(b"a").hexdigest()
