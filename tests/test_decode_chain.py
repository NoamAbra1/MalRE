"""Host-side validation of decode_blob's ordered chains and batch ranges.

The analyst states the decoder's sequence; nothing is guessed. Every error names
the step or range it is about.
"""

import pytest

from core.runner.tools import decode_blob as db
from core.runner.vmtools import custom_step

KEY32 = "11" * 32
IV = "22" * 16
STANDARD_DIAGONALS = [[0, 5, 10, 15], [1, 6, 11, 12], [2, 7, 8, 13], [3, 4, 9, 14]]
CUSTOM_SOURCE = "def decode(data, params):\n    return bytes(b ^ 0x5a for b in data)\n"


def test_steps_are_normalized_in_order():
    steps = db.validate_steps([
        {"aes": {"key": "0x" + KEY32.upper(), "mode": "cbc", "iv": IV}},
        {"xor": "0xFF"},
        {"reverse": True},
        {"aplib": True},
    ])
    assert steps == [
        {"aes": {"key": KEY32, "mode": "cbc", "iv": IV}},
        {"xor": "ff"},
        {"reverse": True},
        {"aplib": True},
    ]


BAD_STEPS = {
    "not a list": {"xor": "ff"},
    "empty": [],
    "too many": [{"reverse": True}] * 9,
    "two keys": [{"xor": "ff", "rol": 1}],
    "unknown kind": [{"rot13": True}],
    "odd hex": [{"xor": "f"}],
    "add two bytes": [{"add": "0101"}],
    "rol 8": [{"rol": 8}],
    "rol bool": [{"rol": True}],
    "reverse false": [{"reverse": False}],
    "inflate sniff": [{"inflate": "auto"}],
    "aplib false": [{"aplib": False}],
    "aplib with a header name": [{"aplib": "ap32"}],
    "aes no mode": [{"aes": {"key": KEY32, "iv": IV}}],
    "aes bad key size": [{"aes": {"key": "11" * 10, "mode": "ecb"}}],
    "aes ecb with iv": [{"aes": {"key": KEY32, "mode": "ecb", "iv": IV}}],
    "aes tag not gcm": [{"aes": {"key": KEY32, "mode": "cbc", "iv": IV, "tag": "00" * 16}}],
    "aes unknown field": [{"aes": {"key": KEY32, "mode": "ecb", "pad": "pkcs7"}}],
    "chacha20 not a dict": [{"chacha20": KEY32}],
    "chacha20 no counter": [{"chacha20": {"key": KEY32, "nonce": "22" * 8}}],
    "chacha20 16-byte nonce": [{"chacha20": {"key": KEY32, "nonce": "22" * 16, "counter": 0}}],
    "chacha20 extra field": [{"chacha20": {"key": KEY32, "nonce": "22" * 8, "counter": 0,
                                           "rounds": 8}}],
    **{f"chacha20 diagonals {name}": [{"chacha20": {"key": KEY32, "nonce": "22" * 12,
                                                    "counter": 0, "diagonals": d}}]
       for name, d in {
           "not a list": "standard",
           "three groups": STANDARD_DIAGONALS[:3],
           "a group of three": [[0, 5, 10], *STANDARD_DIAGONALS[1:]],
           "word 16": [[0, 5, 10, 16], *STANDARD_DIAGONALS[1:]],
           "negative word": [[0, 5, 10, -1], *STANDARD_DIAGONALS[1:]],
           "repeated word": [[0, 5, 5, 15], *STANDARD_DIAGONALS[1:]],
           "bool word": [[True, 5, 10, 15], *STANDARD_DIAGONALS[1:]],
           "string word": [["0", 5, 10, 15], *STANDARD_DIAGONALS[1:]],
       }.items()},
}


@pytest.mark.parametrize("steps", BAD_STEPS.values(), ids=BAD_STEPS)
def test_a_bad_chain_is_refused(steps):
    with pytest.raises(ValueError):
        db.validate_steps(steps)


def test_a_step_error_names_its_index():
    with pytest.raises(ValueError, match=r"transforms\[1\] \(rol\)"):
        db.validate_steps([{"xor": "ff"}, {"rol": 9}])


BAD_RANGES = {
    "not a list": {"offset": 0, "length": 1},
    "empty": [],
    "too many": [{"offset": 0, "length": 1}] * 65,
    "both addresses": [{"offset": 0, "va": 0x401000, "length": 1}],
    "no address": [{"length": 1}],
    "zero length": [{"offset": 0, "length": 0}],
    "negative offset": [{"offset": -1, "length": 1}],
    "unknown field": [{"offset": 0, "length": 1, "key": "ff"}],
    "odd iv": [{"offset": 0, "length": 16, "iv": "123"}],
}


@pytest.mark.parametrize("ranges", BAD_RANGES.values(), ids=BAD_RANGES)
def test_bad_ranges_are_refused(ranges):
    with pytest.raises(ValueError):
        db.validate_ranges(ranges)


def test_a_range_error_names_its_index():
    with pytest.raises(ValueError, match=r"ranges\[1\]"):
        db.validate_ranges([{"offset": 0, "length": 1}, {"offset": 0, "length": 0}])


def test_a_per_range_iv_satisfies_an_aes_step_without_one():
    spec = db.build_spec(
        [{"aes": {"key": KEY32, "mode": "cbc"}}, {"xor": "ff"}],
        [{"offset": 0, "length": 16, "iv": IV}, {"offset": 16, "length": 32, "iv": "33" * 16}],
        64, batch=True,
    )
    assert spec["batch"] is True and len(spec["ranges"]) == 2


def test_an_aes_iv_missing_from_step_and_range_is_refused():
    with pytest.raises(ValueError, match="needs an iv"):
        db.build_spec([{"aes": {"key": KEY32, "mode": "cbc"}}],
                      [{"offset": 0, "length": 16}], 64, batch=True)


def test_a_per_range_iv_needs_exactly_one_non_ecb_aes_step():
    with pytest.raises(ValueError, match="exactly one"):
        db.build_spec([{"xor": "ff"}], [{"offset": 0, "length": 16, "iv": IV}], 64, batch=True)
    with pytest.raises(ValueError, match="ecb"):
        db.build_spec([{"aes": {"key": KEY32, "mode": "ecb"}}],
                      [{"offset": 0, "length": 16, "iv": IV}], 64, batch=True)


def test_the_per_range_iv_errors_name_the_ranges_and_step():
    ranges = [{"offset": 0, "length": 16}, {"offset": 16, "length": 16, "iv": IV}]
    with pytest.raises(ValueError, match=r"ranges\[1\]"):
        db.build_spec([{"xor": "ff"}], ranges, 64, batch=True)
    with pytest.raises(ValueError, match=r"ranges\[1\].*transforms\[0\]"):
        db.build_spec([{"aes": {"key": KEY32, "mode": "ecb"}}], ranges, 64, batch=True)


def test_block_alignment_is_checked_when_the_length_is_known():
    with pytest.raises(ValueError, match="multiple of 16"):
        db.build_spec([{"xor": "ff"}, {"aes": {"key": KEY32, "mode": "cbc", "iv": IV}}],
                      [{"offset": 0, "length": 20}], 256, batch=False)


@pytest.mark.parametrize("step", [{"base64": True}, {"aplib": True}])
def test_block_alignment_is_left_to_the_vm_after_a_length_changing_step(step):
    spec = db.build_spec([step, {"aes": {"key": KEY32, "mode": "cbc", "iv": IV}}],
                         [{"offset": 0, "length": 21}], 256, batch=False)
    assert spec["steps"][0] == step


def test_a_raw_carve_needs_no_transform():
    assert db.build_spec(None, [{"offset": 0, "length": 4}], 256, batch=False)["steps"] == []


def test_head_is_capped():
    with pytest.raises(ValueError, match="head"):
        db.build_spec(None, [{"offset": 0, "length": 4}], 4096, batch=False)


def test_the_spec_hash_is_stable_and_content_derived():
    a = db.build_spec([{"xor": "FF"}], [{"offset": 0, "length": 4}], 256, batch=False)
    b = db.build_spec([{"xor": "ff"}], [{"offset": 0, "length": 4}], 256, batch=False)
    c = db.build_spec([{"xor": "fe"}], [{"offset": 0, "length": 4}], 256, batch=False)
    assert db.spec_hash(a) == db.spec_hash(b) != db.spec_hash(c)
    assert len(db.spec_hash(a)) == 16


import json as _json

from conftest import SAMPLE, FakeCase, FakeTransport, make_cfg


def _decode_transport(stdout):
    return FakeTransport({"decode_blob.py": _json.dumps(stdout)})


def test_a_chain_is_written_as_a_spec_file_and_run_by_path():
    t = _decode_transport({"sha256": "x"})
    case = FakeCase()

    out = db.run(make_cfg(), t, case, SAMPLE, offset=0, length=16,
                 transforms=[{"xor": "ff"}, {"reverse": True}])

    assert out["ok"] is True
    spec_files = [p for p in t.written if "/decode_spec_" in p]
    assert len(spec_files) == 1
    spec = _json.loads(t.written[spec_files[0]])
    assert spec == {"steps": [{"xor": "ff"}, {"reverse": True}], "batch": False,
                    "head": 256, "ranges": [{"offset": 0, "length": 16}]}
    assert t.ran == [["python", "C:/agent-helpers/decode_blob.py", SAMPLE,
                      "--spec", spec_files[0]]]
    tag = spec_files[0].rsplit("decode_spec_", 1)[1][:-5]
    assert f"{case.tool_logs}/decode_blob_{tag}.json" in t.written


def test_a_batch_defaults_its_head_to_64_and_returns_results():
    t = _decode_transport({"batch": True, "results": [{"sha256": "a"}, {"error": "x"}]})

    out = db.run(make_cfg(), t, FakeCase(), SAMPLE,
                 ranges=[{"offset": 0, "length": 4}, {"offset": 4, "length": 4}],
                 transforms=[{"xor": "ff"}])

    spec = _json.loads(next(v for k, v in t.written.items() if "decode_spec_" in k))
    assert spec["head"] == 64 and spec["batch"] is True
    assert out["ok"] is True and len(out["data"]["results"]) == 2


@pytest.mark.parametrize("kwargs", [
    {"transforms": [{"xor": "ff"}], "xor": "ff", "offset": 0, "length": 4},
    {"transforms": [{"xor": "ff"}], "base64": True, "offset": 0, "length": 4},
    {"ranges": [{"offset": 0, "length": 4}], "offset": 0},
    {"ranges": [{"offset": 0, "length": 4}], "length": 4},
])
def test_mixing_the_one_step_form_with_chains_or_ranges_is_refused(kwargs):
    t = _decode_transport({"sha256": "x"})
    out = db.run(make_cfg(), t, FakeCase(), SAMPLE, **kwargs)
    assert out["ok"] is False and t.ran == []


def test_an_invalid_chain_runs_nothing():
    t = _decode_transport({"sha256": "x"})
    out = db.run(make_cfg(), t, FakeCase(), SAMPLE, offset=0, length=4,
                 transforms=[{"rol": 9}])
    assert out["ok"] is False and "transforms[0]" in out["error"] and t.ran == []


def test_save_is_passed_through_for_one_range_only():
    t = _decode_transport({"sha256": "x"})
    tmp = "C:/cases/001-aaaaaaaaaaaa/_incoming/" + "0" * 32 + ".tmp"
    db.run_spec(make_cfg(), t, FakeCase(), SAMPLE, offset=0, length=4, save=tmp)
    assert t.ran[0][-2:] == ["--save", tmp]

    out = db.run_spec(make_cfg(), t, FakeCase(), SAMPLE,
                      ranges=[{"offset": 0, "length": 4}], save=tmp)
    assert out["ok"] is False


def test_a_chacha20_step_is_normalized():
    steps = db.validate_steps([{"chacha20": {"key": "0x" + KEY32.upper(),
                                             "nonce": "AB" * 8, "counter": 0}}])
    assert steps == [{"chacha20": {"key": KEY32, "nonce": "ab" * 8, "counter": 0}}]


def test_a_chacha20_step_keeps_its_diagonals():
    diagonals = [[0, 5, 10, 15], [1, 6, 11, 12], [2, 7, 12, 13], [3, 4, 13, 14]]
    steps = db.validate_steps([{"chacha20": {"key": KEY32, "nonce": "ab" * 12, "counter": 0,
                                             "diagonals": diagonals}}])
    assert steps[0]["chacha20"]["diagonals"] == diagonals


def test_a_per_range_iv_is_not_a_chacha20_nonce():
    with pytest.raises(ValueError, match="aes step"):
        db.build_spec([{"chacha20": {"key": KEY32, "nonce": "22" * 8, "counter": 0}}],
                      [{"offset": 0, "length": 64, "iv": IV}], 64, batch=True)


def test_chacha20_preserves_length_for_the_aes_alignment_check():
    with pytest.raises(ValueError, match="multiple of"):
        db.build_spec([{"chacha20": {"key": KEY32, "nonce": "22" * 8, "counter": 0}},
                       {"aes": {"key": KEY32, "mode": "cbc", "iv": IV}}],
                      [{"offset": 0, "length": 20}], 64, batch=False)


def _custom(params=None, source=CUSTOM_SOURCE, name="unxor"):
    return {"custom": {"name": name, "source": source, "params": {} if params is None else params}}


def _nested(depth):
    value = {}
    for _ in range(depth):
        value = {"k": value}
    return value


def _bad_custom(fragment, **fields):
    return ({"custom": {"name": "unxor", "source": CUSTOM_SOURCE, "params": {}, **fields}},
            fragment)


CUSTOM_REFUSALS = {
    "not a dict": ({"custom": CUSTOM_SOURCE}, r"custom takes exactly .*got str"),
    "missing source": ({"custom": {"name": "unxor", "params": {}}},
                       r"custom takes exactly .*\['name', 'params'\]"),
    "missing params": ({"custom": {"name": "unxor", "source": CUSTOM_SOURCE}},
                       r"custom takes exactly .*\['name', 'source'\]"),
    "extra field": _bad_custom(r"custom takes exactly .*'lang'", lang="py"),
    "bad name": _bad_custom(r"name must match .*'Name!'", name="Name!"),
    "name too long": _bad_custom(r"name must match", name="a" * 49),
    "name not a string": _bad_custom(r"name must match", name=7),
    "params not a dict": _bad_custom(r"params must be an object", params=[1]),
    "params nan": _bad_custom(r"params must be JSON-serializable", params={"k": float("nan")}),
    "params set": _bad_custom(r"params must be JSON-serializable", params={"k": {1, 2}}),
    "params too deep": _bad_custom(r"params must be JSON-serializable",
                                   params=_nested(500_000)),
    "source refused": _bad_custom(r"line 1: .*'os'", source="import os\ndef decode(data, params):\n    return data\n"),
    "source oversize": _bad_custom(rf"over the {custom_step.MAX_SOURCE_BYTES}-byte limit",
                                   source="#" * (custom_step.MAX_SOURCE_BYTES + 1)),
    "source not a string": _bad_custom(r"source must be a string", source=5),
}


@pytest.mark.parametrize("step,fragment", CUSTOM_REFUSALS.values(), ids=CUSTOM_REFUSALS)
def test_a_bad_custom_step_is_refused_for_its_own_reason(step, fragment):
    with pytest.raises(ValueError, match=rf"transforms\[0\] \(custom\): .*{fragment}"):
        db.validate_steps([step])


# {"k": "<n chars>"} serializes to n + 9 bytes.
@pytest.mark.parametrize("chars, refused", [(65536 - 9, False), (65536 - 8, True)])
def test_custom_params_are_capped_at_64_kib_of_json(chars, refused):
    step = _custom({"k": "a" * chars})
    if refused:
        with pytest.raises(ValueError, match=r"params serialize to 65537 bytes, over the 65536"):
            db.validate_steps([step])
    else:
        assert db.validate_steps([step]) == [step]


def test_a_custom_step_is_normalized():
    step = _custom({"key": "5a", "rounds": [1, 2]})
    assert db.validate_steps([step]) == [step]


def test_aes_alignment_check_stops_at_a_custom_step():
    spec = db.build_spec([_custom(), {"aes": {"key": KEY32, "mode": "cbc", "iv": IV}}],
                         [{"offset": 0, "length": 21}], 256, batch=False)
    assert spec["steps"][0] == _custom()


def test_spec_carries_the_source_and_its_hash_names_the_log():
    ranges = [{"offset": 0, "length": 4}]
    other = CUSTOM_SOURCE.replace("0x5a", "0x5b")
    a = db.build_spec([_custom()], ranges, 256, batch=False)
    b = db.build_spec([_custom(source=other)], ranges, 256, batch=False)
    assert a["steps"][0]["custom"]["source"] == CUSTOM_SOURCE
    assert db.spec_hash(a) != db.spec_hash(b)
