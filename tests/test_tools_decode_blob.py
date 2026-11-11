"""Tests for the decode_blob wrapper.

build_argv and parse are pure. run is orchestration over FakeTransport, so these
stay offline: no VM, no sample, no network.
"""

from __future__ import annotations

import json

import pytest

from core.runner.tools import decode_blob
from core.runner.validate import assert_safe_command

from conftest import SAMPLE


# --- build_argv ------------------------------------------------------------- #

def test_build_argv_uses_the_va_form(cfg):
    argv = decode_blob.build_argv(cfg, SAMPLE, va=0x412000, length=0x983, xor="ff")

    assert argv[0] == "python"
    assert argv[1] == "C:/agent-helpers/decode_blob.py"
    assert argv[2] == SAMPLE
    assert "--va" in argv and argv[argv.index("--va") + 1] == "0x412000"
    assert argv[argv.index("--len") + 1] == "0x983"
    assert argv[argv.index("--xor") + 1] == "ff"
    assert "--offset" not in argv


def test_build_argv_uses_the_offset_form(cfg):
    argv = decode_blob.build_argv(cfg, SAMPLE, offset=0x10C00, length=0x10)
    assert argv[argv.index("--offset") + 1] == "0x10c00"
    assert "--va" not in argv
    assert "--xor" not in argv  # omitted means a raw slice, not "--xor none"


def test_build_argv_output_passes_the_guardrail(cfg):
    # The wrapper's whole reason to exist: this argv goes through validate.py.
    argv = decode_blob.build_argv(cfg, SAMPLE, va=0x412000, length=0x983, xor="ff")
    assert_safe_command("decode", argv, SAMPLE)


def test_build_argv_requires_exactly_one_address_form(cfg):
    with pytest.raises(ValueError, match="exactly one"):
        decode_blob.build_argv(cfg, SAMPLE, length=0x10)
    with pytest.raises(ValueError, match="exactly one"):
        decode_blob.build_argv(cfg, SAMPLE, va=1, offset=2, length=0x10)


# The agent supplies these values, so they are a trust boundary and are checked
# here rather than only on the VM.
BAD_XOR = ["zz", "f", "0x", "ff ff", "cmd.exe", "&& calc", "$(calc)", "ff;calc"]


@pytest.mark.parametrize("xor", BAD_XOR)
def test_build_argv_rejects_a_non_hex_key(cfg, xor):
    with pytest.raises(ValueError, match="hex"):
        decode_blob.build_argv(cfg, SAMPLE, offset=0x10, length=0x10, xor=xor)


BAD_NUMBERS = ["0x10", 1.5, True, None, -1, 0]


@pytest.mark.parametrize("length", BAD_NUMBERS)
def test_build_argv_rejects_a_non_integer_length(cfg, length):
    with pytest.raises(ValueError):
        decode_blob.build_argv(cfg, SAMPLE, offset=0x10, length=length)


@pytest.mark.parametrize("va", ["0x412000", 1.5, True])
def test_build_argv_rejects_a_non_integer_va(cfg, va):
    with pytest.raises(ValueError):
        decode_blob.build_argv(cfg, SAMPLE, va=va, length=0x10)


def test_build_argv_rejects_a_zero_va(cfg):
    with pytest.raises(ValueError):
        decode_blob.build_argv(cfg, SAMPLE, va=0, length=0x10)


def test_build_argv_accepts_offset_zero(cfg):
    # A normal request: dumping a sample's first bytes. read_slice on the VM
    # already accepts offset >= 0, so the wrapper must not refuse it.
    argv = decode_blob.build_argv(cfg, SAMPLE, offset=0, length=0x10)
    assert argv[argv.index("--offset") + 1] == "0x0"


def test_build_argv_rejects_head_above_the_cap(cfg):
    # The report crosses to the host via pull_report, so the hexdump has a ceiling.
    with pytest.raises(ValueError, match="1024"):
        decode_blob.build_argv(cfg, SAMPLE, offset=0x10, length=0x10, head=1025)


def test_build_argv_accepts_head_at_the_cap(cfg):
    argv = decode_blob.build_argv(cfg, SAMPLE, offset=0x10, length=0x10, head=1024)
    assert argv[argv.index("--head") + 1] == "1024"


# --- parse ------------------------------------------------------------------ #

def test_parse_wraps_a_successful_report():
    out = json.dumps({"sha256": "ab" * 32, "length": 16, "starts_with_mz": True})
    result = decode_blob.parse(out)

    assert result["ok"] is True
    assert result["error"] is None
    assert result["data"]["length"] == 16


def test_parse_surfaces_a_helper_error():
    result = decode_blob.parse(json.dumps({"error": "ValueError: past EOF"}))

    assert result["ok"] is False
    assert "past EOF" in result["error"]
    assert result["data"] is None


@pytest.mark.parametrize("stdout", ["", "not json", "<html>", "{"])
def test_parse_never_raises_on_junk(stdout):
    result = decode_blob.parse(stdout)
    assert result["ok"] is False
    assert result["error"]


def test_parse_includes_returncode_and_stderr_when_output_is_unparseable():
    result = decode_blob.parse("", returncode=1, stderr="ModuleNotFoundError: pefile")

    assert result["ok"] is False
    assert "1" in result["error"]
    assert "ModuleNotFoundError: pefile" in result["error"]


@pytest.mark.parametrize("stdout", ["{}", json.dumps({"foo": 1})])
def test_parse_rejects_an_object_that_is_not_a_decode_blob_report(stdout):
    result = decode_blob.parse(stdout)

    assert result["ok"] is False
    assert result["data"] is None
    assert "not a decode_blob report" in result["error"]


# --- run -------------------------------------------------------------------- #

def test_run_logs_the_raw_report_and_returns_the_parse(cfg, case, transport_factory):
    payload = {"sha256": "cd" * 32, "length": 0x983, "starts_with_mz": False}
    transport = transport_factory({"decode_blob.py": json.dumps(payload)})

    result = decode_blob.run(cfg, transport, case, SAMPLE, va=0x412000,
                             length=0x983, xor="ff")

    assert result["ok"] is True
    assert result["data"]["length"] == 0x983
    logged = f"{case.tool_logs}/decode_blob_412000_983_xor_ff.json"
    assert json.loads(transport.written[logged])["sha256"] == "cd" * 32


def test_run_returns_the_error_without_calling_the_transport(cfg, case, transport_factory):
    transport = transport_factory({})

    result = decode_blob.run(cfg, transport, case, SAMPLE, offset=0x10, length=0x10,
                             xor="not-hex")

    assert result["ok"] is False
    assert transport.ran == []


def test_run_never_writes_the_decoded_bytes(cfg, case, transport_factory):
    # Only the JSON report may be persisted. Nothing binary, nothing named .bin.
    transport = transport_factory({"decode_blob.py": json.dumps({"sha256": "e" * 64})})

    decode_blob.run(cfg, transport, case, SAMPLE, offset=0x10C00, length=0x983, xor="ff")

    assert list(transport.written) == [f"{case.tool_logs}/decode_blob_off10c00_983_xor_ff.json"]


def test_run_logs_separately_when_only_the_key_differs(cfg, case, transport_factory):
    # The iterate-on-the-key workflow (same address, try xor="ff" then xor="88")
    # must not overwrite the first attempt's report.
    transport = transport_factory({"decode_blob.py": json.dumps({"sha256": "1" * 64})})

    decode_blob.run(cfg, transport, case, SAMPLE, offset=0x10, length=0x10, xor="ff")
    decode_blob.run(cfg, transport, case, SAMPLE, offset=0x10, length=0x10, xor="88")

    assert set(transport.written) == {
        f"{case.tool_logs}/decode_blob_off10_10_xor_ff.json",
        f"{case.tool_logs}/decode_blob_off10_10_xor_88.json",
    }


def test_run_normalizes_the_xor_key_prefix_in_the_log_filename(cfg, case, transport_factory):
    # xor="ff" and xor="0xff" are the same key and must log to the same file.
    transport = transport_factory({"decode_blob.py": json.dumps({"sha256": "1" * 64})})

    decode_blob.run(cfg, transport, case, SAMPLE, offset=0x10, length=0x10, xor="0xFF")

    assert list(transport.written) == [
        f"{case.tool_logs}/decode_blob_off10_10_xor_ff.json"
    ]


# --- AES ------------------------------------------------------------------- #

KEY = "c26db93183191ddc6c1e1ae3a8da13e1573bd880681e1beb5782a96f92d9db2b"
IV = "e8b445efbe6ef7d82fca4e99b61b52fe"


def test_build_argv_passes_the_aes_parameters(cfg):
    argv = decode_blob.build_argv(cfg, SAMPLE, offset=0x110000, length=0x96000,
                                  aes_key=KEY, aes_iv=IV, aes_mode="cbc")

    assert argv[argv.index("--aes-key") + 1] == KEY
    assert argv[argv.index("--aes-iv") + 1] == IV
    assert argv[argv.index("--aes-mode") + 1] == "cbc"
    assert "--xor" not in argv


def test_build_argv_omits_the_iv_for_ecb(cfg):
    argv = decode_blob.build_argv(cfg, SAMPLE, offset=0x10, length=0x20,
                                  aes_key=KEY, aes_mode="ecb")
    assert argv[argv.index("--aes-mode") + 1] == "ecb"
    assert "--aes-iv" not in argv


def test_build_argv_omits_all_aes_flags_for_a_plain_slice(cfg):
    argv = decode_blob.build_argv(cfg, SAMPLE, offset=0x10, length=0x20)
    assert not [a for a in argv if a.startswith("--aes")]


def test_aes_build_argv_output_passes_the_guardrail(cfg):
    # Same reason as the xor case: the argv must still clear validate.py, and a
    # 64-char hex key is a new shape of argument going through it.
    argv = decode_blob.build_argv(cfg, SAMPLE, offset=0x110000, length=0x96000,
                                  aes_key=KEY, aes_iv=IV, aes_mode="cbc")
    assert_safe_command("decode", argv, SAMPLE)


@pytest.mark.parametrize("bad", ["nothex", "abc", "", "0x", "c2 6d", "zz" * 16, None])
def test_build_argv_rejects_a_non_hex_aes_key(cfg, bad):
    with pytest.raises(ValueError, match="aes_key"):
        decode_blob.build_argv(cfg, SAMPLE, offset=0x10, length=0x20,
                               aes_key=bad, aes_iv=IV, aes_mode="cbc")


@pytest.mark.parametrize("bad", ["nothex", "abc", "0x", "e8 b4", 16, None])
def test_build_argv_rejects_a_non_hex_aes_iv(cfg, bad):
    with pytest.raises(ValueError, match="aes_iv"):
        decode_blob.build_argv(cfg, SAMPLE, offset=0x10, length=0x20,
                               aes_key=KEY, aes_iv=bad, aes_mode="cbc")


# gcm/ctr/cfb moved out of this list when they became supported modes.
@pytest.mark.parametrize("mode", ["xts", "ofb", "CBC-ish", "", None, 1])
def test_build_argv_rejects_an_unsupported_mode(cfg, mode):
    with pytest.raises(ValueError, match="aes_mode"):
        decode_blob.build_argv(cfg, SAMPLE, offset=0x10, length=0x20,
                               aes_key=KEY, aes_iv=IV, aes_mode=mode)


def test_build_argv_rejects_xor_and_aes_together(cfg):
    with pytest.raises(ValueError, match="one transform per call"):
        decode_blob.build_argv(cfg, SAMPLE, offset=0x10, length=0x20,
                               xor="ff", aes_key=KEY, aes_iv=IV)


def test_build_argv_rejects_an_iv_without_a_key(cfg):
    with pytest.raises(ValueError, match="aes_key"):
        decode_blob.build_argv(cfg, SAMPLE, offset=0x10, length=0x20, aes_iv=IV)


def test_build_argv_rejects_a_mode_without_a_key(cfg):
    with pytest.raises(ValueError, match="aes_key"):
        decode_blob.build_argv(cfg, SAMPLE, offset=0x10, length=0x20, aes_mode="ecb")


def test_run_logs_an_aes_decode_under_its_own_name(cfg, case, transport_factory):
    transport = transport_factory({"decode_blob.py": json.dumps({"sha256": "a" * 64})})

    decode_blob.run(cfg, transport, case, SAMPLE, offset=0x110000, length=0x96000,
                    aes_key=KEY, aes_iv=IV, aes_mode="cbc")

    logged = f"{case.tool_logs}/decode_blob_off110000_96000_aescbc_{KEY}_{IV}.json"
    assert list(transport.written) == [logged]


def test_run_logs_separately_when_only_the_aes_iv_differs(cfg, case, transport_factory):
    # A wrong IV corrupts only the first CBC block, so trying a second IV at the
    # same address is a normal move. It must not overwrite the first report.
    transport = transport_factory({"decode_blob.py": json.dumps({"sha256": "b" * 64})})

    decode_blob.run(cfg, transport, case, SAMPLE, offset=0x10, length=0x20,
                    aes_key=KEY, aes_iv=IV, aes_mode="cbc")
    decode_blob.run(cfg, transport, case, SAMPLE, offset=0x10, length=0x20,
                    aes_key=KEY, aes_iv="00" * 16, aes_mode="cbc")

    assert len(transport.written) == 2


def test_run_logs_separately_when_only_the_aes_mode_differs(cfg, case, transport_factory):
    transport = transport_factory({"decode_blob.py": json.dumps({"sha256": "c" * 64})})

    decode_blob.run(cfg, transport, case, SAMPLE, offset=0x10, length=0x20,
                    aes_key=KEY, aes_iv=IV, aes_mode="cbc")
    decode_blob.run(cfg, transport, case, SAMPLE, offset=0x10, length=0x20,
                    aes_key=KEY, aes_mode="ecb")

    assert len(transport.written) == 2


def test_run_normalizes_the_aes_key_prefix_in_the_log_filename(cfg, case, transport_factory):
    transport = transport_factory({"decode_blob.py": json.dumps({"sha256": "d" * 64})})

    decode_blob.run(cfg, transport, case, SAMPLE, offset=0x10, length=0x20,
                    aes_key="0x" + KEY.upper(), aes_iv="0X" + IV.upper(), aes_mode="cbc")

    logged = f"{case.tool_logs}/decode_blob_off10_20_aescbc_{KEY}_{IV}.json"
    assert list(transport.written) == [logged]


def test_run_returns_a_bad_aes_key_without_calling_the_transport(cfg, case, transport_factory):
    transport = transport_factory({})

    result = decode_blob.run(cfg, transport, case, SAMPLE, offset=0x10, length=0x10,
                             aes_key="nothex", aes_iv=IV)

    assert result["ok"] is False
    assert transport.ran == []


# ---------------------------------------------------------------------------
# A20: the named transforms, through the guarded wrapper
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "kwargs,expected_flags",
    [
        ({"rc4_key": "6b6579"}, ["--rc4", "6b6579"]),
        ({"base64": True}, ["--base64"]),
        ({"add": "f0"}, ["--add", "f0"]),
        ({"rol": 5}, ["--rol", "5"]),
        ({"inflate": "zlib"}, ["--inflate", "zlib"]),
        ({"inflate": "gzip"}, ["--inflate", "gzip"]),
        ({"inflate": "raw"}, ["--inflate", "raw"]),
        ({"chacha20_key": "11" * 32, "chacha20_nonce": "22" * 8, "chacha20_counter": 0},
         ["--chacha20-key", "11" * 32, "--chacha20-nonce", "22" * 8, "--chacha20-counter", "0"]),
    ],
)
def test_build_argv_passes_each_named_transform(cfg, kwargs, expected_flags):
    argv = decode_blob.build_argv(cfg, SAMPLE, offset=0x100, length=0x40, **kwargs)
    joined = " ".join(argv)
    assert " ".join(expected_flags) in joined


@pytest.mark.parametrize(
    "kwargs",
    [
        {"rc4_key": "6b6579"},
        {"base64": True},
        {"add": "f0"},
        {"rol": 5},
        {"inflate": "zlib"},
        {"aes_key": "00" * 16, "aes_iv": "00" * 16, "aes_mode": "ctr"},
        {"aes_key": "00" * 16, "aes_iv": "00" * 12, "aes_mode": "gcm"},
        {"chacha20_key": "11" * 32, "chacha20_nonce": "22" * 12, "chacha20_counter": 1},
    ],
)
def test_every_new_transform_still_passes_the_guardrail(cfg, kwargs):
    # A new flag must not become a way to smuggle a token past validate.
    argv = decode_blob.build_argv(cfg, SAMPLE, offset=0x100, length=0x40, **kwargs)
    assert_safe_command("decode", argv, SAMPLE)


@pytest.mark.parametrize("bad", ["nothex", "abc", "", "0x", "6b 65", 42, True])
def test_build_argv_rejects_a_non_hex_rc4_key(cfg, bad):
    with pytest.raises(ValueError):
        decode_blob.build_argv(cfg, SAMPLE, offset=0x100, length=0x40, rc4_key=bad)


@pytest.mark.parametrize("bad", ["nothex", "ffff", "", "0x", 16, True])
def test_build_argv_rejects_an_add_that_is_not_one_hex_byte(cfg, bad):
    with pytest.raises(ValueError):
        decode_blob.build_argv(cfg, SAMPLE, offset=0x100, length=0x40, add=bad)


@pytest.mark.parametrize("bad", [-1, 8, 9, 1.5, "3", True])
def test_build_argv_rejects_a_rotation_outside_one_byte(cfg, bad):
    with pytest.raises(ValueError):
        decode_blob.build_argv(cfg, SAMPLE, offset=0x100, length=0x40, rol=bad)


def test_build_argv_accepts_a_rotation_of_zero_as_a_no_op(cfg):
    # 0 is a legal rotation and must not be swallowed by a truthiness check.
    argv = decode_blob.build_argv(cfg, SAMPLE, offset=0x100, length=0x40, rol=0)
    assert "--rol" in argv and argv[argv.index("--rol") + 1] == "0"


@pytest.mark.parametrize("bad", ["deflate", "bzip2", "", "guess", 1])
def test_build_argv_rejects_an_unnamed_inflate_container(cfg, bad):
    with pytest.raises(ValueError):
        decode_blob.build_argv(cfg, SAMPLE, offset=0x100, length=0x40, inflate=bad)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"xor": "ff", "rc4_key": "aa"},
        {"xor": "ff", "base64": True},
        {"rc4_key": "aa", "add": "10"},
        {"add": "10", "rol": 1},
        {"rol": 1, "inflate": "zlib"},
        {"base64": True, "inflate": "gzip"},
        {"rc4_key": "aa", "aes_key": "00" * 16, "aes_mode": "ecb"},
        {"base64": True, "aes_key": "00" * 16, "aes_mode": "ecb"},
        {"rc4_key": "aa", "chacha20_key": "11" * 32, "chacha20_nonce": "22" * 8,
         "chacha20_counter": 0},
    ],
)
def test_build_argv_rejects_two_transforms_in_one_call(cfg, kwargs):
    with pytest.raises(ValueError, match="one transform"):
        decode_blob.build_argv(cfg, SAMPLE, offset=0x100, length=0x40, **kwargs)


def test_a_plain_slice_carries_no_transform_flags(cfg):
    argv = decode_blob.build_argv(cfg, SAMPLE, offset=0x100, length=0x40)
    for flag in ("--xor", "--rc4", "--add", "--rol", "--base64", "--inflate",
                 "--aes-key", "--chacha20-key"):
        assert flag not in argv


# --- the AES stream modes ------------------------------------------------- #

@pytest.mark.parametrize("mode", ["ctr", "cfb"])
def test_build_argv_passes_a_stream_mode_with_its_iv(cfg, mode):
    argv = decode_blob.build_argv(cfg, SAMPLE, offset=0x100, length=0x25,
                      aes_key="00" * 16, aes_iv="11" * 16, aes_mode=mode)
    assert "--aes-mode" in argv and argv[argv.index("--aes-mode") + 1] == mode
    assert "--aes-iv" in argv


@pytest.mark.parametrize("mode", ["ctr", "cfb", "gcm"])
def test_a_stream_mode_requires_an_iv(cfg, mode):
    with pytest.raises(ValueError, match="aes_iv"):
        decode_blob.build_argv(cfg, SAMPLE, offset=0x100, length=0x20,
                   aes_key="00" * 16, aes_mode=mode)


def test_gcm_accepts_a_twelve_byte_nonce(cfg):
    # 12 bytes is the conventional GCM nonce; requiring a full block would
    # refuse the common case.
    argv = decode_blob.build_argv(cfg, SAMPLE, offset=0x100, length=0x20,
                      aes_key="00" * 16, aes_iv="00" * 12, aes_mode="gcm")
    assert argv[argv.index("--aes-iv") + 1] == "00" * 12


def test_gcm_passes_a_tag_when_given_one(cfg):
    argv = decode_blob.build_argv(cfg, SAMPLE, offset=0x100, length=0x20,
                      aes_key="00" * 16, aes_iv="00" * 12, aes_mode="gcm",
                      aes_tag="ab" * 16)
    assert argv[argv.index("--aes-tag") + 1] == "ab" * 16


@pytest.mark.parametrize("mode", ["cbc", "ecb", "ctr", "cfb"])
def test_a_tag_is_refused_for_every_mode_but_gcm(cfg, mode):
    kwargs = {"aes_iv": "00" * 16} if mode != "ecb" else {}
    with pytest.raises(ValueError, match="gcm"):
        decode_blob.build_argv(cfg, SAMPLE, offset=0x100, length=0x20, aes_key="00" * 16,
                   aes_mode=mode, aes_tag="ab" * 16, **kwargs)


@pytest.mark.parametrize("bad", ["nothex", "abc", "0x", "ab cd", 16, True])
def test_build_argv_rejects_a_non_hex_tag(cfg, bad):
    with pytest.raises(ValueError):
        decode_blob.build_argv(cfg, SAMPLE, offset=0x100, length=0x20, aes_key="00" * 16,
                   aes_iv="00" * 12, aes_mode="gcm", aes_tag=bad)


@pytest.mark.parametrize("mode", ["cbc", "ecb"])
def test_a_block_mode_still_requires_a_block_aligned_length(cfg, mode):
    # The helper refuses a misaligned range too, but catching it host-side saves
    # an SSH round trip and says so before the sample is touched at all.
    kwargs = {"aes_iv": "00" * 16} if mode == "cbc" else {}
    with pytest.raises(ValueError, match="16"):
        decode_blob.build_argv(cfg, SAMPLE, offset=0x100, length=37, aes_key="00" * 16,
                   aes_mode=mode, **kwargs)


@pytest.mark.parametrize("mode", ["ctr", "cfb", "gcm"])
def test_a_stream_mode_accepts_an_unaligned_length(cfg, mode):
    argv = decode_blob.build_argv(cfg, SAMPLE, offset=0x100, length=37, aes_key="00" * 16,
                      aes_iv="00" * 12, aes_mode=mode)
    assert argv[argv.index("--len") + 1] == hex(37)


# --- log filenames must not collide across transforms --------------------- #

def _written_names(transport):
    return sorted(p.rsplit("/", 1)[-1] for p in transport.written)


def test_each_transform_logs_under_its_own_name(cfg, case, transport_factory):
    # Retrying one address under a different transform is the normal workflow,
    # and a shared filename would overwrite the earlier attempt's report.
    transport = transport_factory({"decode_blob.py": json.dumps({"sha256": "a" * 64})})
    for kwargs in (
        {"xor": "ff"},
        {"rc4_key": "ff"},
        {"add": "ff"},
        {"rol": 3},
        {"base64": True},
        {"inflate": "zlib"},
        {"chacha20_key": "ff" * 32, "chacha20_nonce": "ff" * 8, "chacha20_counter": 0},
        {},
    ):
        decode_blob.run(cfg, transport, case, SAMPLE, offset=0x100, length=0x40, **kwargs)

    assert len(_written_names(transport)) == 8, _written_names(transport)


def test_xor_ff_and_rc4_ff_do_not_share_a_log_name(cfg, case, transport_factory):
    # The same key bytes under two different algorithms are two different
    # decodes, and the earlier one must survive on disk.
    transport = transport_factory({"decode_blob.py": json.dumps({"sha256": "a" * 64})})
    decode_blob.run(cfg, transport, case, SAMPLE, offset=0x100, length=0x40, xor="ff")
    decode_blob.run(cfg, transport, case, SAMPLE, offset=0x100, length=0x40, rc4_key="ff")
    assert len(transport.written) == 2


CC_KEY = "11" * 32


@pytest.mark.parametrize(
    "kwargs",
    [
        {"chacha20_key": "11" * 16, "chacha20_nonce": "22" * 8, "chacha20_counter": 0},
        {"chacha20_key": CC_KEY, "chacha20_nonce": "22" * 16, "chacha20_counter": 0},
        {"chacha20_key": CC_KEY, "chacha20_nonce": "22" * 24, "chacha20_counter": 0},
        {"chacha20_key": CC_KEY, "chacha20_nonce": "22" * 8},
        {"chacha20_key": CC_KEY, "chacha20_counter": 0},
        {"chacha20_key": CC_KEY, "chacha20_nonce": "22" * 8, "chacha20_counter": "0"},
        {"chacha20_key": CC_KEY, "chacha20_nonce": "22" * 8, "chacha20_counter": True},
        {"chacha20_key": CC_KEY, "chacha20_nonce": "22" * 8, "chacha20_counter": -1},
        {"chacha20_key": CC_KEY, "chacha20_nonce": "22" * 12, "chacha20_counter": 1 << 32},
        {"chacha20_key": "nothex", "chacha20_nonce": "22" * 8, "chacha20_counter": 0},
        {"chacha20_nonce": "22" * 8},
        {"chacha20_counter": 0},
    ],
)
def test_build_argv_refuses_bad_chacha20_parameters(cfg, kwargs):
    with pytest.raises(ValueError):
        decode_blob.build_argv(cfg, SAMPLE, offset=0x100, length=0x40, **kwargs)
