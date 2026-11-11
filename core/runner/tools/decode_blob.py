"""Guarded blob extraction: read sample bytes through the single execution path.

Before this wrapper existed, decoding an embedded payload meant an ad-hoc SSH
command, which bypassed runner.run_tool and therefore validate.py. This is the
only sanctioned way to read sample bytes.

Wrapper contract (follows ghidra_query.py):
  * build_argv / parse are pure
  * run orchestrates transport and returns {"ok", "error", "data"}, the
    ghidra_query shape - this tool answers a question, it produces no state patch
"""

from __future__ import annotations

import hashlib
import json
import re

from .. import runner
from ..vmtools import custom_step

_HEX_KEY_RE = re.compile(r"\A(?:0[xX])?(?:[0-9a-fA-F]{2})+\Z")

_HELPER = "decode_blob.py"

# Block modes need a block-aligned ciphertext; stream modes do not, and
# refusing an unaligned range for them would reject valid input.
_AES_BLOCK_MODES = ("cbc", "ecb")
_AES_STREAM_MODES = ("ctr", "cfb", "gcm")
_AES_MODES = _AES_BLOCK_MODES + _AES_STREAM_MODES
_AES_BLOCK = 16

_INFLATE_CONTAINERS = ("zlib", "gzip", "raw")

# Bounds only the byte-exact hexdump. The report still crosses to the host via
# pull_report (tool-logs/ is not excluded, unlike a Ghidra project), and its
# strings field is not bounded by this cap - it covers the full blob regardless
# of head. This cap does not prevent byte-exact reassembly of the blob across
# many stepped calls either.
_MAX_HEAD = 1024


def _require_int(name: str, value, *, allow_zero: bool = False) -> int:
    # MCP arguments arrive from a model, so the type is not a given. bool is an
    # int subclass and would silently become 0/1.
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(f"{name} must be a positive integer, got {value!r}")
    minimum = 0 if allow_zero else 1
    if value < minimum:
        raise ValueError(f"{name} must be a positive integer, got {value!r}")
    return value


def _require_hex(name: str, value) -> str:
    if not isinstance(value, str) or not _HEX_KEY_RE.match(value):
        raise ValueError(f"{name} must be an even-length hex string, got {value!r}")
    return value


def _require_one_hex_byte(name: str, value) -> str:
    text = _require_hex(name, value)
    if len(_norm_hex(text)) != 2:
        raise ValueError(f"{name} must be exactly one hex byte, got {value!r}")
    return text


def _require_rotation(value) -> int:
    # 0 is a legal rotation, so this cannot be a truthiness check.
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(f"rol must be an integer 0-7, got {value!r}")
    if not 0 <= value <= 7:
        raise ValueError(
            f"rol must be 0-7 bits, got {value}: a rotate right of 3 is rol=5"
        )
    return value


def _norm_hex(value: str | None) -> str | None:
    """Canonical form for a log filename: "0xFF" and "ff" are the same key and
    must not land in two differently-named reports."""
    if value is None:
        return None
    text = value[2:] if value[:2].casefold() == "0x" else value
    return text.casefold()


# Nonce bytes -> counter bytes. The nonce length names the layout: 8 is the
# original (64-bit counter), 12 is RFC 8439 (32-bit counter).
_CHACHA20_COUNTER_BYTES = {8: 8, 12: 4}


def _chacha20_params(key, nonce, counter) -> tuple[str, str, int]:
    key = _norm_hex(_require_hex("chacha20 key", key))
    if len(key) != 64:
        raise ValueError(f"a ChaCha20 key must be 32 bytes, got {len(key) // 2}")
    nonce = _norm_hex(_require_hex("chacha20 nonce", nonce))
    width = _CHACHA20_COUNTER_BYTES.get(len(nonce) // 2)
    if width is None:
        raise ValueError(f"a ChaCha20 nonce must be 8 bytes (original layout, 64-bit "
                         f"counter) or 12 (RFC 8439, 32-bit counter), got {len(nonce) // 2}")
    # Never defaulted: RFC 8439's AEAD starts at 1, case 005's decoder at 0.
    if counter is None:
        raise ValueError("chacha20 counter is required: read the initial block counter "
                         "off the decoder's setup")
    counter = _require_int("chacha20 counter", counter, allow_zero=True)
    if counter >= 1 << (8 * width):
        raise ValueError(f"chacha20 counter {counter:#x} does not fit the {8 * width}-bit "
                         f"counter of a {len(nonce) // 2}-byte-nonce layout")
    return key, nonce, counter


def _require_diagonals(value) -> list[list[int]]:
    groups = value if isinstance(value, list) else []
    if len(groups) != 4 or any(
        not isinstance(g, list) or len(g) != 4 or len(set(g)) != 4
        or any(isinstance(w, bool) or not isinstance(w, int) or not 0 <= w < 16 for w in g)
        for g in groups
    ):
        raise ValueError(f"chacha20 diagonals must be 4 quarter-rounds of 4 distinct word "
                         f"indices 0-15, read off the decoder's round loop, got {value!r}")
    return [list(g) for g in groups]


def _validate_chacha20_step(value) -> dict:
    if not isinstance(value, dict) or not {"key", "nonce", "counter"} <= set(value) \
            <= {"key", "nonce", "counter", "diagonals"}:
        raise ValueError(f"chacha20 takes {{key, nonce, counter, diagonals?}}, got {value!r}")
    key, nonce, counter = _chacha20_params(value["key"], value["nonce"], value["counter"])
    step = {"key": key, "nonce": nonce, "counter": counter}
    if "diagonals" in value:
        step["diagonals"] = _require_diagonals(value["diagonals"])
    return step


MAX_STEPS = 8
MAX_RANGES = 64
BATCH_HEAD = 64
MAX_CUSTOM_PARAMS_BYTES = 64 * 1024
_STEP_KINDS = ("xor", "rc4", "chacha20", "add", "rol", "base64", "inflate", "aplib", "aes",
               "reverse", "custom")
# Steps after which the byte count is still the range's length, so a block-mode
# AES step's alignment can be checked here rather than on the VM.
_LENGTH_PRESERVING = frozenset({"xor", "rc4", "chacha20", "add", "rol", "reverse"})


def _validate_aes_step(value) -> dict:
    if not isinstance(value, dict):
        raise ValueError(f"aes takes {{key, mode, iv?, tag?}}, got {value!r}")
    unknown = set(value) - {"key", "mode", "iv", "tag"}
    if unknown:
        raise ValueError(f"unknown aes field(s) {sorted(unknown)}")
    mode = value.get("mode")
    if mode not in _AES_MODES:
        raise ValueError(f"mode must be one of {', '.join(_AES_MODES)}, got {mode!r}")
    key = _norm_hex(_require_hex("key", value.get("key")))
    if len(key) // 2 not in (16, 24, 32):
        raise ValueError(f"key must be 16, 24 or 32 bytes, got {len(key) // 2}")
    step = {"key": key, "mode": mode}
    if value.get("iv") is not None:
        if mode == "ecb":
            raise ValueError("ecb takes no iv")
        step["iv"] = _norm_hex(_require_hex("iv", value["iv"]))
    if value.get("tag") is not None:
        if mode != "gcm":
            raise ValueError(f"a tag is only meaningful for gcm, not {mode!r}")
        step["tag"] = _norm_hex(_require_hex("tag", value["tag"]))
    return step


def _validate_custom_step(value) -> dict:
    if not isinstance(value, dict) or set(value) != {"name", "source", "params"}:
        raise ValueError(f"custom takes exactly {{name, source, params}}, got "
                         f"{sorted(value) if isinstance(value, dict) else type(value).__name__}")
    name, source, params = value["name"], value["source"], value["params"]
    if not isinstance(name, str) or not custom_step.NAME_RE.match(name):
        raise ValueError(f"name must match [a-z0-9_]{{1,48}}, got {name!r}")
    if not isinstance(params, dict):
        raise ValueError(f"params must be an object, got {params!r}")
    try:
        size = len(json.dumps(params, allow_nan=False).encode("utf-8"))
    except (TypeError, ValueError, RecursionError) as exc:
        raise ValueError(f"params must be JSON-serializable: {exc}") from None
    if size > MAX_CUSTOM_PARAMS_BYTES:
        raise ValueError(f"params serialize to {size} bytes, over the "
                         f"{MAX_CUSTOM_PARAMS_BYTES}-byte cap")
    if not isinstance(source, str):
        raise ValueError("source must be a string")
    custom_step.check_source(source)
    return {"name": name, "source": source, "params": params}


def _validate_step(kind: str, value):
    if kind in ("xor", "rc4"):
        return _norm_hex(_require_hex("key", value))
    if kind == "add":
        return _norm_hex(_require_one_hex_byte("add", value))
    if kind == "rol":
        return _require_rotation(value)
    if kind in ("base64", "reverse", "aplib"):
        if value is not True:
            raise ValueError(f"takes the value true, got {value!r}")
        return True
    if kind == "inflate":
        if value not in _INFLATE_CONTAINERS:
            raise ValueError(f"must be one of {', '.join(_INFLATE_CONTAINERS)}, got "
                             f"{value!r}: the container is named, never sniffed")
        return value
    if kind == "chacha20":
        return _validate_chacha20_step(value)
    if kind == "aes":
        return _validate_aes_step(value)
    if kind == "custom":
        return _validate_custom_step(value)
    raise ValueError(f"unknown transform; use one of {', '.join(_STEP_KINDS)}")


def validate_steps(steps) -> list[dict]:
    """The analyst's ordered chain, normalized. Applied on the VM in list order."""
    if not isinstance(steps, list) or not steps:
        raise ValueError("transforms must be a non-empty list of one-key steps")
    if len(steps) > MAX_STEPS:
        raise ValueError(f"transforms holds {len(steps)} steps, over the {MAX_STEPS}-step cap")
    out = []
    for i, step in enumerate(steps):
        if not isinstance(step, dict) or len(step) != 1:
            raise ValueError(f"transforms[{i}] must be an object with exactly one key "
                             f"({', '.join(_STEP_KINDS)}), got {step!r}")
        (kind, value), = step.items()
        try:
            out.append({kind: _validate_step(kind, value)})
        except ValueError as exc:
            raise ValueError(f"transforms[{i}] ({kind}): {exc}") from None
    return out


def validate_ranges(ranges) -> list[dict]:
    if not isinstance(ranges, list) or not ranges:
        raise ValueError("ranges must be a non-empty list of {offset|va, length, iv?}")
    if len(ranges) > MAX_RANGES:
        raise ValueError(f"ranges holds {len(ranges)} entries, over the {MAX_RANGES} cap")
    out = []
    for i, r in enumerate(ranges):
        try:
            if not isinstance(r, dict):
                raise ValueError(f"must be an object, got {r!r}")
            unknown = set(r) - {"offset", "va", "length", "iv"}
            if unknown:
                raise ValueError(f"unknown field(s) {sorted(unknown)}")
            if ("va" in r) == ("offset" in r):
                raise ValueError("exactly one of va or offset is required")
            entry = ({"va": _require_int("va", r["va"])} if "va" in r
                     else {"offset": _require_int("offset", r["offset"], allow_zero=True)})
            entry["length"] = _require_int("length", r.get("length"))
            if "iv" in r:
                entry["iv"] = _norm_hex(_require_hex("iv", r["iv"]))
        except ValueError as exc:
            raise ValueError(f"ranges[{i}]: {exc}") from None
        out.append(entry)
    return out


def build_spec(transforms, ranges, head, *, batch: bool) -> dict:
    """The validated spec the VM helper runs, or raise ValueError."""
    steps = validate_steps(transforms) if transforms is not None else []
    rngs = validate_ranges(ranges)
    aes = [(i, s["aes"]) for i, s in enumerate(steps) if "aes" in s]
    with_iv = [j for j, r in enumerate(rngs) if "iv" in r]
    if with_iv:
        if len(aes) != 1:
            raise ValueError(f"ranges{with_iv}: a per-range iv needs exactly one aes step "
                             f"in transforms, found {len(aes)}")
        if aes[0][1]["mode"] == "ecb":
            raise ValueError(f"ranges{with_iv}: a per-range iv cannot apply to "
                             f"transforms[{aes[0][0]}] (aes ecb), which takes no iv")
    for i, step in aes:
        mode = step["mode"]
        if mode != "ecb" and "iv" not in step:
            missing = [j for j, r in enumerate(rngs) if "iv" not in r]
            if missing:
                raise ValueError(f"transforms[{i}] (aes): {mode} needs an iv; give it in "
                                 f"the step or in every range (missing for ranges {missing})")
        if mode in _AES_BLOCK_MODES and all(next(iter(p)) in _LENGTH_PRESERVING
                                            for p in steps[:i]):
            bad = [j for j, r in enumerate(rngs) if r["length"] % _AES_BLOCK]
            if bad:
                raise ValueError(f"transforms[{i}] (aes): length must be a multiple of "
                                 f"{_AES_BLOCK} for {mode}; ranges {bad} are not")
    head = _require_int("head", head)
    if head > _MAX_HEAD:
        raise ValueError(f"head must be <= {_MAX_HEAD}, got {head}")
    return {"steps": steps, "ranges": rngs, "batch": batch, "head": head}


def spec_hash(spec: dict) -> str:
    return hashlib.sha256(json.dumps(spec, sort_keys=True).encode()).hexdigest()[:16]


def build_argv(
    cfg,
    sample_path: str,
    *,
    va: int | None = None,
    offset: int | None = None,
    length: int,
    xor: str | None = None,
    rc4_key: str | None = None,
    add: str | None = None,
    rol: int | None = None,
    base64: bool = False,
    inflate: str | None = None,
    aes_key: str | None = None,
    aes_iv: str | None = None,
    aes_mode: str | None = None,
    aes_tag: str | None = None,
    chacha20_key: str | None = None,
    chacha20_nonce: str | None = None,
    chacha20_counter: int | None = None,
    head: int = 256,
) -> list[str]:
    if (va is None) == (offset is None):
        raise ValueError("exactly one of va or offset is required")

    # One transform per call. Two differently-typed transforms have no defined
    # order, so the analyst composes them where the types allow it (xor, add and
    # rol each compose into a single operation) or calls twice.
    named = {
        "xor": xor is not None,
        "rc4_key": rc4_key is not None,
        "chacha20_key": chacha20_key is not None,
        "add": add is not None,
        "rol": rol is not None,
        "base64": bool(base64),
        "inflate": inflate is not None,
        "aes_key": aes_key is not None,
    }
    chosen = sorted(name for name, given in named.items() if given)
    if len(chosen) > 1:
        raise ValueError(
            f"one transform per call, got {', '.join(chosen)}: two stacked "
            f"transforms have no defined order. Compose them into one operation "
            f"where the types allow it, or call twice."
        )
    if aes_key is None and any(
        x is not None for x in (aes_iv, aes_mode, aes_tag)
    ):
        raise ValueError(
            "aes_key is required when an aes_iv, aes_mode or aes_tag is given"
        )
    if chacha20_key is None and (chacha20_nonce is not None or chacha20_counter is not None):
        raise ValueError(
            "chacha20_key is required when a chacha20_nonce or chacha20_counter is given"
        )

    argv = [
        cfg.paths.tools.get("python", "python"),
        f"{cfg.paths.vm_helpers_dir}/{_HELPER}",
        sample_path,
    ]
    if va is not None:
        argv += ["--va", hex(_require_int("va", va))]
    else:
        argv += ["--offset", hex(_require_int("offset", offset, allow_zero=True))]
    length = _require_int("length", length)
    argv += ["--len", hex(length)]
    if xor is not None:
        if not isinstance(xor, str) or not _HEX_KEY_RE.match(xor):
            raise ValueError(f"xor must be an even-length hex key, got {xor!r}")
        argv += ["--xor", xor]
    if rc4_key is not None:
        argv += ["--rc4", _require_hex("rc4_key", rc4_key)]
    if chacha20_key is not None:
        key, nonce, counter = _chacha20_params(chacha20_key, chacha20_nonce, chacha20_counter)
        argv += ["--chacha20-key", key, "--chacha20-nonce", nonce,
                 "--chacha20-counter", str(counter)]
    if add is not None:
        argv += ["--add", _require_one_hex_byte("add", add)]
    if rol is not None:
        argv += ["--rol", str(_require_rotation(rol))]
    if base64:
        argv += ["--base64"]
    if inflate is not None:
        if inflate not in _INFLATE_CONTAINERS:
            raise ValueError(
                f"inflate must be one of {', '.join(_INFLATE_CONTAINERS)}, got "
                f"{inflate!r}: the container is named, never sniffed"
            )
        argv += ["--inflate", inflate]
    if aes_key is not None:
        # The mode is required rather than defaulted: a .NET sample that calls
        # set_Mode explicitly is not necessarily CBC, and a silent default would
        # let a wrong-mode decode pass for a successful one.
        if aes_mode not in _AES_MODES:
            raise ValueError(
                f"aes_mode must be one of {', '.join(_AES_MODES)}, got {aes_mode!r}"
            )
        if aes_mode in _AES_BLOCK_MODES and length % _AES_BLOCK:
            raise ValueError(
                f"length must be a multiple of {_AES_BLOCK} for aes_mode "
                f"{aes_mode!r}, got {length}: a misaligned block-mode range "
                f"decodes to plausible garbage"
            )
        argv += ["--aes-key", _require_hex("aes_key", aes_key), "--aes-mode", aes_mode]
        if aes_mode == "ecb":
            if aes_iv is not None:
                raise ValueError("aes_mode 'ecb' takes no aes_iv")
        else:
            argv += ["--aes-iv", _require_hex("aes_iv", aes_iv)]
        if aes_tag is not None:
            if aes_mode != "gcm":
                raise ValueError(
                    f"an aes_tag is only meaningful for aes_mode 'gcm', not "
                    f"{aes_mode!r}"
                )
            argv += ["--aes-tag", _require_hex("aes_tag", aes_tag)]
    head = _require_int("head", head)
    if head > _MAX_HEAD:
        raise ValueError(
            f"head must be <= {_MAX_HEAD}, got {head}: the report crosses to the "
            f"host via pull_report, so the hexdump length is capped"
        )
    argv += ["--head", str(head)]
    return argv


def _fail(error: str) -> dict:
    return {"ok": False, "error": error, "data": None}


def parse(stdout: str, returncode: int | None = None, stderr: str = "") -> dict:
    try:
        data = json.loads(stdout)
    except ValueError:  # json.JSONDecodeError subclasses ValueError
        msg = f"decode_blob returned unparseable output: {stdout[:200]!r}"
        if returncode is not None:
            msg += f" (return code {returncode}"
            if stderr:
                msg += f", stderr: {stderr[:500]!r}"
            msg += ")"
        return _fail(msg)
    if not isinstance(data, dict):
        return _fail(f"decode_blob returned a {type(data).__name__}, expected an object")
    if "error" in data:
        return _fail(str(data["error"]))
    if "sha256" not in data and "results" not in data:
        return _fail(f"decode_blob returned an object that is not a decode_blob report: {data!r}")
    return {"ok": True, "error": None, "data": data}


def build_spec_argv(cfg, sample_path: str, spec_path: str, save: str | None = None) -> list[str]:
    argv = [cfg.paths.tools.get("python", "python"),
            f"{cfg.paths.vm_helpers_dir}/{_HELPER}", sample_path, "--spec", spec_path]
    if save is not None:
        argv += ["--save", save]
    return argv


def run_spec(cfg, transport, case, sample_path: str, *, transforms=None, ranges=None,
             va=None, offset=None, length=None, head=None, save=None) -> dict:
    """Run an ordered chain over one range, or over a batch of ranges."""
    batch = ranges is not None
    try:
        if batch:
            if va is not None or offset is not None or length is not None:
                raise ValueError("ranges replaces va/offset/length; give one form or the other")
            if save is not None:
                raise ValueError("a child is one range, not a batch")
            rngs = ranges
        else:
            rng = {"length": length}
            if va is not None:
                rng["va"] = va
            if offset is not None:
                rng["offset"] = offset
            rngs = [rng]
        spec = build_spec(transforms, rngs,
                          head if head is not None else (BATCH_HEAD if batch else 256),
                          batch=batch)
    except ValueError as exc:
        return _fail(str(exc))

    tag = spec_hash(spec)
    spec_path = f"{case.tool_logs}/decode_spec_{tag}.json"
    transport.write_text(spec_path, json.dumps(spec, indent=2, sort_keys=True))
    argv = build_spec_argv(cfg, sample_path, spec_path, save)
    res = runner.run_tool(cfg, transport, "decode", argv, sample_path)
    transport.write_text(f"{case.tool_logs}/decode_blob_{tag}.json", res.stdout)
    return parse(res.stdout, res.returncode, res.stderr)


def _log_tag(va: int | None, offset: int | None, length: int, xor: str | None,
             aes_key: str | None = None, aes_iv: str | None = None,
             aes_mode: str | None = None, aes_tag: str | None = None,
             rc4_key: str | None = None, add: str | None = None,
             rol: int | None = None, base64: bool = False,
             inflate: str | None = None, chacha20_key: str | None = None,
             chacha20_nonce: str | None = None,
             chacha20_counter: int | None = None) -> str:
    addr = f"{va:x}" if va is not None else f"off{offset:x}"
    # The transform NAME as well as its key material. Retrying one address under
    # a different transform is the normal workflow, and the same key bytes under
    # two algorithms are two different decodes - "xor ff" and "rc4 ff" must not
    # share a filename and silently overwrite each other.
    if aes_key is not None:
        parts = [f"aes{aes_mode}", _norm_hex(aes_key)]
        if aes_iv is not None:
            parts.append(_norm_hex(aes_iv))
        if aes_tag is not None:
            parts.append(f"tag{_norm_hex(aes_tag)}")
    elif rc4_key is not None:
        parts = ["rc4", _norm_hex(rc4_key)]
    elif chacha20_key is not None:
        parts = ["chacha20", _norm_hex(chacha20_key), _norm_hex(chacha20_nonce),
                 f"c{chacha20_counter}"]
    elif add is not None:
        parts = ["add", _norm_hex(add)]
    elif rol is not None:
        parts = [f"rol{rol}"]
    elif base64:
        parts = ["base64"]
    elif inflate is not None:
        parts = [f"inflate{inflate}"]
    elif xor:
        parts = ["xor", _norm_hex(xor)]
    else:
        parts = []
    suffix = "_" + "_".join(parts) if parts else ""
    return f"{addr}_{length:x}{suffix}"


def run(
    cfg,
    transport,
    case,
    sample_path: str,
    *,
    va: int | None = None,
    offset: int | None = None,
    length: int | None = None,
    xor: str | None = None,
    rc4_key: str | None = None,
    add: str | None = None,
    rol: int | None = None,
    base64: bool = False,
    inflate: str | None = None,
    aes_key: str | None = None,
    aes_iv: str | None = None,
    aes_mode: str | None = None,
    aes_tag: str | None = None,
    chacha20_key: str | None = None,
    chacha20_nonce: str | None = None,
    chacha20_counter: int | None = None,
    head: int | None = None,
    transforms: list | None = None,
    ranges: list | None = None,
) -> dict:
    if transforms is not None or ranges is not None:
        one_step = {"xor": xor, "rc4_key": rc4_key, "add": add, "rol": rol,
                    "inflate": inflate, "aes_key": aes_key, "aes_iv": aes_iv,
                    "aes_mode": aes_mode, "aes_tag": aes_tag,
                    "chacha20_key": chacha20_key, "chacha20_nonce": chacha20_nonce,
                    "chacha20_counter": chacha20_counter}
        given = [k for k, v in one_step.items() if v is not None] + (["base64"] if base64 else [])
        if given:
            return _fail(f"transforms/ranges replace the one-step arguments; drop "
                         f"{', '.join(given)} and put them in transforms")
        return run_spec(cfg, transport, case, sample_path, transforms=transforms,
                        ranges=ranges, va=va, offset=offset, length=length, head=head)
    if head is None:
        head = 256
    try:
        argv = build_argv(cfg, sample_path, va=va, offset=offset, length=length,
                          xor=xor, rc4_key=rc4_key, add=add, rol=rol,
                          base64=base64, inflate=inflate, aes_key=aes_key,
                          aes_iv=aes_iv, aes_mode=aes_mode, aes_tag=aes_tag,
                          chacha20_key=chacha20_key, chacha20_nonce=chacha20_nonce,
                          chacha20_counter=chacha20_counter, head=head)
    except ValueError as exc:
        return _fail(str(exc))

    res = runner.run_tool(cfg, transport, "decode", argv, sample_path)
    tag = _log_tag(va, offset, length, xor, aes_key, aes_iv, aes_mode, aes_tag,
                   rc4_key, add, rol, base64, inflate, chacha20_key=chacha20_key,
                   chacha20_nonce=chacha20_nonce, chacha20_counter=chacha20_counter)
    transport.write_text(f"{case.tool_logs}/decode_blob_{tag}.json", res.stdout)
    return parse(res.stdout, res.returncode, res.stderr)
