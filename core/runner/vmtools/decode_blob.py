"""Decode an embedded blob out of a sample and report on it as TEXT. Runs ON THE VM.

Reads the sample as DATA only - never imports or executes it. The decoded bytes
are written to disk in exactly one case: `--save <case>/_incoming/<uuid>.tmp`, which
child_helper.py then adopts as a read-only `<sha256>.bin` child sample on the VM.
Otherwise a decoded payload exists only in this process's memory and leaves as a
hexdump plus extracted strings.

Applies exactly the transform it is told to. It never sweeps candidate keys or
encodings: an automatic sweep over an unknown blob produces confident garbage.
Compose sequential operations into one key before calling - a decoder that XORs
with 0x88 then 0x77 is a single --xor ff.

One transform per call. --xor, --rc4, --chacha20-key, --add, --rol, --base64,
--inflate and --aes-key are mutually exclusive, because stacking two differently-typed
transforms has no defined order. Two flags are absent by design because one
covers both directions: a subtraction of 0x10 is --add f0, and a rotate right
of 3 is --rol 5.

A blob that is base64 on the outside and encrypted underneath therefore needs
two calls, and the second cannot be aimed at the first's output.

--inflate and aplib output is capped at DECOMPRESS_MAX_BYTES: the range is attacker-controlled,
and an uncapped decompress lets a few KB exhaust the VM's memory.

AES padding is never stripped. A .NET sample that calls set_Padding explicitly
has an unknown padding mode, and a wrong unpad either raises or silently eats
real payload bytes; leaving the trailing block in place costs at most 16 bytes
of visible noise and never destroys evidence.

The block modes (cbc, ecb) require a block-aligned range; the stream modes
(ctr, cfb, gcm) do not, and imposing alignment on them would refuse valid
ranges. GCM without a --aes-tag decrypts but does NOT authenticate, and says so
in the report: recovering a config is the job, and claiming a verified decrypt
without the tag would be the lie.

Usage:
  python decode_blob.py <path> (--va 0x412000 | --offset 0x10c00) --len 0x983
                        [--xor ff] [--head 256]   ->  JSON on stdout
  python decode_blob.py <path> --offset 0x10c00 --len 0x983 --rc4 <hex>
  python decode_blob.py <path> --va 0x140020000 --len 0x300 --chacha20-key <hex>
                        --chacha20-nonce <hex> --chacha20-counter 0
  python decode_blob.py <path> --offset 0x10c00 --len 0x983 --base64
  python decode_blob.py <path> --offset 0x10c00 --len 0x983 --add f0
  python decode_blob.py <path> --offset 0x10c00 --len 0x983 --rol 5
  python decode_blob.py <path> --offset 0x10c00 --len 0x983 --inflate zlib|gzip|raw
  python decode_blob.py <path> --offset 0x110000 --len 0x96000
                        --aes-key <hex> [--aes-iv <hex>]
                        [--aes-mode cbc|ecb|ctr|cfb|gcm] [--aes-tag <hex>]
  python decode_blob.py <path> --spec <decode_spec.json> [--save <_incoming/uuid.tmp>]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import struct
import sys

custom_step = None

_HEX_DIGITS = frozenset("0123456789abcdef")


def parse_key(text: str) -> bytes:
    t = text.strip().lower()
    if t.startswith("0x"):
        t = t[2:]
    if not t or len(t) % 2 or not set(t) <= _HEX_DIGITS:
        raise ValueError(f"--xor must be an even-length hex string, got {text!r}")
    return bytes.fromhex(t)


def apply_key(buf: bytes, key: bytes) -> bytes:
    if not key:
        return buf
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(buf))


def rc4(key: bytes, data: bytes) -> bytes:
    """RC4, the most common malware config cipher after plain XOR.

    Its own inverse, so the same call encrypts and decrypts. Stdlib only - there
    is no RC4 in ``cryptography``'s supported set any more, and the algorithm is
    twenty lines.
    """
    if not key:
        raise ValueError("an RC4 key must not be empty")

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


CHACHA20_KEY_BYTES = 32
# The nonce length names the layout: 8 bytes is Bernstein's original (64-bit
# counter in words 12-13), 12 is RFC 8439 (32-bit counter in word 12).
CHACHA20_LAYOUTS = {8: ("djb", 8), 12: ("ietf", 4)}


def chacha20(key: bytes, nonce: bytes, counter: int, data: bytes,
             diagonals: list[list[int]] | None = None) -> bytes:
    """ChaCha20, 20 rounds, the standard "expand 32-byte k" constants.

    Its own inverse, like RC4. ``cryptography`` takes words 12-15 as one 16-byte
    value, so either layout is the counter's little-endian bytes then the nonce.
    *diagonals* replaces the four diagonal quarter-rounds' (a, b, c, d) word
    indices, as a decoder's round loop shows them (case 003).

    shortcut: ChaCha8/12, a custom sigma, custom column rounds and XChaCha20 are
    refused or unsupported; add a parameter when a decoder shows one.
    """
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms

    if len(key) != CHACHA20_KEY_BYTES:
        raise ValueError(f"a ChaCha20 key must be 32 bytes, got {len(key)}")
    if len(nonce) not in CHACHA20_LAYOUTS:
        raise ValueError(
            f"a ChaCha20 nonce must be 8 bytes (original layout, 64-bit counter) or "
            f"12 (RFC 8439, 32-bit counter), got {len(nonce)}"
        )
    _, width = CHACHA20_LAYOUTS[len(nonce)]
    if isinstance(counter, bool) or not isinstance(counter, int) \
            or not 0 <= counter < 1 << (8 * width):
        raise ValueError(f"a {len(nonce)}-byte-nonce ChaCha20 counter must fit "
                         f"{8 * width} bits, got {counter!r}")
    # shortcut: cryptography increments only the low 32-bit counter word, so an
    # original-layout range that would carry into word 13 is refused, not carried;
    # split the call at the carry if a decoder ever starts its counter near 2^32.
    if (counter & 0xFFFFFFFF) + (len(data) + 63) // 64 > 1 << 32:
        raise ValueError(f"the range wraps the 32-bit block counter from {counter:#x}; "
                         f"decode it in two calls split at the wrap")
    state = counter.to_bytes(width, "little") + nonce
    if diagonals is not None:
        return _chacha20_custom(key, state, data, _check_diagonals(diagonals))
    return Cipher(algorithms.ChaCha20(key, state), None).decryptor().update(data)


_CHACHA_COLUMNS = ((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15))


def _check_diagonals(diagonals) -> list[tuple[int, ...]]:
    groups = [tuple(g) for g in diagonals] if isinstance(diagonals, list) else []
    if len(groups) != 4 or any(
        len(g) != 4 or len(set(g)) != 4
        or any(isinstance(w, bool) or not isinstance(w, int) or not 0 <= w < 16 for w in g)
        for g in groups
    ):
        raise ValueError(f"chacha20 diagonals must be 4 quarter-rounds of 4 distinct word "
                         f"indices 0-15, got {diagonals!r}")
    return groups


def _chacha20_custom(key: bytes, words_12_15: bytes, data: bytes,
                     diagonals: list[tuple[int, ...]]) -> bytes:
    """Pure-Python ChaCha20 for round orders ``cryptography`` cannot express.

    The caller has already refused a range that wraps the low counter word, so
    incrementing word 12 alone matches the library path.
    """
    def rotl(v, n):
        return ((v << n) | (v >> (32 - n))) & 0xFFFFFFFF

    init = list(struct.unpack("<4I", b"expand 32-byte k") + struct.unpack("<8I", key)
                + struct.unpack("<4I", words_12_15))
    out = bytearray()
    for blk in range(0, len(data), 64):
        x = list(init)
        for _ in range(10):
            for a, b, c, d in _CHACHA_COLUMNS + tuple(diagonals):
                x[a] = (x[a] + x[b]) & 0xFFFFFFFF; x[d] = rotl(x[d] ^ x[a], 16)
                x[c] = (x[c] + x[d]) & 0xFFFFFFFF; x[b] = rotl(x[b] ^ x[c], 12)
                x[a] = (x[a] + x[b]) & 0xFFFFFFFF; x[d] = rotl(x[d] ^ x[a], 8)
                x[c] = (x[c] + x[d]) & 0xFFFFFFFF; x[b] = rotl(x[b] ^ x[c], 7)
        stream = struct.pack("<16I", *((p + q) & 0xFFFFFFFF for p, q in zip(x, init)))
        out += bytes(p ^ q for p, q in zip(data[blk:blk + 64], stream))
        init[12] = (init[12] + 1) & 0xFFFFFFFF
    return bytes(out)


def _resolve_chacha20(key: str | None, nonce: str | None, counter: int | None):
    """Return (key, nonce, counter) or None. Sizes are checked in chacha20()."""
    if key is None:
        if nonce is not None or counter is not None:
            raise ValueError(
                "chacha20_key is required when a chacha20_nonce or chacha20_counter is given"
            )
        return None
    if nonce is None:
        raise ValueError("chacha20 needs a nonce (hex), read off the decoder's setup")
    if counter is None:
        raise ValueError("chacha20 needs an explicit initial counter; it is never defaulted")
    return parse_key(key), parse_key(nonce), counter


def add_bytes(data: bytes, delta: int) -> bytes:
    """Add a constant to every byte, mod 256.

    There is no subtract flag: subtracting 0x10 is adding 0xf0, the same
    composition rule --xor already relies on.
    """
    return bytes((b + delta) % 256 for b in data)


def rotate(data: bytes, left: int) -> bytes:
    """Rotate every byte left by *left* bits. A rotate right of 3 is a left of 5."""
    if not 0 <= left <= 7:
        raise ValueError(f"a byte rotation must be 0-7 bits, got {left}")
    if left == 0:
        return data
    return bytes(((b << left) | (b >> (8 - left))) & 0xFF for b in data)


INFLATE_CONTAINERS = ("zlib", "gzip", "raw")

# zlib.decompress wbits: the container is named, never sniffed. Auto-detection
# would be the guessing this tool exists not to do.
_WBITS = {"zlib": 15, "gzip": 15 + 16, "raw": -15}

# Real embedded payloads are single-digit MB; a bomb is far past this.
DECOMPRESS_MAX_BYTES = 64 * 1024 * 1024


def inflate_bytes(data: bytes, container: str) -> bytes:
    import zlib

    if container not in INFLATE_CONTAINERS:
        raise ValueError(
            f"inflate container must be one of {', '.join(INFLATE_CONTAINERS)}, "
            f"got {container!r}"
        )
    d = zlib.decompressobj(_WBITS[container])
    try:
        out = d.decompress(data, DECOMPRESS_MAX_BYTES + 1)
    except zlib.error as exc:
        raise ValueError(
            f"{container} inflate failed: {exc}; the range or the container is "
            f"wrong - a partial inflate is not reported as a decode"
        ) from exc
    if len(out) > DECOMPRESS_MAX_BYTES:
        raise ValueError(
            f"{container} inflate output exceeds the {DECOMPRESS_MAX_BYTES}-byte cap; "
            f"refusing a likely decompression bomb"
        )
    if not d.eof:
        raise ValueError(
            f"{container} inflate failed: truncated stream; the range or the container "
            f"is wrong - a partial inflate is not reported as a decode"
        )
    return out


def aplib_depack(data: bytes) -> bytes:
    """Depack a raw aPLib stream - no 'AP32' safe header, as in-sample depack stubs read it.

    The format carries no output length, so every match is checked against the
    cap before it is copied, and a gamma code is refused as soon as it passes the
    cap: an unbounded run of continuation bits would otherwise build an
    arbitrarily large integer from a few KB of input.
    """
    pos = tag = left = 0
    out = bytearray()
    r0, lwm = None, False

    def byte() -> int:
        nonlocal pos
        if pos >= len(data):
            raise ValueError("aplib stream is truncated before its end marker; the range "
                             "is wrong - a partial depack is not reported as a decode")
        pos += 1
        return data[pos - 1]

    def bit() -> int:
        nonlocal tag, left
        if not left:
            tag, left = byte(), 8
        left -= 1
        return (tag >> left) & 1

    def room(n: int) -> None:
        if len(out) + n > DECOMPRESS_MAX_BYTES:
            raise ValueError(f"aplib output exceeds the {DECOMPRESS_MAX_BYTES}-byte cap; "
                             f"refusing a likely decompression bomb")

    def gamma() -> int:
        v = 1
        while True:
            v = (v << 1) | bit()
            if v > DECOMPRESS_MAX_BYTES:
                room(v)
            if not bit():
                return v

    def copy(offs: int | None, n: int) -> None:
        if offs is None:
            raise ValueError("aplib repeat-offset match before any match; the range is wrong")
        if not 0 < offs <= len(out):
            raise ValueError(f"aplib match offset {offs} points outside the {len(out)} "
                             f"bytes depacked so far; the range is wrong")
        room(n)
        for _ in range(n):
            out.append(out[-offs])

    out.append(byte())
    while True:
        if not bit():
            room(1)
            out.append(byte())
            lwm = False
        elif not bit():
            high = gamma()
            if not lwm and high == 2:
                copy(r0, gamma())
            else:
                offs = ((high - (2 if lwm else 3)) << 8) | byte()
                copy(offs, gamma() + (offs >= 32000) + (offs >= 1280) + 2 * (offs < 128))
                r0 = offs
            lwm = True
        elif not bit():
            b = byte()
            offs = b >> 1
            if not offs:
                return bytes(out)
            copy(offs, 2 + (b & 1))
            r0, lwm = offs, True
        else:
            offs = 0
            for _ in range(4):
                offs = (offs << 1) | bit()
            if offs:
                copy(offs, 1)
            else:
                room(1)
                out.append(0)
            lwm = False


def unbase64(data: bytes) -> bytes:
    """Strict base64 decode, whitespace tolerated.

    Strict because a lenient decode silently drops the bytes it cannot read, and
    a config recovered from a partial decode is worse than no config.
    """
    import base64
    import binascii

    stripped = b"".join(data.split())  # tolerate the line breaks strings output adds
    try:
        return base64.b64decode(stripped, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"range is not valid base64: {exc}") from exc


AES_BLOCK = 16
AES_KEY_SIZES = (16, 24, 32)
# Block modes need a block-aligned ciphertext; stream modes do not, and refusing
# an unaligned range for them would reject valid input.
AES_BLOCK_MODES = ("cbc", "ecb")
AES_STREAM_MODES = ("ctr", "cfb", "gcm")
AES_MODES = AES_BLOCK_MODES + AES_STREAM_MODES
# Every mode except ECB needs an iv/nonce/initial counter block.
AES_MODES_WITHOUT_IV = ("ecb",)


def aes_decrypt(buf: bytes, key: bytes, iv: bytes | None, mode: str,
                tag: bytes | None = None) -> bytes:
    """Decrypt one AES range. Padding is left in place, see the module docstring.

    ``cryptography`` is imported here rather than at module scope so a raw slice
    or an --xor decode still works on a VM that does not have it, the same reason
    resolve_offset imports pefile inside the function.

    GCM with no tag decrypts without authenticating: ``finalize()`` is skipped
    rather than fed a tag we do not have. The report marks the result
    unauthenticated - a tampered config is not the threat model here, but
    silently implying verification would be.
    """
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    if mode in AES_BLOCK_MODES and len(buf) % AES_BLOCK:
        raise ValueError(
            f"ciphertext is {len(buf)} bytes, not a multiple of the 16-byte AES block; "
            f"refusing to decrypt a misaligned range under {mode}, it decodes to "
            f"plausible garbage"
        )

    if mode == "ecb":
        block_mode = modes.ECB()
    elif mode == "cbc":
        block_mode = modes.CBC(iv)
    elif mode == "ctr":
        block_mode = modes.CTR(iv)
    elif mode == "cfb":
        block_mode = _cfb_mode()(iv)
    else:
        block_mode = modes.GCM(iv, tag) if tag else modes.GCM(iv)

    dec = Cipher(algorithms.AES(key), block_mode).decryptor()
    out = dec.update(buf)
    if mode != "gcm" or tag:
        out += dec.finalize()
    return out


def _cfb_mode():
    """CFB, from wherever this cryptography version keeps it.

    It moved to ``hazmat.decrepit`` and was announced for removal from
    ``hazmat.primitives`` in 49.0.0. The removal has not landed as of 50.0.0, so
    importing from primitives still works and still warns - but it is a time
    bomb, and a CFB decode failing after a routine VM dependency bump would look
    like a broken sample rather than a broken import.
    """
    try:
        from cryptography.hazmat.decrepit.ciphers.modes import CFB
    except ImportError:
        from cryptography.hazmat.primitives.ciphers.modes import CFB
    return CFB


def _resolve_aes(aes_key: str | None, aes_iv: str | None, aes_mode: str | None,
                 aes_tag: str | None = None):
    """Validate the AES parameters and return (key, iv, mode, tag) or None."""
    if aes_key is None:
        if aes_iv is not None or aes_mode is not None or aes_tag is not None:
            raise ValueError(
                "aes_key is required when an aes_iv, aes_mode or aes_tag is given"
            )
        return None

    mode = (aes_mode or "cbc").lower()
    if mode not in AES_MODES:
        raise ValueError(f"aes_mode must be one of {', '.join(AES_MODES)}, got {aes_mode!r}")

    key = parse_key(aes_key)
    if len(key) not in AES_KEY_SIZES:
        raise ValueError(
            f"an AES key must be 16, 24, or 32 bytes, got {len(key)}"
        )

    tag = parse_key(aes_tag) if aes_tag is not None else None
    if tag is not None and mode != "gcm":
        raise ValueError(f"an aes_tag is only meaningful for gcm, not {mode}")

    if mode in AES_MODES_WITHOUT_IV:
        if aes_iv is not None:
            # Ignoring it would let a wrong-mode decode look successful.
            raise ValueError("ECB takes no iv; drop the iv or name a mode that uses one")
        return key, None, mode, tag

    if aes_iv is None:
        raise ValueError(f"{mode} mode requires an iv/nonce (hex)")
    iv = parse_key(aes_iv)
    # GCM nonces are conventionally 12 bytes and any length is legal; every
    # other mode here takes exactly one block.
    if mode != "gcm" and len(iv) != AES_BLOCK:
        raise ValueError(f"an AES iv for {mode} must be 16 bytes, got {len(iv)}")
    return key, iv, mode, tag


def resolve_offset(path: str, va: int) -> tuple[int, str]:
    """Map an absolute virtual address to a raw file offset via the section table."""
    import pefile

    pe = pefile.PE(path, fast_load=True)
    image_base = pe.OPTIONAL_HEADER.ImageBase
    rva = va - image_base
    if rva < 0:
        raise ValueError(f"va {va:#x} is below the image base {image_base:#x}")

    sections = sorted(pe.sections, key=lambda s: s.VirtualAddress)
    for i, s in enumerate(sections):
        # Some linkers emit VirtualSize < SizeOfRawData; the larger bound is the
        # one that actually contains data. Cap it at the next section's VA so an
        # oversized SizeOfRawData cannot swallow the next section's addresses.
        span_end = s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData)
        if i + 1 < len(sections):
            span_end = min(span_end, sections[i + 1].VirtualAddress)
        if s.VirtualAddress <= rva < span_end:
            name = s.Name.rstrip(b"\x00").decode("utf-8", "replace")
            if s.SizeOfRawData == 0:
                raise ValueError(
                    f"va {va:#x} is in section {name}, which has no raw data on disk"
                )
            delta = rva - s.VirtualAddress
            if delta >= s.SizeOfRawData:
                raise ValueError(
                    f"va {va:#x} is in section {name}'s virtual-only tail "
                    f"(past its {s.SizeOfRawData:#x} bytes of raw data)"
                )
            return delta + s.PointerToRawData, name

    raise ValueError(f"va {va:#x} (rva {rva:#x}) falls in no section")


def read_slice(path: str, offset: int, length: int) -> bytes:
    if offset < 0 or length <= 0:
        raise ValueError(f"need offset >= 0 and len > 0, got offset={offset} len={length}")

    size = os.path.getsize(path)
    if offset + length > size:
        raise ValueError(
            f"range [{offset:#x}, {offset + length:#x}) runs past EOF ({size:#x}); "
            f"refusing a short read, a truncated blob decodes to plausible garbage"
        )

    with open(path, "rb") as fh:
        fh.seek(offset)
        buf = fh.read(length)
    if len(buf) != length:
        raise ValueError(f"short read at {offset:#x}: wanted {length}, got {len(buf)}")
    return buf


def _entropy(buf: bytes) -> float:
    if not buf:
        return 0.0
    counts = [0] * 256
    for b in buf:
        counts[b] += 1
    total = len(buf)
    result = 0.0
    for c in counts:
        if c:
            p = c / total
            result -= p * math.log2(p)
    return round(result, 4)


# The reversed pass needs a BIG-endian UTF-16 pattern, not a second LE one: when
# a buffer whose CHARACTERS were reversed is read backwards, character order is
# restored but every code unit's byte order flips. Case 002's C2 config was
# stored exactly this way, and a forward-only or LE-only scan does not see it.
_PATTERNS = (
    ("ascii", re.compile(rb"[\x20-\x7e]{4,}"), "ascii"),
    ("utf16le", re.compile(rb"(?:[\x20-\x7e]\x00){4,}"), "utf-16-le"),
    ("utf16be", re.compile(rb"(?:\x00[\x20-\x7e]){4,}"), "utf-16-be"),
)


def _runs(buf: bytes) -> dict[str, list[str]]:
    return {
        name: [m.group().decode(encoding, "replace") for m in pattern.finditer(buf)]
        for name, pattern, encoding in _PATTERNS
    }


def extract_strings(buf: bytes) -> dict[str, dict[str, list[str]]]:
    """Printable runs from the buffer and from its reverse.

    The reverse pass is not a transform sweep: no key is guessed, the same bytes
    are read backwards. It is here because storing a config with its characters
    reversed is a cheap and common way to defeat a forward string scan.
    """
    return {"forward": _runs(buf), "reversed": _runs(buf[::-1])}


def hexdump(buf: bytes, limit: int) -> str:
    lines = []
    view = buf[:limit]
    for off in range(0, len(view), 16):
        chunk = view[off:off + 16]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        text = "".join(chr(b) if 0x20 <= b <= 0x7E else "." for b in chunk)
        lines.append(f"{off:08x}  {hex_part:<47}  {text}")
    return "\n".join(lines)


def _load_custom_step():
    # Imported on demand so a VM helper dir without custom_step.py still serves every built-in step.
    global custom_step
    try:
        try:
            from . import custom_step as module
        except ImportError:
            import custom_step as module
    except ImportError as exc:
        raise ValueError(f"custom steps need custom_step.py beside decode_blob.py: {exc}") from exc
    custom_step = module
    return module


def _apply_step(buf: bytes, kind: str, value, iv: str | None, runner=None) -> bytes:
    if kind == "xor":
        return apply_key(buf, parse_key(value))
    if kind == "rc4":
        return rc4(parse_key(value), buf)
    if kind == "chacha20":
        return chacha20(parse_key(value["key"]), parse_key(value["nonce"]), value["counter"], buf,
                        diagonals=value.get("diagonals"))
    if kind == "add":
        return add_bytes(buf, _one_byte("add", value))
    if kind == "rol":
        return rotate(buf, value)
    if kind == "base64":
        return unbase64(buf)
    if kind == "inflate":
        return inflate_bytes(buf, value)
    if kind == "aplib":
        return aplib_depack(buf)
    if kind == "reverse":
        return buf[::-1]
    if kind == "aes":
        aes = _resolve_aes(value["key"], iv if iv is not None else value.get("iv"), value["mode"], value.get("tag"))
        return aes_decrypt(buf, *aes)
    if kind == "custom":
        if runner is None:
            raise ValueError("a custom step needs a custom step runner")
        return runner.run(value["source"], value["params"], buf)
    raise ValueError(f"unknown transform {kind!r}")


def apply_chain(buf: bytes, steps: list[dict], iv: str | None = None, runner=None) -> bytes:
    """Apply *steps* in order. *iv* overrides the aes step's iv (a per-range iv)."""
    for i, step in enumerate(steps):
        kind = "?"
        try:
            (kind, value), = step.items()
            buf = _apply_step(buf, kind, value, iv, runner)
        except Exception as exc:
            raise ValueError(f"step {i} ({kind}): {exc}") from exc
    return buf


def _echo(steps: list[dict], iv: str | None) -> list[dict]:
    out = []
    for s in steps:
        if "aes" in s and iv is not None:
            s = {"aes": {**s["aes"], "iv": iv}}
        elif "custom" in s:
            c = s["custom"]
            s = {"custom": {"name": c["name"], "source_sha256": _load_custom_step().source_sha256(c["source"]),
                            "params": c["params"]}}
        out.append(s)
    return out


def _report(buf: bytes, source: dict, head: int) -> dict:
    return {
        "source": source,
        "sha256": hashlib.sha256(buf).hexdigest(),
        "length": len(buf),
        "entropy": _entropy(buf),
        "starts_with_mz": buf[:2] == b"MZ",
        "hexdump": hexdump(buf, head),
        "strings": extract_strings(buf),
    }


def _decode_range(path: str, rng: dict, steps: list[dict], runner=None) -> tuple[bytes, dict]:
    va, offset, section = rng.get("va"), rng.get("offset"), None
    if va is not None:
        offset, section = resolve_offset(path, va)
    buf = apply_chain(read_slice(path, offset, rng["length"]), steps, rng.get("iv"), runner)
    source = {"va": va, "offset": offset, "section": section, "length": rng["length"],
              "transform": _echo(steps, rng.get("iv"))}
    if runner is not None:
        source["custom_job"] = runner.job_limits
    return buf, source


def _save(buf: bytes, path: str) -> None:
    if not buf:
        raise ValueError("refusing to save an empty decode")
    with open(path, "xb") as fh:
        fh.write(buf)


def analyze_spec(path: str, spec: dict, save: str | None = None) -> dict:
    steps = spec["steps"]
    if any(isinstance(s, dict) and list(s) == ["custom"] for s in steps):
        with _load_custom_step().CustomStepRunner() as runner:
            return _analyze_spec(path, spec, save, runner)
    return _analyze_spec(path, spec, save, None)


def _analyze_spec(path: str, spec: dict, save: str | None, runner) -> dict:
    steps, ranges, head = spec["steps"], spec["ranges"], spec["head"]
    if not spec.get("batch"):
        if len(ranges) != 1:
            raise ValueError("a non-batch spec carries exactly one range")
        buf, source = _decode_range(path, ranges[0], steps, runner)
        if save is not None:
            _save(buf, save)
        return _report(buf, source, head)
    if save is not None:
        raise ValueError("--save takes a single range, not a batch")
    results = []
    for rng in ranges:
        try:
            buf, source = _decode_range(path, rng, steps, runner)
            results.append(_report(buf, source, head))
        except Exception as exc:
            results.append({"source": {k: rng.get(k) for k in ("va", "offset", "length", "iv")},
                            "error": f"{type(exc).__name__}: {exc}"})
    return {"batch": True, "results": results}


def analyze(
    path: str,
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
) -> dict:
    if (va is None) == (offset is None):
        raise ValueError("exactly one of va or offset is required")

    named = {
        "xor": xor is not None,
        "rc4": rc4_key is not None,
        "chacha20": chacha20_key is not None,
        "add": add is not None,
        "rol": rol is not None,
        "base64": bool(base64),
        "inflate": inflate is not None,
        "aes": aes_key is not None,
    }
    chosen = [name for name, given in named.items() if given]
    if len(chosen) > 1:
        raise ValueError(
            f"one transform per call, got {', '.join(sorted(chosen))}: two stacked "
            f"transforms have no defined order. Compose them into one key where the "
            f"types allow it, or call twice."
        )

    aes = _resolve_aes(aes_key, aes_iv, aes_mode, aes_tag)
    cc = _resolve_chacha20(chacha20_key, chacha20_nonce, chacha20_counter)

    section = None
    if va is not None:
        offset, section = resolve_offset(path, va)

    key = parse_key(xor) if xor else b""
    buf = read_slice(path, offset, length)

    transform = None
    if aes is not None:
        buf = aes_decrypt(buf, *aes)
        transform = f"aes-{aes[2]}"
    elif rc4_key is not None:
        buf = rc4(parse_key(rc4_key), buf)
        transform = "rc4"
    elif cc is not None:
        buf = chacha20(*cc, buf)
        transform = "chacha20"
    elif add is not None:
        buf = add_bytes(buf, _one_byte("add", add))
        transform = "add"
    elif rol is not None:
        buf = rotate(buf, rol)
        transform = "rol"
    elif base64:
        buf = unbase64(buf)
        transform = "base64"
    elif inflate is not None:
        buf = inflate_bytes(buf, inflate)
        transform = f"inflate:{inflate}"
    elif xor is not None:
        buf = apply_key(buf, key)
        transform = "xor"

    return {
        "source": {
            "va": va,
            "offset": offset,
            "section": section,
            # The report template asks for the algorithm; naming it here means
            # the analyst copies it out of the artifact rather than remembering
            # which of several calls produced this one.
            "transform": transform,
            "xor": key.hex() or None,
            "rc4": parse_key(rc4_key).hex() if rc4_key else None,
            "chacha20": None if cc is None else {
                "key": cc[0].hex(), "nonce": cc[1].hex(), "counter": cc[2],
                "layout": CHACHA20_LAYOUTS[len(cc[1])][0],
            },
            "add": add,
            "rol": rol,
            "inflate": inflate,
            "aes": None if aes is None else {
                "mode": aes[2],
                "key": aes[0].hex(),
                "iv": aes[1].hex() if aes[1] else None,
                "tag": aes[3].hex() if aes[3] else None,
                # GCM with no tag decrypts but proves nothing about integrity.
                "authenticated": aes[2] != "gcm" or aes[3] is not None,
            },
        },
        "sha256": hashlib.sha256(buf).hexdigest(),
        "length": len(buf),
        "entropy": _entropy(buf),
        "starts_with_mz": buf[:2] == b"MZ",
        "hexdump": hexdump(buf, head),
        "strings": extract_strings(buf),
    }


def _one_byte(name: str, text: str) -> int:
    value = parse_key(text)
    if len(value) != 1:
        raise ValueError(f"--{name} takes exactly one hex byte, got {text!r}")
    return value[0]


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        allow_abbrev=False,
        description="Decode an embedded blob and report on it as text. "
        "Compose sequential transforms into one key first: ^0x88 then ^0x77 is --xor ff."
    )
    p.add_argument("path")
    where = p.add_mutually_exclusive_group(required=True)
    where.add_argument("--va", type=lambda s: int(s, 0),
                       help="absolute virtual address, as the decompiler shows it")
    where.add_argument("--offset", type=lambda s: int(s, 0), help="raw file offset")
    p.add_argument("--len", dest="length", type=lambda s: int(s, 0), required=True)
    p.add_argument("--xor", help="hex key, repeating; omit for a raw slice")
    p.add_argument("--rc4", dest="rc4_key", help="hex RC4 key")
    p.add_argument("--chacha20-key", dest="chacha20_key", help="hex ChaCha20 key (32 bytes)")
    p.add_argument("--chacha20-nonce", dest="chacha20_nonce",
                   help="hex nonce: 8 bytes for the original layout (64-bit counter), "
                        "12 for RFC 8439 (32-bit counter)")
    p.add_argument("--chacha20-counter", dest="chacha20_counter", type=lambda s: int(s, 0),
                   help="initial block counter, read off the decoder's setup; never defaulted")
    p.add_argument("--add", help="one hex byte added to every byte, mod 256; "
                                "a subtraction of 0x10 is --add f0")
    p.add_argument("--rol", type=lambda s: int(s, 0),
                   help="rotate every byte left 0-7 bits; a rotate right of 3 is 5")
    p.add_argument("--base64", action="store_true", help="strict base64 decode")
    p.add_argument("--inflate", help=f"decompress ({'|'.join(INFLATE_CONTAINERS)}); "
                                     f"the container is named, never sniffed")
    p.add_argument("--aes-key", dest="aes_key",
                   help="hex AES key (16, 24, or 32 bytes)")
    p.add_argument("--aes-iv", dest="aes_iv",
                   help="hex AES iv / nonce / initial counter block; every mode but ecb")
    p.add_argument("--aes-tag", dest="aes_tag",
                   help="hex GCM tag; without it a gcm decrypt is UNAUTHENTICATED")
    # Validated in _resolve_aes rather than by argparse choices=, so a bad mode
    # leaves as a JSON {"error": ...} like every other failure here instead of an
    # argparse exit(2) on stderr.
    p.add_argument("--aes-mode", dest="aes_mode",
                   help=f"AES mode ({'|'.join(AES_MODES)}); defaults to cbc, the "
                        f".NET Aes.Create() default. Block alignment is required "
                        f"for {'/'.join(AES_BLOCK_MODES)} only")
    p.add_argument("--head", type=lambda s: int(s, 0), default=256)
    return p


def _build_spec_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        allow_abbrev=False, description="Decode ranges through an ordered transform chain."
    )
    p.add_argument("path")
    p.add_argument("--spec", required=True, help="decode_spec_<hash>.json written by the host")
    p.add_argument("--save", help="write the single decoded range to this _incoming/<uuid>.tmp")
    return p


def main() -> int:
    if "--spec" in sys.argv[1:]:
        args = _build_spec_parser().parse_args()
        try:
            with open(args.spec, encoding="utf-8") as fh:
                spec = json.load(fh)
            print(json.dumps(analyze_spec(args.path, spec, save=args.save)))
        except Exception as exc:  # surface failures as data, don't crash the pipeline
            print(json.dumps({"error": f"{type(exc).__name__}: {exc}"}))
            return 1
        return 0
    args = _build_parser().parse_args()
    try:
        print(json.dumps(analyze(
            args.path, va=args.va, offset=args.offset,
            length=args.length, xor=args.xor, rc4_key=args.rc4_key,
            add=args.add, rol=args.rol, base64=args.base64,
            inflate=args.inflate, aes_key=args.aes_key,
            aes_iv=args.aes_iv, aes_mode=args.aes_mode, aes_tag=args.aes_tag,
            chacha20_key=args.chacha20_key, chacha20_nonce=args.chacha20_nonce,
            chacha20_counter=args.chacha20_counter,
            head=args.head,
        )))
    except Exception as exc:  # surface failures as data, don't crash the pipeline
        print(json.dumps({"error": f"{type(exc).__name__}: {exc}"}))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
