"""The custom decode step: decoder source the analysis agent writes during a run.

Text inside a sample can steer the agent that writes this source, so the source
is hostile until checked. check_source is a static gate of positive allowlists
(imports, attributes, builtins); anything not listed is refused. It runs on the
host and again on the VM.

Deployed standalone to the VM next to decode_blob.py and imported on the host:
stdlib only at module level, nothing from core.*, and nothing that touches a
Windows API at import time.

Run as a script (python -I custom_step.py), it is the child the VM runner
spawns: framed requests on stdin, framed responses on stdout, until EOF.
"""

from __future__ import annotations

import ast
import builtins
import concurrent.futures
import contextlib
import ctypes
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import time
from typing import BinaryIO, Callable

MAX_SOURCE_BYTES = 20 * 1024
NAME_RE = re.compile(r"\A[a-z0-9_]{1,48}\Z")
MAX_HEADER_BYTES = 1024 * 1024
MAX_PAYLOAD_BYTES = 64 * 1024 * 1024
MAX_ERROR_CHARS = 2000
CALL_BUDGET_S = 60.0
MAX_OUTPUT_BYTES = 64 * 1024 * 1024
JOB_MEMORY_BYTES = 1 << 30
# PEP 263: compile() honours a coding cookie in bytes but not in str.
_CODING_COOKIE_RE = re.compile(r"\A[ \t\f]*#.*?coding[:=]")
# Decoders get the real struct and hashlib modules and may assign their allowed
# attributes, so the framing and cache key must not look them up at call time.
_LENGTH = struct.Struct(">I")
_sha256 = hashlib.sha256

# operator is excluded: attrgetter/methodcaller reach any attribute by string.
ALLOWED_IMPORTS = frozenset({
    "struct", "hashlib", "hmac", "zlib", "base64", "binascii", "math", "itertools", "functools",
})

# One flat list for every object, so each name must be harmless on any object a
# decoder can reach. A frame or generator walk, a dunder or a format-string
# trick is refused because its attribute is absent, not because it is listed.
ALLOWED_ATTRIBUTES = frozenset({
    "unpack", "pack", "unpack_from", "pack_into", "calcsize", "iter_unpack",
    "md5", "sha1", "sha256", "new",
    "decompress", "decompressobj", "crc32",
    "b64decode", "b64encode",
    "cycle", "islice",
    "reduce",
    "fromhex", "hex", "join", "find", "startswith", "append", "extend",
    "to_bytes", "from_bytes", "bit_length",
    "digest", "hexdigest", "update", "flush",
})

SAFE_BUILTINS = frozenset({
    "len", "range", "bytes", "bytearray", "int", "min", "max", "sum", "zip", "enumerate",
    "list", "dict", "tuple", "set", "abs", "pow", "divmod", "reversed", "sorted", "all", "any",
    "isinstance", "memoryview", "map", "filter", "ord", "chr", "hex", "str", "bool", "iter",
    "next", "round", "slice",
    "Exception", "ValueError", "KeyError", "IndexError", "TypeError",
})

_BUILTIN_NAMES = frozenset(vars(builtins))
_IDENTIFIER_FIELDS = ("id", "name", "arg", "asname", "rest")


def source_sha256(source: str) -> str:
    return _sha256(source.encode("utf-8")).hexdigest()


def check_source(source: str) -> None:
    """Refuse *source* with a ValueError naming the construct and its line."""
    if not isinstance(source, str):
        raise ValueError(f"custom step source must be text, got {type(source).__name__}")
    size = len(source.encode("utf-8"))
    if size > MAX_SOURCE_BYTES:
        raise ValueError(f"custom step source is {size} bytes, over the "
                         f"{MAX_SOURCE_BYTES}-byte limit")
    for lineno, line in enumerate(re.split(r"\r\n|\r|\n", source, maxsplit=2)[:2], 1):
        if _CODING_COOKIE_RE.match(line):
            raise ValueError(f"line {lineno}: a coding declaration is not allowed")
    try:
        tree = ast.parse(source)
        _check_structure(tree)
        _SourceChecker().visit(tree)
    except SyntaxError as exc:
        raise ValueError(f"line {exc.lineno}: syntax error: {exc.msg}") from None
    except RecursionError:
        raise ValueError("source nests too deeply to check") from None


def _refuse(node: ast.AST, what: str) -> None:
    raise ValueError(f"line {getattr(node, 'lineno', '?')}: {what}")


def _check_structure(tree: ast.Module) -> None:
    for node in tree.body:
        if not isinstance(node, (ast.Import, ast.ImportFrom, ast.FunctionDef)):
            _refuse(node, f"{type(node).__name__} at the top level; only imports and "
                          f"'def decode(data, params)' may sit there")
    defs = [node for node in tree.body if isinstance(node, ast.FunctionDef)]
    if len(defs) != 1 or defs[0].name != "decode":
        raise ValueError("the source must define exactly one top-level function, "
                         "'def decode(data, params)'")
    args = defs[0].args
    if (len(args.posonlyargs) + len(args.args) != 2 or args.defaults or args.vararg
            or args.kwonlyargs or args.kwarg):
        _refuse(defs[0], "decode must take exactly two positional parameters (data, params)")


class _SourceChecker(ast.NodeVisitor):
    def visit(self, node: ast.AST) -> None:
        for field in _IDENTIFIER_FIELDS:
            value = getattr(node, field, None)
            if isinstance(value, str) and value.startswith("_"):
                _refuse(node, f"identifier {value!r} starts with '_'")
        super().visit(node)

    def visit_Name(self, node: ast.Name) -> None:
        if node.id in _BUILTIN_NAMES and node.id not in SAFE_BUILTINS:
            _refuse(node, f"builtin {node.id!r} is not allowed")

    def visit_Constant(self, node: ast.Constant) -> None:
        if isinstance(node.value, str) and node.value.startswith("_"):
            _refuse(node, f"string constant {node.value!r} starts with '_'")

    def visit_Attribute(self, node: ast.Attribute) -> None:
        # Allowed names live on real modules shared by every decoder in the child.
        if not isinstance(node.ctx, ast.Load):
            _refuse(node, f"attribute assignment or deletion of {node.attr!r} is not allowed")
        if node.attr not in ALLOWED_ATTRIBUTES:
            _refuse(node, f"attribute {node.attr!r} is not on the allowlist")
        self.generic_visit(node)

    # A class pattern reads its keyword names off the subject like attributes.
    def visit_MatchClass(self, node: ast.MatchClass) -> None:
        for attr in node.kwd_attrs:
            if attr not in ALLOWED_ATTRIBUTES:
                _refuse(node, f"attribute {attr!r} is not on the allowlist")
        self.generic_visit(node)

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            if alias.name not in ALLOWED_IMPORTS:
                _refuse(node, f"import of {alias.name!r} is not allowed")
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.level:
            _refuse(node, "relative imports are not allowed")
        if node.module not in ALLOWED_IMPORTS:
            _refuse(node, f"import from {node.module!r} is not allowed")
        for alias in node.names:
            if alias.name not in ALLOWED_ATTRIBUTES:
                _refuse(node, f"'from {node.module} import {alias.name}': "
                              f"{alias.name!r} is not on the attribute allowlist")
        self.generic_visit(node)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        _refuse(node, "a class definition is not allowed")

    def visit_Global(self, node: ast.Global) -> None:
        _refuse(node, "'global' is not allowed")

    def visit_Nonlocal(self, node: ast.Nonlocal) -> None:
        _refuse(node, "'nonlocal' is not allowed")


def _restricted_import(name, globals=None, locals=None, fromlist=(), level=0):
    if level != 0 or name not in ALLOWED_IMPORTS:
        raise ImportError(f"import of {name!r} is not allowed")
    # fromlist is ignored on purpose: none of ALLOWED_IMPORTS is a package, so
    # honouring it could only import submodules nobody listed.
    return builtins.__import__(name)


def compile_decoder(source: str) -> Callable[[bytes, dict], bytes]:
    """Check *source*, then return its decode wrapped to always yield bytes."""
    check_source(source)
    curated = {name: getattr(builtins, name) for name in SAFE_BUILTINS}
    curated["__import__"] = _restricted_import
    namespace = {"__builtins__": curated}
    try:
        code = compile(source, "<custom step>", "exec", dont_inherit=True)
    except (RecursionError, MemoryError) as exc:
        raise ValueError(f"source is too deeply nested to compile: "
                         f"{type(exc).__name__}") from None
    exec(code, namespace)
    decode = namespace["decode"]

    def run(data: bytes, params: dict) -> bytes:
        result = decode(data, params)
        if not isinstance(result, (bytes, bytearray, memoryview)):
            raise ValueError(f"decode returned {type(result).__name__}, not bytes")
        out = bytes(result)
        if len(out) > MAX_PAYLOAD_BYTES:
            raise ValueError(f"decode returned {len(out)} bytes, over the "
                             f"{MAX_PAYLOAD_BYTES}-byte cap")
        return out

    run.__wrapped__ = decode
    return run


def write_frame(stream: BinaryIO, header: dict, payload: bytes) -> None:
    """Write a 4-byte big-endian header length, the JSON header, then the payload."""
    raw = json.dumps({**header, "length": len(payload)}).encode("utf-8")
    stream.write(_LENGTH.pack(len(raw)) + raw)
    stream.write(payload)
    stream.flush()


def _read_exact(stream: BinaryIO, n: int, what: str) -> bytes:
    buf = stream.read(n)
    if len(buf) != n:
        raise ValueError(f"truncated frame: {what} is {len(buf)} of {n} bytes")
    return buf


def read_frame(stream: BinaryIO) -> tuple[dict, bytes]:
    """Read one frame; EOFError only at a clean end between frames."""
    header, length = _read_header(stream)
    return header, _read_exact(stream, length, "payload")


def _read_header(stream: BinaryIO) -> tuple[dict, int]:
    prefix = stream.read(4)
    if not prefix:
        raise EOFError("no more frames")
    if len(prefix) != 4:
        raise ValueError(f"truncated frame: length prefix is {len(prefix)} of 4 bytes")
    (size,) = _LENGTH.unpack(prefix)
    if size > MAX_HEADER_BYTES:
        raise ValueError(f"frame header is {size} bytes, over the {MAX_HEADER_BYTES}-byte cap")
    try:
        header = json.loads(_read_exact(stream, size, "header"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"frame header is not JSON: {exc}") from None
    except RecursionError:
        raise ValueError("frame header JSON nests too deeply") from None
    if not isinstance(header, dict):
        raise ValueError("frame header is not a JSON object")
    length = header.pop("length", None)
    if type(length) is not int or not 0 <= length <= MAX_PAYLOAD_BYTES:
        raise ValueError(f"frame length {length!r} is not an int in 0..{MAX_PAYLOAD_BYTES}")
    return header, length


def _error_text(exc: BaseException) -> str:
    # str() renders decoder-built objects and can itself raise (deep nesting).
    # A lone surrogate in the text would break the MCP response's UTF-8 encoding.
    try:
        text = f"{type(exc).__name__}: {exc}"
        return text.encode("utf-8", "backslashreplace").decode("utf-8")[:MAX_ERROR_CHARS]
    except Exception:
        return type(exc).__name__


def child_main(stdin: BinaryIO, stdout: BinaryIO) -> int:
    """Serve framed decode requests until EOF; a decoder's failure is a response."""
    decoders: dict[str, Callable[[bytes, dict], bytes]] = {}
    while True:
        try:
            header, data = read_frame(stdin)
        except EOFError:
            return 0
        except ValueError as exc:
            write_frame(stdout, {"ok": False, "error": _error_text(exc)}, b"")
            return 1
        try:
            source = header.get("source")
            key = source_sha256(source) if isinstance(source, str) else None
            if key not in decoders:
                decoders[key] = compile_decoder(source)
            out = decoders[key](data, header.get("params"))
        except Exception as exc:
            write_frame(stdout, {"ok": False, "error": _error_text(exc)}, b"")
            continue
        write_frame(stdout, {"ok": True}, out)


class CustomStepError(Exception):
    """A custom step was refused or failed; the message says why."""


class _BasicLimitInformation(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_int64),
        ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", ctypes.c_uint32),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", ctypes.c_uint32),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", ctypes.c_uint32),
        ("SchedulingClass", ctypes.c_uint32),
    ]


class _IoCounters(ctypes.Structure):
    _fields_ = [(name, ctypes.c_uint64) for name in (
        "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
        "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]


class _ExtendedLimitInformation(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _BasicLimitInformation),
        ("IoInfo", _IoCounters),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


_JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9
_JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 0x8
_JOB_OBJECT_LIMIT_PROCESS_MEMORY = 0x100
_JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000
# Never BREAKAWAY_OK (0x800) or SILENT_BREAKAWAY_OK (0x1000): a child must not leave the job.
_JOB_LIMIT_FLAGS = (_JOB_OBJECT_LIMIT_ACTIVE_PROCESS | _JOB_OBJECT_LIMIT_PROCESS_MEMORY
                    | _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE)


class WindowsJob:
    """A job object: one active process, capped memory, no breakaway, killed on close."""

    def __init__(self, memory_bytes: int):
        self._handle = None
        self._memory_bytes = memory_bytes
        self._kernel32 = ctypes.windll.kernel32
        self._kernel32.CreateJobObjectW.restype = ctypes.c_void_p
        self._handle = self._check("CreateJobObjectW", self._kernel32.CreateJobObjectW(None, None))
        info = _ExtendedLimitInformation()
        info.BasicLimitInformation.LimitFlags = _JOB_LIMIT_FLAGS
        info.BasicLimitInformation.ActiveProcessLimit = 1
        info.ProcessMemoryLimit = memory_bytes
        try:
            self._check("SetInformationJobObject", self._kernel32.SetInformationJobObject(
                ctypes.c_void_p(self._handle), _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                ctypes.byref(info), ctypes.sizeof(info)))
        except CustomStepError:
            self.close()
            raise

    def _check(self, call: str, result):
        if not result:
            raise CustomStepError(f"{call} failed with error {self._kernel32.GetLastError()}")
        return result

    def assign(self, process_handle: int) -> dict:
        """Assign the process, then return the limits as the job reports them."""
        self._check("AssignProcessToJobObject", self._kernel32.AssignProcessToJobObject(
            ctypes.c_void_p(self._handle), ctypes.c_void_p(process_handle)))
        in_job = ctypes.c_int(0)
        self._check("IsProcessInJob", self._kernel32.IsProcessInJob(
            ctypes.c_void_p(process_handle), ctypes.c_void_p(self._handle), ctypes.byref(in_job)))
        if not in_job.value:
            raise CustomStepError("IsProcessInJob: the decoder child is not in the job")
        info = _ExtendedLimitInformation()
        self._check("QueryInformationJobObject", self._kernel32.QueryInformationJobObject(
            ctypes.c_void_p(self._handle), _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
            ctypes.byref(info), ctypes.sizeof(info), None))
        basic = info.BasicLimitInformation
        read = (basic.LimitFlags, basic.ActiveProcessLimit, info.ProcessMemoryLimit)
        if read != (_JOB_LIMIT_FLAGS, 1, self._memory_bytes):
            raise CustomStepError(
                f"the job's limits read back as flags {read[0]:#x}, {read[1]} active "
                f"process(es), {read[2]} memory bytes; set were flags {_JOB_LIMIT_FLAGS:#x}, "
                f"1, {self._memory_bytes}")
        return {"active_processes": basic.ActiveProcessLimit,
                "memory_bytes": info.ProcessMemoryLimit,
                "kill_on_close": bool(basic.LimitFlags & _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE)}

    def close(self) -> None:
        handle, self._handle = self._handle, None
        if handle:
            self._kernel32.CloseHandle(ctypes.c_void_p(handle))


def child_argv(python: str) -> list[str]:
    return [python, "-I", os.path.abspath(__file__)]


def _default_job_factory() -> WindowsJob:
    if sys.platform != "win32":
        raise CustomStepError(f"custom steps run only inside a Windows job object; "
                              f"refusing on {sys.platform}")
    return WindowsJob(JOB_MEMORY_BYTES)


class CustomStepRunner:
    """One job-locked child serves every custom step of one call, within one time budget.

    After the budget expires or the child fails, the runner refuses every later run:
    one call gets one child and one budget.
    """

    def __init__(self, *, python: str = sys.executable, budget_s: float = CALL_BUDGET_S,
                 max_output: int = MAX_OUTPUT_BYTES,
                 job_factory: Callable[[], WindowsJob] | None = None):
        self._python = python
        self._budget_s = budget_s
        self._max_output = max_output
        self._job_factory = job_factory or _default_job_factory
        self._job = None
        self._proc = None
        self._pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
        self._deadline = None
        self._dead = None
        self._job_limits = None

    @property
    def job_limits(self) -> dict | None:
        """The limits the job read back when the child was assigned; None before that."""
        return self._job_limits

    def __enter__(self) -> CustomStepRunner:
        try:
            self._job = self._job_factory()
        except CustomStepError:
            raise
        except Exception as exc:
            raise CustomStepError(f"could not create the job object: {exc}") from exc
        return self

    def __exit__(self, *exc_info) -> None:
        self._stop("the runner closed")

    def run(self, source: str, params: dict, data: bytes) -> bytes:
        if self._dead is not None:
            raise CustomStepError(f"the custom step runner is unusable: {self._dead}")
        if self._job is None:
            raise CustomStepError("CustomStepRunner.run needs an entered runner ('with')")
        if len(data) > MAX_PAYLOAD_BYTES:
            raise CustomStepError(f"input range is {len(data)} bytes, over the "
                                  f"{MAX_PAYLOAD_BYTES}-byte cap")
        if self._deadline is None:
            self._deadline = time.monotonic() + self._budget_s
        if self._proc is None:
            self._start()
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            raise self._abort(self._budget_text())
        future = self._pool.submit(self._exchange, {"source": source, "params": params}, data)
        try:
            header, out = future.result(timeout=remaining)
        except concurrent.futures.TimeoutError:
            raise self._abort(self._budget_text()) from None
        except CustomStepError as exc:
            raise self._abort(str(exc)) from None
        except (OSError, EOFError) as exc:
            raise self._abort(f"the decoder child exited ({type(exc).__name__}: {exc})") from None
        except ValueError as exc:
            raise self._abort(f"the decoder child sent a malformed frame: {exc}") from None
        if header.get("ok") is not True:
            raise CustomStepError(str(header.get("error")))
        return out

    def _budget_text(self) -> str:
        return f"the {self._budget_s:g} s call budget for custom steps expired"

    def _start(self) -> None:
        try:
            self._proc = subprocess.Popen(child_argv(self._python),
                                          stdin=subprocess.PIPE, stdout=subprocess.PIPE)
            # The child blocks on stdin, so it runs no decoder before this assignment.
            handle = getattr(self._proc, "_handle", None)
            if handle is None:
                if sys.platform == "win32":
                    raise CustomStepError("Popen has no _handle to assign to the job")
                handle = self._proc.pid  # POSIX unit tests only, with a fake job
            self._job_limits = self._job.assign(handle)
        except Exception as exc:
            raise self._abort(f"could not start the decoder child inside the job: {exc}") from None

    def _exchange(self, request: dict, data: bytes) -> tuple[dict, bytes]:
        write_frame(self._proc.stdin, request, data)
        header, length = _read_header(self._proc.stdout)
        if length > self._max_output:
            raise CustomStepError(f"decoder output is {length} bytes, over the "
                                  f"{self._max_output}-byte cap")
        return header, _read_exact(self._proc.stdout, length, "payload")

    def _abort(self, reason: str) -> CustomStepError:
        self._stop(reason)
        return CustomStepError(reason)

    def _stop(self, reason: str) -> None:
        if self._dead is None:
            self._dead = reason
        job, self._job = self._job, None
        proc, self._proc = self._proc, None
        try:
            if job is not None:
                job.close()
        finally:
            if proc is not None:
                proc.kill()
                proc.wait()
                # The worker unblocks once the dead child's pipes break or reach EOF.
                self._pool.shutdown(wait=True)
                for stream in (proc.stdin, proc.stdout):
                    with contextlib.suppress(OSError):
                        stream.close()


if __name__ == "__main__":
    sys.exit(child_main(sys.stdin.buffer, sys.stdout.buffer))
