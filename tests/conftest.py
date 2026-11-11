"""Shared test fixtures for tool-wrapper tests.

A wrapper's ``run()`` is orchestration over the transport. We test it with a
``FakeTransport`` that returns canned tool output keyed by argv[0]'s basename and
records everything written, so wrapper tests stay offline and deterministic.
"""

import re
import types

import pytest

HASH = "a" * 64
SAMPLE = f"C:/cases/001-{'a'*12}/sample/{HASH}.bin"


def make_cfg(tools=None, **paths):
    tool_defaults = {
        "strings": "strings.exe",
        "floss": "floss.exe",
        "diec": "diec.exe",
        "sigcheck": "sigcheck.exe",
        "capa": "capa.exe",
        "yara": "yara64.exe",
        "ghidra": "C:/ghidra/support/analyzeHeadless.bat",
        "ilspycmd": "ilspycmd",
        "upx": "upx.exe",
        "python": "python",
    }
    if tools:
        tool_defaults.update(tools)
    path_fields = {
        "vm_case_root": "C:/cases",
        "host_pull_dir": "./cases",
        "vm_helpers_dir": "C:/agent-helpers",
        "vm_yara_rules": "C:/agent-helpers/yara",
        "tools": tool_defaults,
    }
    path_fields.update(paths)
    path_ns = types.SimpleNamespace(**path_fields)
    return types.SimpleNamespace(
        backend=types.SimpleNamespace(kind="native"),
        paths=path_ns,
    )


class FakeTransport:
    """Returns stdout from ``responses`` keyed by a substring of the command,
    and records written files. ``responses`` maps a key -> stdout string."""

    def __init__(self, responses=None, listing=None, sizes=None, failures=None):
        self.responses = responses or {}
        self.written: dict[str, str] = {}
        self.ran: list[list[str]] = []
        # listing: path -> filenames the tool is pretended to have produced there.
        self.listing = listing or {}
        # sizes: path -> byte size, for wrappers that gate on sample size.
        self.sizes = sizes or {}
        # failures: command substring -> (returncode, stderr). Models a tool that
        # is missing or errors out, which responses (always rc 0) cannot express.
        self.failures = failures or {}

    def run(self, argv, *, timeout=None):
        from core.runner.transport import Result

        self.ran.append(argv)
        joined = " ".join(argv)
        for key, (rc, err) in self.failures.items():
            if key in joined:
                return Result(rc, self.responses.get(key, ""), err)
        for key, out in self.responses.items():
            if key in joined:
                return Result(0, out, "")
        return Result(0, "", "")

    def write_text(self, path, text):
        self.written[path] = text

    def read_text(self, path):
        return self.written.get(path, "")

    def makedirs(self, path):
        pass

    def listdir(self, path):
        return list(self.listing.get(path, []))

    def exists(self, path):
        return path in self.written or path in self.listing

    def size(self, path):
        return self.sizes.get(path, 0)


class FakeCase:
    def __init__(self):
        self.tool_logs = "C:/cases/001-aaaaaaaaaaaa/tool-logs"
        self.decompilation = "C:/cases/001-aaaaaaaaaaaa/decompilation"
        self.root = "C:/cases/001-aaaaaaaaaaaa"
        self.sha256 = HASH
        self.sample_path = SAMPLE


@pytest.fixture
def cfg():
    return make_cfg()


@pytest.fixture
def case():
    return FakeCase()


@pytest.fixture
def sample_path():
    return SAMPLE


@pytest.fixture
def transport_factory():
    return lambda responses=None, **kw: FakeTransport(responses, **kw)
