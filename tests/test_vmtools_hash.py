import hashlib
import sys
import types

import pytest

from core.runner.vmtools.hash_helper import compute


def test_compute_matches_hashlib(tmp_path):
    p = tmp_path / "blob"
    data = b"hello malware analyzer" * 100
    p.write_bytes(data)

    out = compute(str(p))
    assert out["sha256"] == hashlib.sha256(data).hexdigest()
    assert out["md5"] == hashlib.md5(data).hexdigest()
    assert out["size"] == len(data)
    assert 0.0 <= out["entropy"] <= 8.0


def test_entropy_zero_for_uniform_bytes(tmp_path):
    p = tmp_path / "zeros"
    p.write_bytes(b"\x00" * 4096)
    assert compute(str(p))["entropy"] == 0.0


def test_entropy_high_for_random_bytes(tmp_path):
    p = tmp_path / "rand"
    # deterministic pseudo-random spread across all 256 byte values
    p.write_bytes(bytes(range(256)) * 16)
    assert compute(str(p))["entropy"] > 7.9


# ---------------------------------------------------------------------------
# ssdeep fuzzy hash: degrades gracefully whether or not a fuzzy-hash lib is
# importable. Injects fake modules into sys.modules rather than depending on
# ppdeep/ssdeep actually being installed in the test environment; setting a
# module to None makes `import <name>` raise ImportError, as if uninstalled.
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "ppdeep_mod, ssdeep_mod, expected",
    [
        pytest.param(
            types.SimpleNamespace(hash_from_file=lambda p: "ppdeep-hash"),
            None,
            "ppdeep-hash",
            id="prefers-ppdeep",
        ),
        pytest.param(
            None,
            types.SimpleNamespace(hash_from_file=lambda p: "ssdeep-hash"),
            "ssdeep-hash",
            id="falls-back-to-ssdeep",
        ),
    ],
)
def test_compute_includes_ssdeep_when_lib_available(tmp_path, monkeypatch, ppdeep_mod, ssdeep_mod, expected):
    p = tmp_path / "blob"
    p.write_bytes(b"hello malware analyzer" * 100)
    monkeypatch.setitem(sys.modules, "ppdeep", ppdeep_mod)
    monkeypatch.setitem(sys.modules, "ssdeep", ssdeep_mod)

    out = compute(str(p))
    assert out["ssdeep"] == expected
    assert out["sha256"] == hashlib.sha256(p.read_bytes()).hexdigest()


def test_compute_omits_ssdeep_when_no_lib_installed(tmp_path, monkeypatch):
    p = tmp_path / "blob"
    p.write_bytes(b"hello malware analyzer" * 100)
    monkeypatch.setitem(sys.modules, "ppdeep", None)
    monkeypatch.setitem(sys.modules, "ssdeep", None)

    out = compute(str(p))
    assert "ssdeep" not in out
    assert out["sha256"] == hashlib.sha256(p.read_bytes()).hexdigest()


def test_compute_does_not_raise_when_fuzzy_lib_errors(tmp_path, monkeypatch):
    p = tmp_path / "blob"
    p.write_bytes(b"hello malware analyzer" * 100)

    def boom(path):
        raise RuntimeError("native ssdeep library missing")

    monkeypatch.setitem(sys.modules, "ppdeep", types.SimpleNamespace(hash_from_file=boom))
    monkeypatch.setitem(sys.modules, "ssdeep", None)

    out = compute(str(p))
    assert "ssdeep" not in out
    assert out["sha256"] == hashlib.sha256(p.read_bytes()).hexdigest()
