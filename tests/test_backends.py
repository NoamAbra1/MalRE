import types

import pytest

from core.runner import backends


def _cfg(kind):
    return types.SimpleNamespace(backend=types.SimpleNamespace(kind=kind))


def test_native_returns_a_copy_unchanged():
    argv = ["strings.exe", "C:/cases/001-aaaa/sample/x.bin"]
    out = backends.apply_backend(_cfg("native"), argv)
    assert out == argv
    assert out is not argv  # defensive copy


def test_docker_backend_not_yet_implemented():
    with pytest.raises(NotImplementedError):
        backends.apply_backend(_cfg("docker"), ["capa.exe", "x"])


def test_detonate_backend_reserved():
    with pytest.raises(NotImplementedError):
        backends.apply_backend(_cfg("detonate"), ["capa.exe", "x"])


def test_unknown_backend_raises_value_error():
    with pytest.raises(ValueError):
        backends.apply_backend(_cfg("teleporter"), ["capa.exe", "x"])


def test_the_config_layer_refuses_a_detonate_backend():
    """DC6: `detonate` is deliberately absent from BackendConfig.kind.

    The audit called the branch below unreachable through the real loader and
    asked whether to add "detonate" to the Literal or drop the branch. Neither:
    being unable to EXPRESS an execute-the-sample backend in config is a
    guardrail in a static-only v1 (CLAUDE.md scope), not a wart - and the branch
    stays as the second of the three independent layers CLAUDE.md requires, for
    any caller that builds a config without pydantic. This test is what makes
    the unreachability a property rather than an accident.
    """
    from pydantic import ValidationError

    from core.runner.config import BackendConfig

    with pytest.raises(ValidationError):
        BackendConfig(kind="detonate")


def test_the_config_layer_accepts_the_two_implemented_or_planned_backends():
    from core.runner.config import BackendConfig

    assert BackendConfig(kind="native").kind == "native"
    # docker is planned and expressible; apply_backend raises NotImplementedError
    # for it, which is the pattern detonate deliberately does NOT follow.
    assert BackendConfig(kind="docker").kind == "docker"


def test_detonate_never_returns_an_argv():
    # The backstop, reached only by a caller that bypassed config validation.
    # It must raise rather than fall through to `return list(argv)`.
    with pytest.raises(NotImplementedError, match="dynamic"):
        backends.apply_backend(_cfg("detonate"), ["capa.exe", "x"])
