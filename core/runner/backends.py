"""Backend wrapping: how a validated logical command is finally invoked.

The argv passed in is the *logical* analysis command (already validated by
``validate.assert_safe_command``). ``apply_backend`` wraps it for the configured
execution backend. Wrapping must happen AFTER validation: e.g. the docker form
makes ``argv[0]`` become ``docker``, which is intentionally not an allowed
analysis binary — so validating the wrapped form would (correctly) fail.
"""

from __future__ import annotations


def apply_backend(cfg, argv: list[str]) -> list[str]:
    kind = cfg.backend.kind
    if kind == "native":
        return list(argv)
    if kind == "docker":
        raise NotImplementedError(
            "docker backend is planned (Phase 6): wrap as "
            "`docker run --network=none -v <case>:/case:ro <image> <tool>`."
        )
    # Deliberately unreachable through the real loader: "detonate" is absent
    # from BackendConfig.kind, so pydantic refuses a config that names it. That
    # is the guardrail - v1 is static-only (CLAUDE.md scope), and being unable
    # to EXPRESS an execute-the-sample backend is stronger than catching it
    # here. This branch is the second independent layer, for any caller that
    # builds a config without pydantic; CLAUDE.md's rule is never to weaken one
    # layer because another covers it. tests/test_backends.py asserts both.
    if kind == "detonate":
        raise NotImplementedError(
            "detonate backend is reserved for the future dynamic-analysis phase."
        )
    raise ValueError(f"unknown backend kind: {kind!r}")
