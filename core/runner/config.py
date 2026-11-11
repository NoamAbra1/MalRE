"""Load and validate ``config/runner.toml`` into a typed object.

Unknown keys are rejected (``extra='forbid'``) so a typo can't silently disable
a guardrail or point a tool at the wrong place.
"""

from __future__ import annotations

import tomllib
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field, model_validator


class _Model(BaseModel):
    model_config = {"extra": "forbid"}


class TransportConfig(_Model):
    kind: Literal["ssh", "local"]
    host: str | None = None
    user: str | None = None
    key_path: str | None = None
    port: int = 22

    @model_validator(mode="after")
    def _ssh_requires_target(self) -> "TransportConfig":
        if self.kind == "ssh":
            missing = [f for f in ("host", "user", "key_path") if not getattr(self, f)]
            if missing:
                raise ValueError(f"ssh transport requires: {', '.join(missing)}")
        return self


class BackendConfig(_Model):
    kind: Literal["native", "docker"] = "native"


class PathsConfig(_Model):
    vm_case_root: str
    host_pull_dir: str
    # Directory on the VM holding our deployed python helper scripts (hashing,
    # PE parsing). See core/runner/vmtools/ and docs/SETUP-VM.md.
    vm_helpers_dir: str = "C:/agent-helpers"
    # Directory on the VM holding the deployed YARA rules (from core/yara/).
    vm_yara_rules: str = "C:/agent-helpers/yara"
    tools: dict[str, str] = Field(default_factory=dict)


class RunnerConfig(_Model):
    transport: TransportConfig
    backend: BackendConfig = Field(default_factory=BackendConfig)
    paths: PathsConfig


def load_config(path: str | Path) -> RunnerConfig:
    with open(path, "rb") as fh:
        data = tomllib.load(fh)
    return RunnerConfig(**data)
