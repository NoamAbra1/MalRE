import pytest
from pydantic import ValidationError

from core.runner.config import load_config

SSH_TOML = """
[transport]
kind = "ssh"
host = "192.168.56.10"
user = "analyst"
key_path = "~/.ssh/vm_analyst"
port = 2222

[backend]
kind = "native"

[paths]
vm_case_root = "C:/cases"
host_pull_dir = "./cases"
[paths.tools]
diec = "C:/tools/diec.exe"
"""


def _write(tmp_path, text):
    p = tmp_path / "runner.toml"
    p.write_text(text, encoding="utf-8")
    return p


def test_loads_valid_ssh_config(tmp_path):
    cfg = load_config(_write(tmp_path, SSH_TOML))
    assert cfg.transport.kind == "ssh"
    assert cfg.transport.host == "192.168.56.10"
    assert cfg.transport.port == 2222
    assert cfg.backend.kind == "native"
    assert cfg.paths.vm_case_root == "C:/cases"
    assert cfg.paths.tools["diec"] == "C:/tools/diec.exe"


def test_local_transport_needs_no_target(tmp_path):
    cfg = load_config(
        _write(
            tmp_path,
            '[transport]\nkind = "local"\n'
            '[paths]\nvm_case_root = "/cases"\nhost_pull_dir = "./cases"\n',
        )
    )
    assert cfg.transport.kind == "local"
    assert cfg.backend.kind == "native"  # defaulted


def test_ssh_without_host_is_rejected(tmp_path):
    bad = '[transport]\nkind = "ssh"\nuser = "a"\nkey_path = "k"\n' \
          '[paths]\nvm_case_root = "/c"\nhost_pull_dir = "./c"\n'
    with pytest.raises(ValidationError):
        load_config(_write(tmp_path, bad))


def test_unknown_transport_kind_is_rejected(tmp_path):
    bad = '[transport]\nkind = "carrier-pigeon"\n' \
          '[paths]\nvm_case_root = "/c"\nhost_pull_dir = "./c"\n'
    with pytest.raises(ValidationError):
        load_config(_write(tmp_path, bad))


def test_unknown_key_is_rejected(tmp_path):
    bad = '[transport]\nkind = "local"\nsurprise = true\n' \
          '[paths]\nvm_case_root = "/c"\nhost_pull_dir = "./c"\n'
    with pytest.raises(ValidationError):
        load_config(_write(tmp_path, bad))
