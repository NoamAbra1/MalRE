"""Regression tests for fixes from the high-effort code review."""

import importlib.util
from pathlib import Path
from unittest.mock import MagicMock

from core.runner.casedir import CaseManager, case_dirname
from core.runner.tools import peinfo
from core.runner.transport import LocalTransport, SSHTransport

SHORT_A = "a" * 12
SHORT_B = "b" * 12
SHA_B = SHORT_B + "0" * 52


# --- peinfo null-safety (defensive parser must not crash) ---------------- #

def test_peinfo_parse_tolerates_null_section_fields():
    import json

    payload = json.dumps(
        {
            "imports": [],
            "sections": [
                {"name": ".text", "raw_size": 0, "virtual_size": 100, "entropy": None},
                {"name": ".data", "raw_size": None, "virtual_size": None, "entropy": None},
            ],
            "is_dotnet": False,
        }
    )
    patch = peinfo.parse(payload)  # must not raise TypeError
    flagged = patch["indicators"]["anomalous_sections"]
    assert ".text" in [s["name"] for s in flagged]  # raw==0 and virt>0


# --- casedir numbering survives past 999 --------------------------------- #

def test_casedir_grows_past_999(tmp_path):
    (tmp_path / f"999-{SHORT_A}").mkdir()
    mgr = CaseManager(LocalTransport(), str(tmp_path))
    created = mgr.resolve_or_create(SHA_B)
    assert created.root.endswith(f"1000-{SHORT_B}")

    # A fresh manager must still recognize the 4-digit case (regex \d{3,}).
    again = CaseManager(LocalTransport(), str(tmp_path)).resolve_or_create(SHA_B)
    assert again.root == created.root
    assert case_dirname(1000, SHA_B) == f"1000-{SHORT_B}"


# --- SSHTransport reuses one SFTP channel -------------------------------- #

def test_ssh_transport_caches_one_sftp_channel():
    t = SSHTransport(host="h", user="u", key_path="k")
    fake_conn = MagicMock()
    t._conn = lambda: fake_conn  # avoid real network
    first = t._sftp()
    second = t._sftp()
    assert first is second
    fake_conn.open_sftp.assert_called_once()


# --- host hook now blocks interpreters / script hosts -------------------- #

_HOOK = (
    Path(__file__).resolve().parents[1]
    / "adapters" / "claude-code" / "hooks" / "block_dangerous.py"
)
_spec = importlib.util.spec_from_file_location("block_dangerous_fix", _HOOK)
hook = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(hook)


def test_hook_blocks_interpreters():
    for cmd in ["cmd /c calc", "rundll32 evil.dll,Main", "wscript x.vbs",
                "cscript y.js", "mshta z", "regsvr32 /s a.dll", "powershell whoami"]:
        assert hook.evaluate(cmd) is not None, cmd


def test_hook_still_allows_dev_commands():
    for cmd in ["git commit -m x", "uv run pytest -q", "python -m core.runner.mcp_server",
                "cat cmdline.txt", "grep cmd cases/x"]:
        assert hook.evaluate(cmd) is None, cmd
