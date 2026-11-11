"""Numbered case-directory discipline (lives on the VM, next to the sample).

Layout per case::

    <vm_case_root>/<NNN>-<sha256[:12]>/
        sample/<sha256>.bin      # defanged, read-only (placed by the caller)
        tool-logs/               # raw tool output
        decompilation/           # ghidra / ilspycmd output, incl. xrefs.json
        CURRENT_STATE.json
        REPORT.md                # written by write_report, which is what sets COMPLETE

Every entry has a producer. `disassembly/`, `xrefs/` and an `INDEX.md` property
were carried here and never written to - Ghidra's xrefs land in
`decompilation/xrefs.json` - so a case directory advertised three artifacts that
never existed.

Reusing the same sample reuses its case directory unless ``new=True``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# Numbers are zero-padded to 3 digits but may grow past 999 (\d{3,}).
_CASE_RE = re.compile(r"^(\d{3,})-([0-9a-f]{12})$")
_SUBDIRS = ("sample", "tool-logs", "decompilation")


def case_dirname(number: int, sha256: str) -> str:
    return f"{number:03d}-{sha256[:12].lower()}"


@dataclass(frozen=True)
class CaseDir:
    root: str
    sha256: str

    @property
    def sample_dir(self) -> str:
        return f"{self.root}/sample"

    @property
    def tool_logs(self) -> str:
        return f"{self.root}/tool-logs"

    @property
    def decompilation(self) -> str:
        return f"{self.root}/decompilation"

    @property
    def state_json(self) -> str:
        return f"{self.root}/CURRENT_STATE.json"

    @property
    def report_md(self) -> str:
        return f"{self.root}/REPORT.md"

    @property
    def report_lint(self) -> str:
        return f"{self.root}/report_lint.json"

    @property
    def sample_path(self) -> str:
        return f"{self.sample_dir}/{self.sha256.lower()}.bin"


class CaseManager:
    def __init__(self, transport, vm_case_root: str):
        self._t = transport
        self._root = vm_case_root.rstrip("/\\")

    def _existing(self) -> dict[str, int]:
        """Map sha256[:12] -> case number, for already-created cases."""
        found: dict[str, int] = {}
        for name in self._t.listdir(self._root):
            m = _CASE_RE.match(name)
            if m:
                found[m.group(2)] = int(m.group(1))
        return found

    def resolve_or_create(self, sha256: str, *, new: bool = False) -> CaseDir:
        sha256 = sha256.lower()
        short = sha256[:12]
        existing = self._existing()

        if short in existing and not new:
            root = f"{self._root}/{case_dirname(existing[short], sha256)}"
            return CaseDir(root=root, sha256=sha256)

        next_n = (max(existing.values()) + 1) if existing else 1
        root = f"{self._root}/{case_dirname(next_n, sha256)}"
        for sub in _SUBDIRS:
            self._t.makedirs(f"{root}/{sub}")
        return CaseDir(root=root, sha256=sha256)
