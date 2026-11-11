"""Execution + file transport between the host and the analysis VM.

Two backends implement the same surface:

  * ``LocalTransport`` — runs commands on this machine (dev / running tests on
    benign fixtures). Uses ``subprocess`` with ``shell=False`` so argv tokens are
    never re-parsed by a shell.
  * ``SSHTransport`` — runs commands on the VM and moves files over SFTP (no
    remote shell for file ops). Command execution quotes every argument.

``pull_artifacts`` enforces the **host-clean invariant**: only text artifacts
(see ``TEXT_ARTIFACT_EXT``) are ever copied VM->host. Anything else — a sample, a
memory dump, an archive — is skipped, never written to the host.
"""

from __future__ import annotations

import os
import posixpath
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

# Only these extensions may cross VM -> host, and only ones a tool produces.
# `.il` was carried here with no producer: `ilspycmd <assembly>` writes C# to
# stdout and is never passed -il. Re-adding it is a decision, not a formality -
# the workflow that emits .il is a manual `ilspycmd -o`, which tools/dotnet.py
# documents as also dropping a crypter's encrypted payload to disk.
TEXT_ARTIFACT_EXT = frozenset(
    {".txt", ".json", ".md", ".csv", ".c", ".yar", ".log"}
)

# The whitelist asks what a file is called, never how big it is: case 007 put a
# 581 MB .il and case 011 a 40 MB capa_raw.json on the host. Past this, the
# file's place is taken by a stub naming its size, so nothing goes missing
# silently and the producer is what gets fixed.
MAX_ARTIFACT_BYTES = 32 * 1024 * 1024


def oversize_stub(rel: str, size: int, cap: int) -> str:
    return (
        f"[pull_artifacts] {rel} is {size} bytes, over the {cap}-byte cap, and was "
        f"not pulled. Read it on the VM, or fix the tool that wrote it.\n"
    )


# Directories never walked when pulling VM -> host. A Ghidra project holds the
# sample's bytes inside its program database, and _incoming/ stages decoded
# payloads before they are adopted as child samples; a text extension inside
# either is not an artifact.
EXCLUDED_PULL_DIRS = frozenset({"ghidra_proj", "_incoming"})


def is_text_artifact(name: str) -> bool:
    """True only if *name* has a whitelisted text extension (case-insensitive)."""
    return os.path.splitext(name)[1].lower() in TEXT_ARTIFACT_EXT


def contained_dst(host_dir: str, rel: str) -> str | None:
    """Destination path for *rel* under *host_dir*, or None if it escapes.

    The relative path comes from the VM, so it is data rather than a label: a
    directory entry named ``..`` is enough to walk a write out of the case
    directory. realpath also collapses a symlink planted inside host_dir.
    """
    root = os.path.realpath(host_dir)
    dst = os.path.realpath(os.path.join(root, rel))
    if dst != root and not dst.startswith(root + os.sep):
        return None
    return dst


# Directories whose contents are sample bytes or staging, never an artifact to read.
UNREADABLE_DIRS = EXCLUDED_PULL_DIRS | {"sample"}
# 8.3 short names (GHIDRA~1) reach an excluded dir on Windows; a bare "~CFoo" destructor file is fine.
_SHORT_NAME = re.compile(r"~\d")


def case_relpath(path) -> str:
    """*path* as a normalized case-relative artifact path, or raise ValueError."""
    if not isinstance(path, str) or not path.strip():
        raise ValueError(f"path must be a case-relative artifact path, got {path!r}")
    p = path.strip().replace("\\", "/")
    if p.startswith("/") or re.match(r"[A-Za-z]:", p):
        raise ValueError(f"{path!r} is absolute; give a path relative to the case root")
    norm = posixpath.normpath(p)
    if norm in (".", "..") or norm.startswith("../"):
        raise ValueError(f"{path!r} leaves the case directory")
    if ":" in norm:
        raise ValueError(f"{path!r} names an alternate data stream")
    segments = norm.split("/")
    if any(s.endswith((".", " ")) or _SHORT_NAME.search(s) for s in segments):
        raise ValueError(f"{path!r} has a segment that is a Windows path alias")
    if any(s.casefold() in UNREADABLE_DIRS for s in segments):
        raise ValueError(f"{path!r} is under a directory that holds sample bytes or staging "
                         "and is never read")
    if not is_text_artifact(norm):
        raise ValueError(
            f"{path!r} is not a text artifact ({', '.join(sorted(TEXT_ARTIFACT_EXT))})"
        )
    return norm


def decode_output(data: bytes) -> str:
    """Decode tool stdout/stderr to text.

    Windows console tools (Sysinternals sigcheck/strings) emit UTF-16LE; most
    others (DIE -j, hash_helper) emit UTF-8. Decoding UTF-16 bytes as UTF-8 turns
    every character into ``x\\x00``, which then fails downstream parsing. Detect
    UTF-16 by BOM, else by a NUL byte in the first 1 KB (UTF-16-encoded ASCII is
    ~50% NULs; UTF-8 text has none).
    ponytail: NUL-in-first-1KB heuristic; a UTF-16 stream whose first 1 KB is
    NUL-free (not seen from these tools) would misdecode.
    """
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", "replace")
    if data[:3] == b"\xef\xbb\xbf":
        return data.decode("utf-8-sig", "replace")
    if b"\x00" in data[:1024]:
        return data.decode("utf-16-le", "replace")
    return data.decode("utf-8", "replace")


@dataclass(frozen=True)
class Result:
    returncode: int
    stdout: str
    stderr: str


class LocalTransport:
    """Run tools and manage files on the local machine (no shell)."""

    def run(self, argv: list[str], *, timeout: float | None = None) -> Result:
        proc = subprocess.run(
            argv, shell=False, capture_output=True, text=True, timeout=timeout
        )
        return Result(proc.returncode, proc.stdout, proc.stderr)

    def makedirs(self, path: str) -> None:
        os.makedirs(path, exist_ok=True)

    def listdir(self, path: str) -> list[str]:
        return os.listdir(path) if os.path.isdir(path) else []

    def exists(self, path: str) -> bool:
        return os.path.exists(path)

    def size(self, path: str) -> int:
        return os.path.getsize(path) if os.path.exists(path) else 0

    def read_text(self, path: str) -> str:
        return Path(path).read_text(encoding="utf-8", errors="replace")

    def write_text(self, path: str, text: str) -> None:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_text(text, encoding="utf-8")

    def _walk_files(self, root: str) -> list[str]:
        out: list[str] = []
        for dirpath, dirs, files in os.walk(root):
            dirs[:] = [d for d in dirs if d not in EXCLUDED_PULL_DIRS]
            for f in files:
                out.append(os.path.relpath(os.path.join(dirpath, f), root))
        return out

    def walk_text_artifacts(self, vm_dir: str) -> list[tuple[str, int]]:
        return [
            (rel.replace("\\", "/"), os.path.getsize(os.path.join(vm_dir, rel)))
            for rel in self._walk_files(vm_dir)
            if is_text_artifact(rel)
        ]

    def pull_artifacts(self, vm_dir: str, host_dir: str, *,
                       max_bytes: int = MAX_ARTIFACT_BYTES) -> list[str]:
        """Copy only text artifacts from *vm_dir* to *host_dir*. Returns relpaths copied."""
        pulled: list[str] = []
        for rel, size in self.walk_text_artifacts(vm_dir):
            dst = contained_dst(host_dir, rel)
            if dst is None:
                continue
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            if size > max_bytes:
                Path(dst).write_text(oversize_stub(rel, size, max_bytes), encoding="utf-8")
            else:
                shutil.copyfile(os.path.join(vm_dir, rel), dst)
            pulled.append(rel)
        return pulled


def quote_arg(arg: str) -> str:
    """Quote a single argument for a remote shell. Safe because validate.py has
    already guaranteed the token contains no shell metacharacters.

    The SSH transport targets a Windows VM whose default OpenSSH shell is
    cmd.exe, while this quoting is POSIX-style double-quote escaping - not
    what cmd.exe itself expects. That mismatch is harmless only because
    validate._METACHARS blocks every command separator (`&`, `;`, `|`,
    newline, and command-substitution syntax), so a token can at most expand
    to a data string, never a second command. If a separator were ever added
    to the allowed set, this quoting would no longer be sufficient for
    cmd.exe."""
    if arg and all(c.isalnum() or c in "._:/\\-=" for c in arg):
        return arg
    return '"' + arg.replace('"', r"\"") + '"'


class SSHTransport:
    """Run tools on the VM over SSH; move files over SFTP (text-only on pull)."""

    def __init__(self, host: str, user: str, key_path: str, port: int = 22):
        self._host = host
        self._user = user
        self._key_path = os.path.expanduser(key_path)
        self._port = port
        self._client = None  # lazy paramiko.SSHClient
        self._sftp_client = None  # lazy, reused across file ops (one channel)

    def _conn(self):
        # A cached client can be dead by the next tool call (VM suspended, network
        # blip, sshd restarted). Checking only `is None` returned the corpse forever,
        # so one blip failed every later call in the session. Discard and reconnect.
        if self._client is not None:
            t = self._client.get_transport()
            if t is None or not t.is_active():
                self.close()

        if self._client is None:
            import paramiko

            client = paramiko.SSHClient()
            client.set_missing_host_key_policy(paramiko.RejectPolicy())
            client.load_system_host_keys()
            client.connect(
                self._host,
                port=self._port,
                username=self._user,
                key_filename=self._key_path,
                allow_agent=False,
                look_for_keys=False,
            )
            # A slept VM freezes its TCP stack rather than sending RST, so without
            # probes the blocking read in run() waits forever. sshd answers these at
            # the protocol layer regardless of tool load, so an hour-long Ghidra run
            # is never mistaken for a dead peer - which is why this is keepalive and
            # not a wall-clock timeout.
            # ponytail: bounded, not prompt - unanswered probes must exhaust OS TCP
            # retransmission first, so detection takes minutes. A tool that wedges
            # while SSH stays healthy still hangs; that needs per-tool timeouts.
            client.get_transport().set_keepalive(30)
            self._client = client
        return self._client

    def run(self, argv: list[str], *, timeout: float | None = None) -> Result:
        command = " ".join(quote_arg(a) for a in argv)
        stdin, stdout, stderr = self._conn().exec_command(command, timeout=timeout)
        # A tool that prompts otherwise hangs the pipeline forever: analyzeHeadless.bat
        # ends its error path with `pause`, paramiko keeps the write side open, and the
        # read below blocks with no output and no timeout. EOF on stdin turns the prompt
        # into an immediate error. Nothing here ever writes to a tool's stdin.
        stdin.channel.shutdown_write()
        out = decode_output(stdout.read())
        err = decode_output(stderr.read())
        rc = stdout.channel.recv_exit_status()
        return Result(rc, out, err)

    def _sftp(self):
        # One SFTP channel reused across all file ops; opening one per call
        # leaks channels and exhausts the connection during a multi-tool run.
        # _conn() first, unconditionally: it is the only place liveness is decided,
        # and discarding a dead connection clears the channel that rode on it. A
        # cached-channel short circuit here would skip that check.
        conn = self._conn()
        if self._sftp_client is None:
            self._sftp_client = conn.open_sftp()
        return self._sftp_client

    def close(self) -> None:
        # Closing a channel whose peer is already gone can itself raise. Both objects
        # are being discarded regardless, and _conn() calls this to clear a corpse
        # before reconnecting, so a raising close here would make the connection
        # unrecoverable. Clear the fields unconditionally.
        for obj in (self._sftp_client, self._client):
            if obj is not None:
                try:
                    obj.close()
                except Exception:
                    pass
        self._sftp_client = None
        self._client = None

    def makedirs(self, path: str) -> None:
        sftp = self._sftp()
        parts = PurePosixPath(path.replace("\\", "/")).parts
        cur = ""
        for p in parts:
            cur = f"{cur}/{p}" if cur else p
            try:
                sftp.stat(cur)
            except IOError:
                sftp.mkdir(cur)

    def listdir(self, path: str) -> list[str]:
        try:
            return self._sftp().listdir(path)
        except IOError:
            return []

    def exists(self, path: str) -> bool:
        try:
            self._sftp().stat(path)
            return True
        except IOError:
            return False

    def size(self, path: str) -> int:
        try:
            return self._sftp().stat(path).st_size or 0
        except IOError:
            return 0

    def read_text(self, path: str) -> str:
        with self._sftp().open(path, "r") as fh:
            return fh.read().decode("utf-8", "replace")

    def write_text(self, path: str, text: str) -> None:
        self.makedirs(str(PurePosixPath(path.replace("\\", "/")).parent))
        with self._sftp().open(path, "w") as fh:
            fh.write(text)

    def walk_text_artifacts(self, vm_dir: str) -> list[tuple[str, int]]:
        import stat as statmod

        sftp = self._sftp()
        found: list[tuple[str, int]] = []

        def walk(remote: str, rel: str = "") -> None:
            for entry in sftp.listdir_attr(remote):
                r = f"{rel}/{entry.filename}" if rel else entry.filename
                if statmod.S_ISDIR(entry.st_mode):
                    if entry.filename not in EXCLUDED_PULL_DIRS:
                        walk(f"{remote}/{entry.filename}", r)
                elif is_text_artifact(entry.filename):
                    found.append((r, entry.st_size or 0))

        walk(vm_dir.replace("\\", "/"))
        return found

    def pull_artifacts(self, vm_dir: str, host_dir: str, *,
                       max_bytes: int = MAX_ARTIFACT_BYTES) -> list[str]:
        sftp = self._sftp()
        root = vm_dir.replace("\\", "/")
        pulled: list[str] = []
        for rel, size in self.walk_text_artifacts(vm_dir):
            dst = contained_dst(host_dir, rel)
            if dst is None:
                continue
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            if size > max_bytes:
                Path(dst).write_text(oversize_stub(rel, size, max_bytes), encoding="utf-8")
            else:
                sftp.get(f"{root}/{rel}", dst)
            pulled.append(rel)
        return pulled


def build_transport(cfg) -> "LocalTransport | SSHTransport":
    t = cfg.transport
    if t.kind == "local":
        return LocalTransport()
    return SSHTransport(host=t.host, user=t.user, key_path=t.key_path, port=t.port)
