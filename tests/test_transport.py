import os
import stat
import sys
import types

import pytest

from core.runner.transport import (
    LocalTransport,
    SSHTransport,
    decode_output,
    is_text_artifact,
    quote_arg,
)

TEXT_NAMES = ["a.txt", "b.json", "c.md", "d.csv", "e.c", "g.yar", "h.log",
              "UPPER.TXT", "report.JSON", "nested.dir/notes.md", "x.txt.exe.log"]
NON_TEXT_NAMES = ["evil.exe", "p.dll", "s.bin", "d.dmp", "z.zip", "a.7z",
                  "noext", "x.txt.exe", "sample.exe_", "core.sys",
                  # ILSpy output stays on the VM: its filenames come from the
                  # sample's own type names, and it extracts embedded resources
                  # into the same tree. dotnet.py inlines the sources into a
                  # whitelisted artifact instead of widening this boundary.
                  "Program.cs", "Loader.CS", "shellcode.enc", "payload.resources"]


@pytest.mark.parametrize("name", TEXT_NAMES)
def test_text_artifacts_allowed(name):
    assert is_text_artifact(name) is True


@pytest.mark.parametrize("name", NON_TEXT_NAMES)
def test_non_text_artifacts_blocked(name):
    assert is_text_artifact(name) is False


def test_pull_artifacts_copies_only_text(tmp_path):
    vm = tmp_path / "vm_case"
    (vm / "tool-logs").mkdir(parents=True)
    (vm / "sample").mkdir()
    # text artifacts (should be pulled)
    (vm / "tool-logs" / "capa.json").write_text("{}", encoding="utf-8")
    (vm / "report.md").write_text("# report", encoding="utf-8")
    # dangerous artifacts (must NOT cross to the host)
    (vm / "sample" / ("a" * 64 + ".bin")).write_bytes(b"MZ\x90\x00")
    (vm / "tool-logs" / "dump.exe").write_bytes(b"MZ")
    (vm / "evidence.zip").write_bytes(b"PK")

    host = tmp_path / "host_pull"
    host.mkdir()
    pulled = sorted(LocalTransport().pull_artifacts(str(vm), str(host)))

    assert pulled == ["report.md", "tool-logs/capa.json"]
    # The host directory must contain no executable/binary artifact.
    host_files = {p.name for p in host.rglob("*") if p.is_file()}
    assert host_files == {"capa.json", "report.md"}
    assert not any(n.endswith((".bin", ".exe", ".zip")) for n in host_files)


def test_local_run_executes_without_shell():
    t = LocalTransport()
    res = t.run([sys.executable, "-c", "print('hello-runner')"])
    assert res.returncode == 0
    assert "hello-runner" in res.stdout


def test_quote_arg_leaves_simple_paths_bare_and_quotes_spaces():
    assert quote_arg("C:/cases/001-aaaa/sample/x.bin") == "C:/cases/001-aaaa/sample/x.bin"
    assert quote_arg("with space") == '"with space"'


@pytest.mark.parametrize(
    "raw,expected",
    [
        # UTF-16LE with BOM (Sysinternals sigcheck)
        (b"\xff\xfe" + "Verified:\tSigned".encode("utf-16-le"), "Verified:\tSigned"),
        # UTF-16LE without BOM
        ("Verified:\tSigned".encode("utf-16-le"), "Verified:\tSigned"),
        # UTF-16BE with BOM
        (b"\xfe\xff" + "hi".encode("utf-16-be"), "hi"),
        # UTF-8 with BOM
        (b"\xef\xbb\xbf" + "hi".encode("utf-8"), "hi"),
        # plain UTF-8 (e.g. DIE -j / hash_helper JSON) must be unaffected
        (b'{"md5": "x"}', '{"md5": "x"}'),
        (b"", ""),
    ],
)
def test_decode_output_handles_utf16_and_utf8(raw, expected):
    assert decode_output(raw) == expected


class _FakeParamikoTransport:
    """Stands in for the object paramiko's ``SSHClient.get_transport()`` returns."""

    def __init__(self):
        self.keepalive_intervals: list[int] = []
        self.active = True

    def set_keepalive(self, interval):
        self.keepalive_intervals.append(interval)

    def is_active(self):
        return self.active


class _FakeSFTPEntry:
    def __init__(self, filename: str, st_mode: int, st_size: int = 0):
        self.filename = filename
        self.st_mode = st_mode
        self.st_size = st_size


class _FakeSFTPClient:
    def __init__(self, files: dict[str, dict] | None = None):
        self.closed = False
        self.close_raises = False
        # files is a nested dict representing the SFTP filesystem structure.
        # Example: {"tool-logs": {"ghidra_raw.txt": "file"},
        #           "ghidra_proj": {"proj.rep": {"notes.txt": "file"}}}
        # Paths are relative to the root of _files, so "/" maps to _files root.
        self._files = files or {}
        self._root_path = None  # Will track the first listdir_attr call's base path

    def listdir_attr(self, remote: str) -> list[_FakeSFTPEntry]:
        """Return entries in the directory at remote path."""
        # On the first call, establish the root path mapping.
        if self._root_path is None:
            self._root_path = remote.replace("\\", "/").rstrip("/")

        # Normalize: convert to forward slashes and make relative to root.
        remote = remote.replace("\\", "/").rstrip("/")

        # If this is the root path or equals it, return files at root level.
        if remote == self._root_path or remote == "":
            rel_parts = []
        else:
            # Calculate the path relative to root.
            if remote.startswith(self._root_path):
                rel = remote[len(self._root_path):].lstrip("/")
                rel_parts = [p for p in rel.split("/") if p]
            else:
                return []

        # Navigate through the file structure.
        current = self._files
        for part in rel_parts:
            if part not in current or not isinstance(current[part], dict):
                return []
            current = current[part]

        entries = []
        for name, content in current.items():
            if isinstance(content, dict):
                entries.append(_FakeSFTPEntry(name, stat.S_IFDIR))
            else:
                entries.append(_FakeSFTPEntry(name, stat.S_IFREG, len(content)))
        return entries

    def get(self, remote: str, local: str) -> None:
        """Copy a remote file to local path."""
        if self._root_path is None:
            return

        remote = remote.replace("\\", "/")
        # Make path relative to root.
        if remote.startswith(self._root_path):
            rel = remote[len(self._root_path):].lstrip("/")
            parts = [p for p in rel.split("/") if p]
        else:
            return

        # Navigate to the file in the structure.
        current = self._files
        for part in parts[:-1]:
            if part not in current or not isinstance(current[part], dict):
                return
            current = current[part]

        if parts and parts[-1] in current:
            content = current[parts[-1]]
            if isinstance(content, str):
                os.makedirs(os.path.dirname(local), exist_ok=True)
                with open(local, "w") as f:
                    f.write(content)

    def close(self):
        self.closed = True
        if self.close_raises:
            raise OSError("sftp channel already gone")


class _FakeChannel:
    """The paramiko Channel shared by the stdin/stdout/stderr file objects.

    ``events`` records the ordering that matters for the hang regression: the
    write side must be shut down before anything blocks on a read.
    """

    def __init__(self, returncode=0):
        self.returncode = returncode
        self.events: list[str] = []

    def shutdown_write(self):
        self.events.append("shutdown_write")

    def recv_exit_status(self):
        self.events.append("recv_exit_status")
        return self.returncode


class _FakeChannelFile:
    def __init__(self, data: bytes, channel: _FakeChannel):
        self._data = data
        self.channel = channel

    def read(self):
        self.channel.events.append("read")
        return self._data


class _FakeSSHClient:
    def __init__(self, sftp_files: dict[str, dict] | None = None):
        self.policy = None
        self.loaded_system_host_keys = False
        self.connect_host = None
        self.connect_kwargs = None
        self.connect_calls = 0
        self.transport = _FakeParamikoTransport()
        self.closed = False
        self.close_raises = False
        self.sftp_clients: list[_FakeSFTPClient] = []
        self.exec_commands: list[tuple[str, object]] = []
        self.channels: list[_FakeChannel] = []
        self.stdout_bytes = b""
        self.stderr_bytes = b""
        self._sftp_files = sftp_files

    def exec_command(self, command, timeout=None):
        self.exec_commands.append((command, timeout))
        channel = _FakeChannel()
        self.channels.append(channel)
        return (
            _FakeChannelFile(b"", channel),
            _FakeChannelFile(self.stdout_bytes, channel),
            _FakeChannelFile(self.stderr_bytes, channel),
        )

    def set_missing_host_key_policy(self, policy):
        self.policy = policy

    def load_system_host_keys(self):
        self.loaded_system_host_keys = True

    def connect(self, host, **kwargs):
        self.connect_calls += 1
        self.connect_host = host
        self.connect_kwargs = kwargs

    def get_transport(self):
        return self.transport

    def open_sftp(self):
        sftp = _FakeSFTPClient(files=self._sftp_files)
        self.sftp_clients.append(sftp)
        return sftp

    def close(self):
        self.closed = True
        if self.close_raises:
            raise OSError("ssh socket already gone")


class _FakeRejectPolicy:
    pass


@pytest.fixture
def fake_paramiko(monkeypatch):
    """Inject a fake ``paramiko`` module.

    ``SSHTransport._conn`` imports paramiko inside the function body, so replacing
    the ``sys.modules`` entry is enough and the real library is never imported.
    """
    mod = types.SimpleNamespace(
        SSHClient=_FakeSSHClient, RejectPolicy=_FakeRejectPolicy
    )
    monkeypatch.setitem(sys.modules, "paramiko", mod)
    return mod


def _ssh():
    return SSHTransport(
        host="10.0.0.5", user="analyst", key_path="C:/keys/vm", port=2222
    )


def test_conn_sets_keepalive_so_a_dead_vm_is_detected(fake_paramiko):
    # Without keepalive probes a slept/crashed VM never RSTs, and the blocking
    # stdout.read() in SSHTransport.run waits forever instead of raising.
    client = _ssh()._conn()
    assert client.transport.keepalive_intervals == [30]


def test_conn_rejects_unknown_hosts_and_ignores_local_credentials(fake_paramiko):
    client = _ssh()._conn()
    assert isinstance(client.policy, _FakeRejectPolicy)
    assert client.loaded_system_host_keys is True
    assert client.connect_host == "10.0.0.5"
    assert client.connect_kwargs["port"] == 2222
    assert client.connect_kwargs["username"] == "analyst"
    assert client.connect_kwargs["key_filename"] == "C:/keys/vm"
    assert client.connect_kwargs["allow_agent"] is False
    assert client.connect_kwargs["look_for_keys"] is False


def test_conn_is_memoized_and_does_not_reapply_keepalive(fake_paramiko):
    t = _ssh()
    first = t._conn()
    second = t._conn()
    assert first is second
    assert first.connect_calls == 1
    assert first.transport.keepalive_intervals == [30]


# Ways a cached client can be dead by the time the next tool call arrives: the
# peer went away (blip, VM suspend, sshd restart) so the transport is inactive,
# or paramiko has torn the transport down entirely and hands back None.
KILL_CONNECTION = {
    "transport inactive": lambda c: setattr(c.transport, "active", False),
    "transport gone": lambda c: setattr(c, "transport", None),
}


@pytest.mark.parametrize("kill", KILL_CONNECTION.values(), ids=KILL_CONNECTION)
def test_conn_discards_a_dead_connection_and_reconnects(fake_paramiko, kill):
    # Regression: _conn() only checked `is None`, so a dead-but-cached client was
    # returned forever and every later tool call raised "SSH session not active".
    t = _ssh()
    first = t._conn()
    kill(first)

    second = t._conn()

    assert second is not first
    assert first.closed is True
    assert second.transport.keepalive_intervals == [30]


def test_reconnect_drops_the_stale_sftp_channel(fake_paramiko):
    # The SFTP channel rides on the SSH connection; reusing it after a reconnect
    # would push artifact pulls down a channel whose connection is gone.
    t = _ssh()
    client = t._conn()
    stale = t._sftp()
    client.transport.active = False

    fresh = t._sftp()

    assert fresh is not stale
    assert stale.closed is True


# --- run() must not leave a prompting tool waiting on stdin ---------------- #

def test_run_shuts_stdin_before_reading_so_a_prompting_tool_cannot_hang(fake_paramiko):
    # analyzeHeadless.bat ends its error path with `pause`. paramiko leaves the
    # channel's write side open, so the tool waits on a keypress that never comes
    # while run() blocks on stdout.read() - the pipeline wedges with no output and
    # no timeout. Closing the write side makes the prompt read EOF instead.
    # Proven live: stdin open -> indefinite hang; shutdown_write() -> the real
    # error surfaced in 7.5s.
    t = _ssh()
    t.run(["strings.exe", "-nobanner", "C:/cases/x/sample/" + "a" * 64 + ".bin"])

    channel = t._client.channels[0]
    assert "shutdown_write" in channel.events, "stdin write side was never closed"
    assert channel.events.index("shutdown_write") < channel.events.index("read"), (
        "stdin must be shut down BEFORE the blocking read, otherwise the hang the "
        "fix targets still happens"
    )


def test_run_still_returns_decoded_output_and_returncode(fake_paramiko):
    t = _ssh()
    t._conn().stdout_bytes = "ok\n".encode("utf-16-le")
    t._client.stderr_bytes = b"warn\n"

    res = t.run(["strings.exe", "C:/cases/x/sample/" + "a" * 64 + ".bin"])

    assert res.returncode == 0
    assert res.stdout == "ok\n"
    assert res.stderr == "warn\n"


def test_close_is_tolerant_of_an_already_dead_peer(fake_paramiko):
    # Cleanup must not raise: _conn() calls close() to discard a corpse before
    # reconnecting, so a throwing close would make the connection unrecoverable.
    t = _ssh()
    client = t._conn()
    sftp = t._sftp()
    client.close_raises = True
    sftp.close_raises = True

    t.close()

    assert t._client is None
    assert t._sftp_client is None


def test_pull_skips_the_retained_ghidra_project(tmp_path):
    """The Ghidra project holds the sample's bytes in its program database.
    A .txt inside it is still project internals, and must not reach the host."""
    from core.runner.transport import LocalTransport

    vm = tmp_path / "case"
    (vm / "tool-logs").mkdir(parents=True)
    (vm / "tool-logs" / "ghidra_raw.txt").write_text("real artifact")
    (vm / "ghidra_proj" / "proj.rep").mkdir(parents=True)
    (vm / "ghidra_proj" / "proj.rep" / "project.prp").write_text("internals")
    (vm / "ghidra_proj" / "proj.rep" / "notes.txt").write_text("internals")

    host = tmp_path / "host"
    host.mkdir()
    pulled = LocalTransport().pull_artifacts(str(vm), str(host))

    assert pulled == ["tool-logs/ghidra_raw.txt"]
    assert not (host / "ghidra_proj").exists()


def test_excluded_pull_dirs_names_the_ghidra_project():
    from core.runner.transport import EXCLUDED_PULL_DIRS

    assert "ghidra_proj" in EXCLUDED_PULL_DIRS


# --- pulled paths are untrusted input --------------------------------------- #
#
# pull_artifacts builds a host path out of a relative path supplied by the VM, so
# the name is data, not a label. Nothing sample-named crosses today, which is why
# this never bit - but the containment check is what keeps that true, rather than
# the extension whitelist happening to exclude everything an attacker can name.

def _ssh_with_files(fake_paramiko, files):
    original = fake_paramiko.SSHClient
    fake_paramiko.SSHClient = lambda: original(sftp_files=files)
    return original


@pytest.mark.parametrize("escaping", [
    {"../escaped.json": "out one level"},
    {"../../escaped.json": "out two levels"},
    {"..": {"escaped.json": "via a dotdot directory"}},
    {"sub": {"..": {"..": {"escaped.json": "nested dotdot"}}}},
])
def test_ssh_pull_refuses_a_path_that_escapes_the_host_dir(
        tmp_path, fake_paramiko, escaping):
    # At the walk root on purpose: one level up from here is outside host_dir.
    # The same names nested under tool-logs/ would normalize back inside it, so
    # they would prove nothing.
    original = _ssh_with_files(fake_paramiko, escaping)
    try:
        host = tmp_path / "case" / "host"
        host.mkdir(parents=True)
        t = SSHTransport(host="10.0.0.5", user="analyst", key_path="C:/keys/vm")

        pulled = t.pull_artifacts("/vm/case", str(host))

        assert pulled == []
        # Nothing above the host dir, and nothing inside it either.
        assert list(host.rglob("*")) == []
        assert not (tmp_path / "escaped.json").exists()
        assert not (tmp_path / "case" / "escaped.json").exists()
    finally:
        fake_paramiko.SSHClient = original


def test_a_dotdot_that_normalizes_back_inside_is_still_pulled(tmp_path, fake_paramiko):
    """Containment is about where the write lands, not whether `..` appears. This
    path walks up out of tool-logs/ and back to the case root, which is inside."""
    original = _ssh_with_files(fake_paramiko, {"tool-logs": {"..": {"notes.md": "hi"}}})
    try:
        host = tmp_path / "host"
        host.mkdir()
        t = SSHTransport(host="10.0.0.5", user="analyst", key_path="C:/keys/vm")

        assert t.pull_artifacts("/vm/case", str(host)) == ["tool-logs/../notes.md"]
        assert (host / "notes.md").read_text() == "hi"
    finally:
        fake_paramiko.SSHClient = original


def test_ssh_pull_still_takes_legitimate_nested_artifacts(tmp_path, fake_paramiko):
    original = _ssh_with_files(fake_paramiko, {
        "tool-logs": {"dotnet_raw.txt": "ok", "sub": {"deep.json": "{}"}},
    })
    try:
        host = tmp_path / "host"
        host.mkdir()
        t = SSHTransport(host="10.0.0.5", user="analyst", key_path="C:/keys/vm")

        pulled = sorted(t.pull_artifacts("/vm/case", str(host)))

        assert pulled == ["tool-logs/dotnet_raw.txt", "tool-logs/sub/deep.json"]
        assert (host / "tool-logs" / "sub" / "deep.json").read_text() == "{}"
    finally:
        fake_paramiko.SSHClient = original


def test_local_pull_refuses_an_escaping_relative_path(tmp_path, monkeypatch):
    """os.walk cannot emit `..` for a file under the root, so this pins the guard
    itself rather than a reachable state: if _walk_files is ever changed to trust
    a name from elsewhere, the containment check is still what stops it."""
    vm = tmp_path / "vm"
    (vm / "tool-logs").mkdir(parents=True)
    (vm / "tool-logs" / "real.json").write_text("{}", encoding="utf-8")
    outside = tmp_path / "outside.json"
    outside.write_text("orig", encoding="utf-8")

    host = tmp_path / "host"
    host.mkdir()
    t = LocalTransport()
    monkeypatch.setattr(t, "_walk_files",
                        lambda root: ["tool-logs/real.json", "../outside.json"])

    pulled = t.pull_artifacts(str(vm), str(host))

    assert pulled == ["tool-logs/real.json"]
    assert outside.read_text(encoding="utf-8") == "orig"


def test_managed_source_extensions_stay_off_the_host():
    """ILSpy names its output after the sample's own types and extracts embedded
    resources into the same tree, so the decompilation directory is not pulled.
    dotnet.py inlines the sources into a whitelisted artifact instead."""
    from core.runner.transport import TEXT_ARTIFACT_EXT

    assert ".cs" not in TEXT_ARTIFACT_EXT
    assert ".enc" not in TEXT_ARTIFACT_EXT
    assert ".resources" not in TEXT_ARTIFACT_EXT


def test_ssh_pull_skips_the_retained_ghidra_project(tmp_path, fake_paramiko):
    """Verify SSHTransport.pull_artifacts excludes ghidra_proj from the walk.
    The exclusion guard is in the nested walk function's directory branch."""
    files = {
        "tool-logs": {
            "ghidra_raw.txt": "real artifact",
        },
        "ghidra_proj": {
            "proj.rep": {
                "notes.txt": "internals",
                "project.prp": "internals",
            }
        }
    }

    # Patch the SSHClient constructor to inject the file structure.
    original_client = fake_paramiko.SSHClient
    def client_with_files():
        return original_client(sftp_files=files)
    fake_paramiko.SSHClient = client_with_files

    try:
        host = str(tmp_path / "host")
        os.makedirs(host, exist_ok=True)
        t = SSHTransport(host="10.0.0.5", user="analyst", key_path="C:/keys/vm")
        pulled = t.pull_artifacts("/vm/case", host)

        assert sorted(pulled) == ["tool-logs/ghidra_raw.txt"]
        assert not os.path.exists(os.path.join(host, "ghidra_proj"))
    finally:
        fake_paramiko.SSHClient = original_client


# --- DC8: the host-crossing whitelist carries only what a tool produces ---- #

def test_il_no_longer_crosses_to_the_host():
    # No tool produces a .il: `ilspycmd <assembly>` writes C# to stdout and is
    # invoked with no -il flag. The whitelist is a trust boundary, so an entry
    # nothing produces is surface with no purpose - and the one workflow that
    # WOULD produce .il is a manual `ilspycmd -o` on the VM, which the dotnet
    # wrapper documents as extracting a crypter's encrypted payload to disk.
    assert not is_text_artifact("Program.il")
    assert not is_text_artifact("payload.IL")


@pytest.mark.parametrize(
    "name,why",
    [
        ("triage_diec_raw.txt", "every raw tool log"),
        ("peinfo_parsed.json", "every parsed patch and the state"),
        ("REPORT.md", "the report"),
        ("coverage.csv", "tabular index output"),
        ("FUN_401000.c", "Ghidra decompilation"),
        ("candidate_ab12.yar", "a tested YARA rule"),
        ("ghidra_raw.log", "tool stdout kept as a log"),
    ],
)
def test_every_extension_with_a_producer_still_crosses(name, why):
    assert is_text_artifact(name), why


# --- an artifact has a size ceiling as well as an extension whitelist -------- #
#
# Case 007 carried a 581 MB .il and case 011 a 40 MB capa_raw.json onto the host.
# The whitelist asks what a file is called, never how big it is.

def test_the_default_artifact_cap_is_32_mib():
    from core.runner.transport import MAX_ARTIFACT_BYTES
    assert MAX_ARTIFACT_BYTES == 32 * 1024 * 1024


def test_local_pull_replaces_an_oversize_artifact_with_a_stub(tmp_path):
    vm = tmp_path / "case" / "tool-logs"
    vm.mkdir(parents=True)
    (vm / "capa_raw.json").write_text("x" * 2048, encoding="utf-8")
    (vm / "small.txt").write_text("fits", encoding="utf-8")
    host = tmp_path / "host"
    host.mkdir()

    pulled = sorted(LocalTransport().pull_artifacts(
        str(tmp_path / "case"), str(host), max_bytes=1024))

    # Still listed: a silently missing file reads as "the tool wrote nothing".
    assert pulled == ["tool-logs/capa_raw.json", "tool-logs/small.txt"]
    stub = (host / "tool-logs" / "capa_raw.json").read_text(encoding="utf-8")
    assert "2048" in stub and "1024" in stub
    assert "x" * 100 not in stub
    assert (host / "tool-logs" / "small.txt").read_text(encoding="utf-8") == "fits"


def test_local_pull_copies_a_file_exactly_at_the_cap(tmp_path):
    vm = tmp_path / "case"
    vm.mkdir()
    (vm / "edge.txt").write_text("y" * 1024, encoding="utf-8")
    host = tmp_path / "host"
    host.mkdir()

    LocalTransport().pull_artifacts(str(vm), str(host), max_bytes=1024)

    assert (host / "edge.txt").read_text(encoding="utf-8") == "y" * 1024


def test_ssh_pull_replaces_an_oversize_artifact_with_a_stub(tmp_path, fake_paramiko):
    original = _ssh_with_files(fake_paramiko, {
        "tool-logs": {"dotnet_il_raw.il.txt": "\t" * 4096, "peinfo_raw.json": "{}"},
    })
    try:
        host = tmp_path / "host"
        host.mkdir()
        t = SSHTransport(host="10.0.0.5", user="analyst", key_path="C:/keys/vm")

        pulled = sorted(t.pull_artifacts("/vm/case", str(host), max_bytes=1024))

        assert pulled == ["tool-logs/dotnet_il_raw.il.txt", "tool-logs/peinfo_raw.json"]
        stub = (host / "tool-logs" / "dotnet_il_raw.il.txt").read_text(encoding="utf-8")
        assert "4096" in stub and "1024" in stub
        assert "\t" * 100 not in stub
        assert (host / "tool-logs" / "peinfo_raw.json").read_text() == "{}"
    finally:
        fake_paramiko.SSHClient = original


# --- the documents describe the whitelist the code enforces ----------------- #

_EXT_LIST_RE = __import__("re").compile(r"`((?:\.[a-z]+\s*){4,})`")


@pytest.mark.parametrize("doc", ["CLAUDE.md", "docs/SAFETY.md", "docs/ARCHITECTURE.md"])
def test_the_documented_whitelist_matches_the_code(doc):
    # `.il` left the code on 2026-09-02 and stayed in three documents, one of them
    # the safety invariants. A reader of CLAUDE.md was told the host accepts a
    # file the transport refuses.
    from pathlib import Path
    from core.runner.transport import TEXT_ARTIFACT_EXT

    text = (Path(__file__).resolve().parents[1] / doc).read_text(encoding="utf-8")
    lists = [set(m.split()) for m in _EXT_LIST_RE.findall(text)]
    assert lists, f"{doc} no longer lists the text-artifact extensions"
    for found in lists:
        assert found == set(TEXT_ARTIFACT_EXT), f"{doc} lists {sorted(found)}"


def test_the_e2e_check_does_not_carry_its_own_copy_of_the_whitelist():
    from pathlib import Path
    src = (Path(__file__).resolve().parents[1] / "scripts" / "vm_e2e_check.py").read_text(
        encoding="utf-8")
    assert '".il"' not in src
    assert "TEXT_ARTIFACT_EXT" in src


def _case_tree(root):
    (root / "tool-logs").mkdir(parents=True)
    (root / "tool-logs" / "a.txt").write_text("abc")
    (root / "decompilation" / "decompiled").mkdir(parents=True)
    (root / "decompilation" / "decompiled" / "f.c").write_text("int f;")
    (root / "ghidra_proj").mkdir()
    (root / "ghidra_proj" / "notes.txt").write_text("internals")
    (root / "_incoming").mkdir()
    (root / "_incoming" / "log.txt").write_text("staging")
    (root / "sample").mkdir()
    (root / "sample" / ("a" * 64 + ".bin")).write_bytes(b"MZ")


def test_local_walk_lists_text_artifacts_with_sizes_and_skips_excluded_dirs(tmp_path):
    from core.runner.transport import LocalTransport

    _case_tree(tmp_path)

    found = sorted(LocalTransport().walk_text_artifacts(str(tmp_path)))

    assert found == [("decompilation/decompiled/f.c", 6), ("tool-logs/a.txt", 3)]


def test_incoming_staging_is_never_pulled(tmp_path):
    from core.runner.transport import EXCLUDED_PULL_DIRS, LocalTransport

    vm = tmp_path / "vm"
    _case_tree(vm)
    host = tmp_path / "host"
    host.mkdir()

    pulled = LocalTransport().pull_artifacts(str(vm), str(host))

    assert "_incoming" in EXCLUDED_PULL_DIRS
    assert not any(p.startswith("_incoming") for p in pulled)
    assert not (host / "_incoming").exists()


def test_ssh_walk_matches_the_local_walk(fake_paramiko):
    files = {
        "tool-logs": {"a.txt": "abc"},
        "decompilation": {"decompiled": {"f.c": "int f;"}},
        "ghidra_proj": {"notes.txt": "internals"},
        "_incoming": {"log.txt": "staging"},
        "sample": {("a" * 64 + ".bin"): "MZ"},
    }
    _ssh_with_files(fake_paramiko, files)

    found = sorted(_ssh().walk_text_artifacts("C:/cases/001-x"))

    assert found == [("decompilation/decompiled/f.c", 6), ("tool-logs/a.txt", 3)]


def test_case_relpath_is_the_one_rule_the_mcp_server_uses():
    from core.runner import mcp_server, transport

    assert mcp_server.case_relpath is transport.case_relpath
    assert transport.case_relpath("tool-logs\\peinfo_parsed.json") == "tool-logs/peinfo_parsed.json"


@pytest.mark.parametrize("path", ["../x.json", "sample/x.json", "GHIDRA~1/x.json", "tool-logs/a.bin"])
def test_case_relpath_refuses_paths_outside_the_readable_set(path):
    from core.runner.transport import case_relpath

    with pytest.raises(ValueError):
        case_relpath(path)
