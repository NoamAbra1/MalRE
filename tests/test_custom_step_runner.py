"""The locked runner: one job-bound child per call, a call budget, and output caps.

The real child runs under sys.executable; the Windows job is a FakeJob here and
a ctypes recorder for WindowsJob, so the tests stay offline and run on macOS.
"""

import ctypes
import os
import subprocess
import sys
import time
import types

import pytest

import core.runner.vmtools.custom_step as custom_step
from core.runner.vmtools.custom_step import (
    JOB_MEMORY_BYTES,
    MAX_PAYLOAD_BYTES,
    CustomStepError,
    CustomStepRunner,
    WindowsJob,
    child_argv,
)
from tests.test_custom_step_check import body


class CountingWriter:
    def __init__(self, stream):
        self.stream = stream
        self.written = 0

    def write(self, data):
        self.written += len(data)
        return self.stream.write(data)

    def flush(self):
        self.stream.flush()

    def close(self):
        self.stream.close()


class FakeJob:
    LIMITS = {"active_processes": 1, "memory_bytes": 77, "kill_on_close": True}

    def __init__(self, spawned, fail_assign=False):
        self.spawned = spawned
        self.fail_assign = fail_assign
        self.assigned_after = []
        self.closes = 0

    def assign(self, process_handle):
        self.assigned_after.append(self.spawned[-1].stdin.written)
        if self.fail_assign:
            raise CustomStepError("assign refused")
        return dict(self.LIMITS)

    def close(self):
        self.closes += 1


@pytest.fixture
def spawned(monkeypatch):
    procs = []
    real_popen = subprocess.Popen

    def popen(*args, **kwargs):
        proc = real_popen(*args, **kwargs)
        proc.stdin = CountingWriter(proc.stdin)
        procs.append(proc)
        return proc

    monkeypatch.setattr(custom_step.subprocess, "Popen", popen)
    yield procs
    for proc in procs:
        assert proc.poll() is not None, "a child outlived its runner"


def runner(spawned, **kwargs):
    job = kwargs.pop("job", None) or FakeJob(spawned)
    return CustomStepRunner(job_factory=lambda: job, **kwargs), job


def test_child_argv_is_fixed_and_has_no_sample_path():
    py = sys.executable
    assert child_argv(py) == [py, "-I", os.path.abspath(custom_step.__file__)]
    assert os.path.isabs(child_argv(py)[2])


def test_runner_decodes_through_the_child(spawned):
    r, _ = runner(spawned)
    with r:
        assert r.run(body("return data[::-1]"), {}, b"abc") == b"cba"


def test_job_is_assigned_before_any_source_is_sent(spawned):
    r, job = runner(spawned)
    with r:
        r.run(body("return data"), {}, b"x")
    assert job.assigned_after == [0]


def test_job_factory_failure_refuses_before_spawning(spawned):
    def broken_factory():
        raise RuntimeError("no job for you")

    with pytest.raises(CustomStepError, match="no job for you"):
        with CustomStepRunner(job_factory=broken_factory) as r:
            r.run(body("return data"), {}, b"x")
    assert spawned == []


def test_job_assign_failure_refuses_and_writes_nothing(spawned):
    r, job = runner(spawned, job=FakeJob(spawned, fail_assign=True))
    with r, pytest.raises(CustomStepError, match="assign refused"):
        r.run(body("return data"), {}, b"x")
    assert job.assigned_after == [0]
    assert spawned[0].stdin.written == 0


def test_win32_child_without_a_process_handle_is_refused(monkeypatch, spawned):
    monkeypatch.setattr(sys, "platform", "win32")
    r, job = runner(spawned)
    with r, pytest.raises(CustomStepError, match="_handle"):
        r.run(body("return data"), {}, b"x")
    assert job.assigned_after == []
    assert spawned[0].stdin.written == 0


def test_default_job_factory_refuses_off_windows(monkeypatch, spawned):
    monkeypatch.setattr(sys, "platform", "darwin")
    with pytest.raises(CustomStepError, match="Windows"):
        CustomStepRunner().__enter__()
    assert spawned == []


class Kernel32Recorder:
    RESULTS = {"CreateJobObjectW": 0x1234, "SetInformationJobObject": 1,
               "AssignProcessToJobObject": 1, "IsProcessInJob": 1,
               "QueryInformationJobObject": 1, "CloseHandle": 1}

    def __init__(self, fail=None, in_job=True, tamper=None):
        self.calls = []
        self.in_job = in_job
        self.tamper = tamper
        for name, ok in self.RESULTS.items():
            setattr(self, name, self._recorded(name, 0 if name == fail else ok))
        self.GetLastError = lambda: 5

    def _recorded(self, name, result):
        def call(*args):
            self.calls.append((name, args))
            if result and name == "IsProcessInJob":
                args[2]._obj.value = int(self.in_job)
            if result and name == "QueryInformationJobObject":
                out = args[2]._obj
                ctypes.memmove(ctypes.addressof(out), ctypes.addressof(self.limits()[1]),
                               ctypes.sizeof(out))
                if self.tamper:
                    self.tamper(out)
            return result
        return call

    def names(self):
        return [name for name, _ in self.calls]

    def limits(self):
        [(_, info_class, info, size)] = [args for name, args in self.calls
                                         if name == "SetInformationJobObject"]
        return info_class, info._obj, size


@pytest.fixture
def kernel32(monkeypatch):
    def install(fail=None, **kwargs):
        recorder = Kernel32Recorder(fail, **kwargs)
        monkeypatch.setattr(ctypes, "windll", types.SimpleNamespace(kernel32=recorder),
                            raising=False)
        return recorder
    return install


def test_windows_job_sets_the_stated_limits(kernel32):
    k32 = kernel32()
    WindowsJob(JOB_MEMORY_BYTES)
    info_class, info, size = k32.limits()
    assert k32.CreateJobObjectW.restype is ctypes.c_void_p
    flags = info.BasicLimitInformation.LimitFlags
    assert info_class == 9
    assert flags & 0x8 and info.BasicLimitInformation.ActiveProcessLimit == 1
    assert flags & 0x100 and info.ProcessMemoryLimit == 1 << 30
    assert flags & 0x2000
    assert not flags & (0x800 | 0x1000)
    assert size == ctypes.sizeof(info)
    if ctypes.sizeof(ctypes.c_void_p) == 8:
        assert size == 144


def test_windows_job_assign_returns_the_limits_read_back(kernel32):
    k32 = kernel32()
    job = WindowsJob(JOB_MEMORY_BYTES)
    assert job.assign(0x99) == {"active_processes": 1, "memory_bytes": JOB_MEMORY_BYTES,
                                "kill_on_close": True}
    assert k32.names()[-3:] == ["AssignProcessToJobObject", "IsProcessInJob",
                                "QueryInformationJobObject"]
    [(_, query)] = [c for c in k32.calls if c[0] == "QueryInformationJobObject"]
    assert query[1] == 9 and query[3] == ctypes.sizeof(query[2]._obj)


def _set(field, value):
    def tamper(info):
        target = info if field == "ProcessMemoryLimit" else info.BasicLimitInformation
        setattr(target, field, value)
    return tamper


READ_BACK_MISMATCHES = {
    "memory cap": _set("ProcessMemoryLimit", 1 << 40),
    "active process limit": _set("ActiveProcessLimit", 2),
    "kill on close dropped": _set("LimitFlags", 0x8 | 0x100),
    "breakaway added": _set("LimitFlags", 0x8 | 0x100 | 0x2000 | 0x800),
}


@pytest.mark.parametrize("tamper", READ_BACK_MISMATCHES.values(), ids=READ_BACK_MISMATCHES)
def test_windows_job_refuses_limits_that_read_back_differently(kernel32, tamper):
    kernel32(tamper=tamper)
    job = WindowsJob(JOB_MEMORY_BYTES)
    with pytest.raises(CustomStepError, match="read back"):
        job.assign(0x99)


def test_windows_job_refuses_a_process_not_in_the_job(kernel32):
    kernel32(in_job=False)
    job = WindowsJob(JOB_MEMORY_BYTES)
    with pytest.raises(CustomStepError, match="not in the job"):
        job.assign(0x99)


@pytest.mark.parametrize("failing", ["IsProcessInJob", "QueryInformationJobObject"])
def test_windows_job_read_back_failure_raises_with_last_error(kernel32, failing):
    kernel32(fail=failing)
    job = WindowsJob(JOB_MEMORY_BYTES)
    with pytest.raises(CustomStepError, match=f"{failing}.*5"):
        job.assign(0x99)


@pytest.mark.parametrize("failing", ["CreateJobObjectW", "SetInformationJobObject"])
def test_windows_job_setup_failure_raises_with_last_error(kernel32, failing):
    k32 = kernel32(fail=failing)
    with pytest.raises(CustomStepError, match=f"{failing}.*5"):
        WindowsJob(JOB_MEMORY_BYTES)
    if failing == "SetInformationJobObject":
        assert k32.names()[-1] == "CloseHandle"


def test_windows_job_assign_failure_raises_with_last_error(kernel32):
    kernel32(fail="AssignProcessToJobObject")
    job = WindowsJob(JOB_MEMORY_BYTES)
    with pytest.raises(CustomStepError, match="AssignProcessToJobObject.*5"):
        job.assign(0x99)


def test_windows_job_close_is_idempotent(kernel32):
    k32 = kernel32()
    job = WindowsJob(JOB_MEMORY_BYTES)
    job.close()
    job.close()
    assert k32.names().count("CloseHandle") == 1


def test_job_limits_are_what_the_job_read_back(spawned):
    r, _ = runner(spawned)
    with r:
        r.run(body("return data"), {}, b"x")
        assert r.job_limits == FakeJob.LIMITS


def test_runaway_loop_hits_the_call_budget(spawned):
    r, job = runner(spawned, budget_s=1.0)
    start = time.monotonic()
    with r, pytest.raises(CustomStepError, match="budget"):
        r.run(body("while True:", "    pass"), {}, b"")
    assert time.monotonic() - start < 3
    assert job.closes >= 1


def test_budget_is_per_call_not_per_run(monkeypatch, spawned):
    now = [100.0]
    monkeypatch.setattr(custom_step, "time", types.SimpleNamespace(monotonic=lambda: now[0]))
    r, _ = runner(spawned, budget_s=1.0)
    with r:
        assert r.run(body("return data"), {}, b"first") == b"first"
        sent = spawned[0].stdin.written
        now[0] += 1.5
        with pytest.raises(CustomStepError, match="budget"):
            r.run(body("return data"), {}, b"second")
        assert spawned[0].stdin.written == sent


def test_runner_is_unusable_after_the_budget_expires(spawned):
    r, _ = runner(spawned, budget_s=1.0)
    with r:
        with pytest.raises(CustomStepError, match="budget"):
            r.run(body("while True:", "    pass"), {}, b"")
        with pytest.raises(CustomStepError, match="unusable"):
            r.run(body("return data"), {}, b"x")
    assert len(spawned) == 1


def test_oversize_output_is_refused(spawned):
    r, _ = runner(spawned, max_output=1024)
    with r, pytest.raises(CustomStepError, match="1024"):
        r.run(body("return bytes(2048)"), {}, b"")


def test_oversize_input_is_refused_before_sending(spawned):
    r, _ = runner(spawned)
    size = MAX_PAYLOAD_BYTES + 1
    with r, pytest.raises(CustomStepError, match=f"{size}.*{MAX_PAYLOAD_BYTES}"):
        r.run(body("return data"), {}, bytes(size))
    assert all(proc.stdin.written == 0 for proc in spawned)


def test_one_child_serves_many_runs(spawned):
    r, _ = runner(spawned)
    with r:
        for i in range(3):
            assert r.run(body("return data"), {}, bytes([i])) == bytes([i])
    assert len(spawned) == 1


def test_a_decoder_error_is_reported_and_the_child_keeps_serving(spawned):
    r, _ = runner(spawned)
    with r:
        with pytest.raises(CustomStepError, match="ValueError: bad"):
            r.run(body('raise ValueError("bad")'), {}, b"")
        assert r.run(body("return data"), {}, b"ok") == b"ok"
    assert len(spawned) == 1


def test_exit_closes_the_job_and_kills_the_child(spawned):
    r, job = runner(spawned)
    with r:
        r.run(body("return data"), {}, b"x")
    assert job.closes == 1
    assert spawned[0].poll() is not None


def test_a_dead_child_is_not_respawned(spawned):
    r, _ = runner(spawned)
    with r:
        r.run(body("return data"), {}, b"x")
        spawned[0].kill()
        spawned[0].wait()
        with pytest.raises(CustomStepError):
            r.run(body("return data"), {}, b"y")
        with pytest.raises(CustomStepError, match="unusable"):
            r.run(body("return data"), {}, b"z")
    assert len(spawned) == 1


MISBEHAVING_CHILDREN = [
    ("exits before answering", "import sys; sys.stdin.buffer.read(1)", "exited"),
    ("malformed prefix", "import sys; sys.stdout.buffer.write(b'\\x7f\\xff\\xff\\xff');"
                         "sys.stdout.flush(); sys.stdin.buffer.read()", "header"),
    ("oversize length, no payload",
     "import sys, struct; h = b'{\"ok\": true, \"length\": 5000}';"
     "sys.stdout.buffer.write(struct.pack('>I', len(h)) + h); sys.stdout.flush();"
     "sys.stdin.buffer.read()", "1024"),
]


@pytest.mark.parametrize("name, script, reason", MISBEHAVING_CHILDREN,
                         ids=[row[0] for row in MISBEHAVING_CHILDREN])
def test_a_misbehaving_child_is_refused_and_killed(monkeypatch, spawned, name, script, reason):
    monkeypatch.setattr(custom_step, "child_argv", lambda python: [python, "-c", script])
    r, _ = runner(spawned, max_output=1024, budget_s=5.0)
    start = time.monotonic()
    with r:
        with pytest.raises(CustomStepError, match=reason):
            r.run(body("return data"), {}, b"x")
        with pytest.raises(CustomStepError, match="unusable"):
            r.run(body("return data"), {}, b"x")
    assert time.monotonic() - start < 3


def test_run_outside_the_context_manager_is_refused(spawned):
    r, _ = runner(spawned)
    with pytest.raises(CustomStepError):
        r.run(body("return data"), {}, b"x")
    assert spawned == []
