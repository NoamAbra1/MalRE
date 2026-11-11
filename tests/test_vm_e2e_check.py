"""The custom-step checks of scripts/vm_e2e_check.py, run against a fake decode (no VM)."""

import hashlib

import pytest

from core.runner.vmtools import custom_step
from scripts import vm_e2e_check as e2e

RAW = bytes(range(64))
KEY = bytes.fromhex("01020304")
XORED = bytes(b ^ KEY[i % 4] for i, b in enumerate(RAW))
JOB = {"active_processes": 1, "memory_bytes": 1073741824, "kill_on_close": True}


def _report(buf, transform, job=None):
    source = {"transform": transform}
    if job is not None:
        source["custom_job"] = job
    return {"ok": True, "error": None,
            "data": {"sha256": hashlib.sha256(buf).hexdigest(), "source": source}}


def _fake(*, sha=None, echo=None, job=JOB, budget=None, clock=None):
    def decode(transforms):
        step = transforms[0]
        if "xor" in step:
            return _report(XORED, transforms)
        if step["custom"]["name"] == e2e.BUSY_NAME:
            clock.advance(60)
            return budget or {"ok": False, "error": "step 0 (custom): the 60 s call budget "
                              "for custom steps expired", "data": None}
        out = _report(XORED, echo or [{"custom": {
            "name": step["custom"]["name"],
            "source_sha256": custom_step.source_sha256(step["custom"]["source"]),
            "params": step["custom"]["params"]}}], job)
        if sha:
            out["data"]["sha256"] = sha
        return out
    return decode


class _Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now

    def advance(self, s):
        self.now += s


def _failures(**kw):
    clock = _Clock()
    return e2e.custom_step_failures(_fake(clock=clock, **kw), clock=clock)


def test_sources_pass_the_real_gate():
    for src in (e2e.ROLLING_XOR_SOURCE, e2e.BUSY_LOOP_SOURCE):
        custom_step.check_source(src)


def test_rolling_xor_source_matches_the_builtin_repeating_xor():
    ns = {}
    exec(e2e.ROLLING_XOR_SOURCE, ns)
    assert ns["decode"](RAW, {"key": KEY.hex()}) == XORED


def test_a_correct_run_has_no_failures():
    assert _failures() == []


@pytest.mark.parametrize("kw, fragment", [
    ({"sha": "0" * 64}, "sha256"),
    ({"echo": [{"custom": {"name": "x"}}]}, "echo"),
    ({"job": None}, "custom_job"),
    ({"job": {**JOB, "memory_bytes": 1}}, "custom_job"),
    ({"budget": {"ok": True, "error": None, "data": {}}}, "budget"),
    ({"budget": {"ok": False, "error": "boom", "data": None}}, "budget"),
])
def test_each_deviation_is_reported(kw, fragment):
    got = _failures(**kw)
    assert got and all(fragment in f for f in got)


def test_a_late_budget_failure_is_reported():
    clock = _Clock()
    decode = _fake(clock=clock)

    def slow(transforms):
        out = decode(transforms)
        if "xor" not in transforms[0] and transforms[0]["custom"]["name"] == e2e.BUSY_NAME:
            clock.advance(20)
        return out

    got = e2e.custom_step_failures(slow, clock=clock)
    assert len(got) == 1 and "80" in got[0]


def test_a_failed_decode_is_reported_not_raised():
    def decode(transforms):
        return {"ok": False, "error": "custom steps need custom_step.py", "data": None}

    got = e2e.custom_step_failures(decode, clock=_Clock())
    assert got and "custom_step.py" in got[0]
