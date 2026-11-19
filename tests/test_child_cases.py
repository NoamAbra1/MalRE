"""extract_child: a decoded payload becomes a child case with server-owned lineage.

The VM helpers are canned (FsTransport); what is tested is the orchestration: the
argv sequence, the lineage on both states, reuse, and every refusal.
"""

import json

import pytest

from core.runner import mcp_server
from core.runner.casedir import CaseManager
from core.runner.transport import LocalTransport, Result
from core.runner.vmtools import custom_step
from scripts import pending_decoders

from conftest import make_cfg

PARENT = "a" * 64
CHILD = "b" * 64


class _Fs(LocalTransport):
    def __init__(self):
        self.decode_out = {"sha256": CHILD, "source": {"transform": [{"xor": "ff"}]}}
        self.ran: list[list[str]] = []
        self.inspect = {"sha256": CHILD, "size": 64, "entropy": 5.5,
                        "starts_with_mz": False, "format": "sc64"}
        self.place = {"sha256": CHILD, "path": "x", "reused": False}

    def run(self, argv, *, timeout=None):
        self.ran.append(list(argv))
        joined = " ".join(argv)
        if "decode_blob.py" in joined:
            return Result(0, json.dumps(self.decode_out), "")
        if "child_helper.py" in joined and " inspect " in f" {joined} ":
            return Result(0, json.dumps(self.inspect), "")
        if "child_helper.py" in joined:
            return Result(0, json.dumps(self.place), "")
        return Result(0, "", "")


@pytest.fixture
def env(tmp_path):
    t = _Fs()
    mgr = CaseManager(t, str(tmp_path))
    parent = mgr.resolve_or_create(PARENT)
    t.write_text(parent.sample_path, "MZ parent")
    return t, mgr, parent


def _extract(env, **kw):
    t, mgr, _ = env
    args = {"format": "sc64", "length": 64, "offset": 0x100, "transforms": [{"xor": "ff"}]}
    args.update(kw)
    return mcp_server.op_extract_child(make_cfg(), t, mgr, PARENT, **args)


def test_extract_child_creates_the_child_case_and_links_both_ways(env):
    t, mgr, parent = env

    out = _extract(env, entry=0x10)

    assert out["ok"] is True
    child_case = mgr.resolve_or_create(CHILD)
    assert out["child"]["case"] == child_case.root.rsplit("/", 1)[1]
    child_state = mcp_server.op_read_state(t, mgr, CHILD)
    assert child_state["lineage"]["format"] == "sc64"
    assert child_state["lineage"]["entry"] == 0x10
    assert child_state["lineage"]["parent"]["sha256"] == PARENT
    assert child_state["lineage"]["parent"]["source"]["transforms"] == [{"xor": "ff"}]
    links = mcp_server.op_read_state(t, mgr, PARENT)["lineage"]["children"]
    assert [(c["sha256"], c["format"], c["method"]) for c in links] == [(CHILD, "sc64", "decode")]


def test_extract_child_lineage_records_the_custom_echo(env):
    t, mgr, _ = env
    source = "def decode(data, params):\n    return data\n"
    echo = {"custom": {"name": "ident", "source_sha256": "c" * 64, "params": {"k": 1}}}
    t.decode_out = {"sha256": CHILD, "source": {"transform": [echo]}}

    out = _extract(env, transforms=[{"custom": {"name": "ident", "source": source,
                                                "params": {"k": 1}}}])

    assert out["ok"] is True
    lineage = mcp_server.op_read_state(t, mgr, CHILD)["lineage"]
    assert lineage["parent"]["source"]["transforms"] == [echo]
    assert "source" not in lineage["parent"]["source"]["transforms"][0]["custom"]
    assert source not in json.dumps(mcp_server.op_read_state(t, mgr, PARENT))


def test_the_steps_run_in_order_decode_inspect_place(env):
    t, _mgr, parent = env
    _extract(env)
    helpers = [a[1].rsplit("/", 1)[1] for a in t.ran]
    assert helpers == ["decode_blob.py", "child_helper.py", "child_helper.py"]
    save = t.ran[0][t.ran[0].index("--save") + 1]
    assert save.startswith(f"{parent.root}/_incoming/") and save.endswith(".tmp")
    assert t.ran[1][2] == "inspect" and t.ran[1][3] == save
    assert t.ran[2][2] == "place" and t.ran[2][4].endswith(f"/sample/{CHILD}.bin")


def test_extracting_the_same_payload_twice_adds_no_duplicate_link(env):
    t, mgr, _ = env
    _extract(env)
    t.place = {"sha256": CHILD, "path": "x", "reused": True}

    out = _extract(env)

    assert out["ok"] is True and out["child"]["reused"] is True
    assert len(mcp_server.op_read_state(t, mgr, PARENT)["lineage"]["children"]) == 1


def test_a_second_parent_keeps_the_childs_first_parent(env, tmp_path):
    t, mgr, _ = env
    _extract(env)
    other = "c" * 64
    other_case = mgr.resolve_or_create(other)
    t.write_text(other_case.sample_path, "MZ other")

    out = mcp_server.op_extract_child(make_cfg(), t, mgr, other, format="sc64", length=64,
                                      offset=0)

    assert out["ok"] is True
    assert mcp_server.op_read_state(t, mgr, CHILD)["lineage"]["parent"]["sha256"] == PARENT
    assert mcp_server.op_read_state(t, mgr, other)["lineage"]["children"][0]["sha256"] == CHILD


def test_re_adopting_a_child_under_another_format_is_refused(env):
    t, mgr, _ = env
    _extract(env)
    t.inspect = {**t.inspect, "format": "sc32"}

    out = _extract(env, format="sc32")

    assert out["ok"] is False and "sc64" in out["error"]


def test_a_payload_that_decodes_back_to_its_ancestor_is_refused_and_the_lineage_kept(env):
    t, mgr, _ = env
    _extract(env)
    t.write_text(mgr.resolve_or_create(CHILD).sample_path, "sc")
    before = mcp_server.op_read_state(t, mgr, PARENT)["lineage"]
    t.decode_out = {**t.decode_out, "sha256": PARENT}
    t.inspect = {**t.inspect, "sha256": PARENT}

    out = mcp_server.op_extract_child(make_cfg(), t, mgr, CHILD, format="sc32", length=64,
                                      offset=0, transforms=[{"xor": "ff"}])

    assert out["ok"] is False and "cycle" in out["error"]
    assert mcp_server.op_read_state(t, mgr, PARENT)["lineage"] == before


def test_a_payload_equal_to_its_own_parent_is_refused(env):
    t, mgr, _ = env
    t.decode_out = {**t.decode_out, "sha256": PARENT}
    t.inspect = {**t.inspect, "sha256": PARENT}

    out = _extract(env)

    assert out["ok"] is False and "cycle" in out["error"]


def _existing_root(t, mgr, fmt="pe"):
    root = mgr.resolve_or_create(CHILD)
    state = mcp_server.op_read_state(t, mgr, CHILD)
    state["lineage"]["format"] = fmt
    mcp_server._write_state(t, root, state)


def test_an_existing_root_adopted_under_another_format_is_refused_and_unchanged(env):
    t, mgr, _ = env
    _existing_root(t, mgr)

    out = _extract(env, format="sc64")

    assert out["ok"] is False and "one format" in out["error"]
    lineage = mcp_server.op_read_state(t, mgr, CHILD)["lineage"]
    assert lineage["format"] == "pe" and lineage["parent"] is None


def test_an_existing_root_adopted_under_the_same_format_is_linked_both_ways(env):
    t, mgr, _ = env
    _existing_root(t, mgr)
    t.inspect = {**t.inspect, "format": "pe"}

    out = _extract(env, format="pe")

    assert out["ok"] is True
    lineage = mcp_server.op_read_state(t, mgr, CHILD)["lineage"]
    assert lineage["format"] == "pe" and lineage["parent"]["sha256"] == PARENT
    links = mcp_server.op_read_state(t, mgr, PARENT)["lineage"]["children"]
    assert [c["sha256"] for c in links] == [CHILD]


@pytest.mark.parametrize("entry", [64, 65])
def test_an_entry_at_or_past_the_end_of_the_child_is_refused_before_place(env, entry):
    t, _mgr, _ = env

    out = _extract(env, entry=entry)

    assert out["ok"] is False and "entry" in out["error"]
    assert not any("child_helper.py" in " ".join(a) and " place " in f" {' '.join(a)} "
                   for a in t.ran)


REFUSED = {
    "unknown format": {"format": "elf"},
    "entry on a pe": {"format": "pe", "entry": 4},
    "negative entry": {"entry": -1},
    "bool entry": {"entry": True},
    "bad chain": {"transforms": [{"rol": 9}]},
}


@pytest.mark.parametrize("kw", REFUSED.values(), ids=REFUSED)
def test_bad_arguments_run_nothing(env, kw):
    t, _mgr, _ = env
    out = _extract(env, **kw)
    assert out["ok"] is False
    assert not any("child_helper.py" in " ".join(a) for a in t.ran)


def test_a_helper_refusal_is_reported_and_no_case_is_linked(env):
    t, mgr, _ = env
    t.inspect = {"error": "ValueError: the payload is the sample itself"}

    out = _extract(env)

    assert out["ok"] is False and "sample itself" in out["error"]
    assert mcp_server.op_read_state(t, mgr, PARENT)["lineage"]["children"] == []


def test_a_missing_parent_sample_runs_nothing(env, tmp_path):
    t, mgr, _ = env
    out = mcp_server.op_extract_child(make_cfg(), t, mgr, "d" * 64, format="pe", length=4,
                                      offset=0)
    assert out["ok"] is False and t.ran == []


def test_a_shellcode_parent_takes_offset_not_va(env):
    t, mgr, _ = env
    _extract(env)
    child_case = mgr.resolve_or_create(CHILD)
    t.write_text(child_case.sample_path, "shellcode")

    out = mcp_server.op_extract_child(make_cfg(), t, mgr, CHILD, format="sc32", length=4,
                                      va=0x401000)

    assert out["ok"] is False and "offset" in out["error"]


@pytest.mark.parametrize("tool", ["extract_child", "upx_unpack"])
def test_the_writing_tools_need_the_analysts_approval(tool):
    # The prefix is derived from the adapter configs, so renaming the plugin or a
    # server without updating the ask lists fails here instead of auto-approving.
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    cc = root / "adapters" / "claude-code"
    plugin = json.loads((cc / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))["name"]
    (server,) = json.loads((cc / ".mcp.json").read_text(encoding="utf-8"))["mcpServers"]
    settings = json.loads((root / "config" / "settings.example.json").read_text(encoding="utf-8"))
    assert f"mcp__plugin_{plugin}_{server}__{tool}" in settings["permissions"]["ask"]
    oc = json.loads((root / "adapters" / "opencode" / "opencode.json").read_text(encoding="utf-8"))
    (oc_server,) = oc["mcp"]
    assert oc["permission"][f"{oc_server}_{tool}"] == "ask"


@pytest.mark.parametrize("bad", ["../x", "b" * 63, "B" * 64, "b" * 65], ids=["traversal", "short", "upper", "long"])
def test_a_malformed_inspect_sha_creates_no_case_and_runs_no_place(env, bad):
    t, mgr, _ = env
    t.inspect = {**t.inspect, "sha256": bad}

    out = _extract(env)

    assert out["ok"] is False
    assert not any(" place " in f" {' '.join(a)} " for a in t.ran)
    assert mcp_server.op_read_state(t, mgr, PARENT)["lineage"]["children"] == []


def test_a_place_reporting_a_different_sha_is_refused_and_links_nothing(env):
    t, mgr, _ = env
    t.place = {"sha256": "e" * 64, "path": "x", "reused": False}

    out = _extract(env)

    assert out["ok"] is False and "sha256" in out["error"]
    assert mcp_server.op_read_state(t, mgr, PARENT)["lineage"]["children"] == []


@pytest.mark.parametrize("out", [{"sha256": CHILD}, {"sha256": CHILD, "source": {"transform": "xor"}},
                                 {"sha256": CHILD, "source": []}],
                         ids=["no source", "transform not a list", "source not a dict"])
def test_decode_output_without_a_transform_list_is_refused_cleanly(env, out):
    t, mgr, _ = env
    t.decode_out = out

    res = _extract(env)

    assert res["ok"] is False and "transform" in res["error"]
    assert not any("child_helper.py" in " ".join(a) for a in t.ran)
    assert mcp_server.op_read_state(t, mgr, PARENT)["lineage"]["children"] == []


class _UpxFs(_Fs):
    def __init__(self, upx_rc=0):
        super().__init__()
        self.upx_rc = upx_rc
        self.inspect = {**self.inspect, "format": "pe", "starts_with_mz": True}

    def run(self, argv, *, timeout=None):
        if "upx" in argv[0].lower():
            self.ran.append(list(argv))
            out = "Ultimate Packer for eXecutables\n  Unpacked 1 file."
            return Result(self.upx_rc, out, "" if self.upx_rc == 0 else "NotPackableException")
        return super().run(argv, timeout=timeout)


@pytest.fixture
def upx_env(tmp_path):
    t = _UpxFs()
    mgr = CaseManager(t, str(tmp_path))
    parent = mgr.resolve_or_create(PARENT)
    t.write_text(parent.sample_path, "MZ packed")
    return t, mgr, parent


def test_upx_unpack_adopts_the_output_as_a_pe_child(upx_env):
    t, mgr, parent = upx_env

    out = mcp_server.op_upx_unpack(make_cfg(), t, mgr, PARENT)

    assert out["ok"] is True and out["child"]["format"] == "pe"
    assert t.ran[0][:3] == ["upx.exe", "-d", "-o"]
    assert t.ran[0][3].startswith(f"{parent.root}/_incoming/")
    link = mcp_server.op_read_state(t, mgr, PARENT)["lineage"]["children"][0]
    assert (link["method"], link["source"]) == (
        "upx", {"va": None, "offset": None, "length": None, "transforms": []})


def test_a_sample_upx_cannot_unpack_is_an_error_with_upxs_reason(upx_env):
    t, mgr, _ = upx_env
    t.upx_rc = 2
    out = mcp_server.op_upx_unpack(make_cfg(), t, mgr, PARENT)
    assert out["ok"] is False and "NotPackableException" in out["error"]
    assert len(t.ran) == 1


def test_upx_refuses_a_shellcode_sample(upx_env):
    t, mgr, _ = upx_env
    mcp_server.op_extract_child(make_cfg(), t, mgr, PARENT, format="sc64", length=4, offset=0)
    t.write_text(mgr.resolve_or_create(CHILD).sample_path, "shellcode")
    out = mcp_server.op_upx_unpack(make_cfg(), t, mgr, CHILD)
    assert out["ok"] is False and "PE" in out["error"]


def _link(t, mgr, parent_sha, child_sha, fmt="sc64"):
    """Write a lineage link directly, as extract_child would."""
    parent_case = mgr.resolve_or_create(parent_sha)
    child_case = mgr.resolve_or_create(child_sha)
    ps = mcp_server.op_read_state(t, mgr, parent_sha)
    ps["lineage"]["children"].append({"sha256": child_sha, "case": child_case.root.rsplit("/", 1)[1],
                                      "format": fmt, "method": "decode", "source": {}})
    mcp_server._write_state(t, parent_case, ps)
    cs = mcp_server.op_read_state(t, mgr, child_sha)
    if cs["lineage"]["parent"] is None:
        cs["lineage"].update({"format": fmt, "parent": {
            "sha256": parent_sha, "case": parent_case.root.rsplit("/", 1)[1],
            "method": "decode", "source": {}}})
        mcp_server._write_state(t, child_case, cs)


def test_benign_is_refused_while_a_layer_has_no_verdict(env):
    t, mgr, _ = env
    _link(t, mgr, PARENT, CHILD)
    mcp_server.op_update_state(t, mgr, PARENT, {"verdict": {"label": "BENIGN", "confidence": "low"}})

    with pytest.raises(ValueError, match="no verdict"):
        mcp_server.op_write_report(t, mgr, PARENT, "# report\n")

    assert not t.exists(mgr.resolve_or_create(PARENT).report_md)
    assert mcp_server.op_read_state(t, mgr, PARENT)["current_stage"] != "COMPLETE"


def test_malicious_is_written_and_names_the_unanalyzed_layer(env):
    t, mgr, _ = env
    _link(t, mgr, PARENT, CHILD)
    mcp_server.op_update_state(t, mgr, PARENT, {"verdict": {
        "label": "MALICIOUS", "confidence": "high", "anchors": ["a", "b"]}})

    out = mcp_server.op_write_report(t, mgr, PARENT, "- **Verdict**: MALICIOUS\n")

    assert out["unanalyzed_children"] == [mgr.resolve_or_create(CHILD).root.rsplit("/", 1)[1]]


def test_benign_is_accepted_once_every_layer_has_a_verdict(env):
    t, mgr, _ = env
    _link(t, mgr, PARENT, CHILD)
    mcp_server.op_update_state(t, mgr, CHILD, {"verdict": {"label": "BENIGN", "confidence": "low"}})
    mcp_server.op_update_state(t, mgr, PARENT, {"verdict": {"label": "BENIGN", "confidence": "low"}})

    out = mcp_server.op_write_report(t, mgr, PARENT, "- **Verdict**: BENIGN\n")

    assert out["unanalyzed_children"] == []


def test_an_ioc_found_only_in_a_child_layer_is_verified(env):
    # The parent's report covers the chain, so a C2 recovered from the decoded
    # payload is evidence even though the parent's own logs never saw it.
    t, mgr, _ = env
    _link(t, mgr, PARENT, CHILD)
    child = mgr.resolve_or_create(CHILD)
    t.makedirs(child.tool_logs)
    t.write_text(f"{child.tool_logs}/floss.txt", "http://evil.com/gate.php\n")
    mcp_server.op_update_state(t, mgr, PARENT, {"verdict": {
        "label": "MALICIOUS", "confidence": "high", "anchors": ["a", "b"]}})

    out = mcp_server.op_write_report(
        t, mgr, PARENT, "- **Verdict**: MALICIOUS\nC2: hxxp://evil[.]com/gate.php\n")

    assert "warnings" not in out


def test_a_grandchild_counts_as_a_layer(env):
    t, mgr, _ = env
    grand = "e" * 64
    _link(t, mgr, PARENT, CHILD)
    _link(t, mgr, CHILD, grand)
    mcp_server.op_update_state(t, mgr, CHILD, {"verdict": {"label": "BENIGN", "confidence": "low"}})
    mcp_server.op_update_state(t, mgr, PARENT, {"verdict": {"label": "BENIGN", "confidence": "low"}})

    with pytest.raises(ValueError, match=grand[:12]):
        mcp_server.op_write_report(t, mgr, PARENT, "# report\n")


def test_a_lineage_cycle_does_not_hang(env):
    t, mgr, _ = env
    _link(t, mgr, PARENT, CHILD)
    _link(t, mgr, CHILD, PARENT)
    assert [d["sha256"] for d in mcp_server._descendants(t, mgr, PARENT)] == [CHILD]


def test_pull_report_pulls_every_layer_and_warns_on_one_without_a_verdict(env, tmp_path):
    t, mgr, _ = env
    _link(t, mgr, PARENT, CHILD)
    child_case = mgr.resolve_or_create(CHILD)
    t.write_text(f"{child_case.tool_logs}/strings_raw.txt", "x")

    out = mcp_server.op_pull_report(t, mgr, str(tmp_path / "host"), PARENT)

    assert [c["sha256"] for c in out["children"]] == [CHILD]
    assert out["children"][0]["pulled"] >= 1
    assert (tmp_path / "host" / child_case.root.rsplit("/", 1)[1] / "tool-logs" / "strings_raw.txt").exists()
    assert any("no verdict" in w for w in out["warnings"])


def test_a_child_with_a_verdict_is_finished_without_its_own_report(env, tmp_path):
    t, mgr, _ = env
    _link(t, mgr, PARENT, CHILD)
    mcp_server.op_update_state(t, mgr, CHILD, {"verdict": {"label": "SUSPICIOUS", "confidence": "low"}})

    out = mcp_server.op_pull_report(t, mgr, str(tmp_path / "host"), CHILD)

    assert not any(w.startswith("current_stage") for w in out["warnings"])


def _custom_decode_in(t, case):
    src = "def decode(data, params):\n    return data\n"
    spec = {"steps": [{"custom": {"name": "unfold", "source": src, "params": {}}}],
            "ranges": [{"length": 4}]}
    t.write_text(f"{case.tool_logs}/decode_spec_0123456789abcdef.json", json.dumps(spec))
    t.write_text(f"{case.tool_logs}/decode_blob_0123456789abcdef.json",
                 json.dumps({"sha256": "ab" * 32}))
    return custom_step.source_sha256(src)[:12]


def test_parent_report_lint_flags_a_custom_decoder_run_in_a_child_case(env):
    t, mgr, _ = env
    _link(t, mgr, PARENT, CHILD)
    prefix = _custom_decode_in(t, mgr.resolve_or_create(CHILD))
    mcp_server.op_update_state(t, mgr, PARENT, {"verdict": {"label": "SUSPICIOUS", "confidence": "low"}})

    out = mcp_server.op_write_report(t, mgr, PARENT, "# report\n- **Verdict**: SUSPICIOUS\n")

    assert any(prefix in w and "run-written" in w for w in out.get("warnings", []))


def test_pull_report_pulls_child_roots_so_their_custom_decoders_are_queued(env, tmp_path, monkeypatch):
    t, mgr, parent = env
    _link(t, mgr, PARENT, CHILD)
    child_case = mgr.resolve_or_create(CHILD)
    _custom_decode_in(t, child_case)
    roots = []
    real_pull = t.pull_artifacts
    monkeypatch.setattr(t, "pull_artifacts",
                        lambda root, dest, **kw: roots.append(root) or real_pull(root, dest, **kw))

    mcp_server.op_pull_report(t, mgr, str(tmp_path / "host"), PARENT)

    assert roots == [parent.root, child_case.root]
    [entry] = pending_decoders.collect(tmp_path / "host")
    assert entry["cases"] == [child_case.root.rsplit("/", 1)[1]]
