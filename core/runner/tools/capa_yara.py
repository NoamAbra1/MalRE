"""CAPA (capability detection) and YARA (rule matching) wrappers.

Runs ``capa -j`` and ``yara -s -m`` on the VM as static analysis tools (never
executes the sample). Produces a state patch with MITRE ATT&CK mappings from
capa, capa's MBC (Malware Behavior Catalog) mappings, and matched YARA rule
names.

Wrapper contract:
  * ``build_capa_argv(cfg, sample_path) -> list[str]``  — pure; passes validate.
  * ``build_yara_argv(cfg, sample_path) -> list[str]``  — pure; passes validate.
  * ``parse_capa(stdout) -> dict``                       — pure; tested with synthetic input.
  * ``parse_yara(stdout) -> list[dict]``                 - pure; tested with synthetic input.
  * ``run(cfg, transport, case, sample_path) -> dict``   — orchestration.
"""

from __future__ import annotations

import json
import re

from .. import runner


# Case 011: a string rule matched thousands of times and its "matches" were 99%
# of a 40 MB capa_raw.json. Fifty is more call sites than anyone reads and more
# than ghidra_function needs as a handoff.
MAX_MATCHES_PER_RULE = 50


def build_capa_argv(cfg, sample_path: str, sample_format: str = "pe") -> list[str]:
    if sample_format == "pe":
        return [cfg.paths.tools["capa"], "-j", sample_path]
    return [cfg.paths.tools["capa"], "-j", "-f", sample_format, sample_path]


def cap_matches(stdout: str, limit: int = MAX_MATCHES_PER_RULE) -> str:
    """capa's JSON with each rule's "matches" cut to *limit*, the count of the
    dropped ones recorded beside them as "matches_truncated". Anything that is
    not capa JSON is returned untouched, so the raw log still shows the error."""
    try:
        data = json.loads(stdout)
    except ValueError:
        return stdout
    rules = data.get("rules") if isinstance(data, dict) else None
    if not isinstance(rules, dict):
        return stdout
    for rule in rules.values():
        matches = rule.get("matches") if isinstance(rule, dict) else None
        if isinstance(matches, list) and len(matches) > limit:
            rule["matches_truncated"] = len(matches) - limit
            rule["matches"] = matches[:limit]
    return json.dumps(data)


def build_yara_argv(cfg, sample_path: str) -> list[str]:
    # Scan the index file, not the bare directory: YARA takes a rules FILE, and
    # index.yar `include`s the third-party sets. Includes resolve relative to it.
    #
    # -s prints each matched string with its file offset, the only handoff the
    # pipeline has into decode_blob; -m prints rule metadata, where the bundled
    # rules declare the severity rank.py weights. Without both, a match is a bare
    # rule name. -r (recurse into directories) was a no-op on a single file.
    rules = f"{cfg.paths.vm_yara_rules}/index.yar"
    return [cfg.paths.tools["yara"], "-s", "-m", rules, sample_path]


def _split_bracket_id(entry: str) -> tuple[str, str] | None:
    """("[B0001.001]" trailer, everything before it) from a capa mapping string.

    Both mapping shapes capa emits put the id in a trailing bracket and the
    "::"-joined names before it, and both parsers carried a byte-identical copy
    of this. `rfind`, not `find`: a technique name may itself contain a bracket.
    """
    bracket_start = entry.rfind("[")
    bracket_end = entry.rfind("]")
    if bracket_start == -1 or bracket_end == -1:
        return None
    return entry[bracket_start + 1 : bracket_end].strip(), entry[:bracket_start].strip()


def _parse_attack_entry(entry, rule_name: str) -> dict | None:
    """Parse one ATT&CK entry from a capa rule.

    capa emits ATT&CK entries in two formats depending on version:
      - String: "Defense Evasion::Deobfuscate/Decode Files or Information [T1140]"
      - Object: {"tactic": "...", "technique": "...", "id": "T1140"}
    Returns None if the entry cannot be parsed into a meaningful mapping.
    """
    if isinstance(entry, str):
        # Format: "Tactic::Technique Name [TXXXX]" (subtechnique: [TXXXX.YYY])
        split = _split_bracket_id(entry)
        if split is None:
            return None
        technique_id, prefix = split
        if "::" in prefix:
            tactic, technique_name = prefix.split("::", 1)
        else:
            tactic = ""
            technique_name = prefix
        return {
            "tactic": tactic.strip(),
            "technique_id": technique_id,
            "technique_name": technique_name.strip(),
            "artifact": rule_name,
        }

    if isinstance(entry, dict):
        # Object form: keys are "tactic", "technique" (or "technique_name"), "id"
        technique_id = entry.get("id", "")
        tactic = entry.get("tactic", "")
        technique_name = entry.get("technique") or entry.get("technique_name", "")
        if not technique_id:
            return None
        return {
            "tactic": tactic,
            "technique_id": technique_id,
            "technique_name": technique_name,
            "artifact": rule_name,
        }

    return None


def _parse_mbc_entry(entry, rule_name: str) -> dict | None:
    """Parse one MBC (Malware Behavior Catalog) entry from a capa rule.

    Mirrors _parse_attack_entry's two shapes:
      - String: "Objective::Behavior::Method [B0001.001]"
      - Object: {"objective": "...", "behavior": "...", "method": "...", "id": "..."}
    Returns None if the entry cannot be parsed into a meaningful mapping.
    """
    if isinstance(entry, str):
        split = _split_bracket_id(entry)
        if split is None:
            return None
        mbc_id, prefix = split
        # str.split never returns an empty list, so parts[0] always exists - the
        # `if len(parts) > 0 else ""` this replaces could not be reached.
        parts = prefix.split("::", 2)
        objective = parts[0].strip()
        behavior = parts[1].strip() if len(parts) > 1 else ""
        return {
            "objective": objective,
            "behavior": behavior,
            "id": mbc_id,
            "artifact": rule_name,
        }

    if isinstance(entry, dict):
        mbc_id = entry.get("id", "")
        objective = entry.get("objective", "")
        behavior = entry.get("behavior", "")
        if not mbc_id:
            return None
        return {
            "objective": objective,
            "behavior": behavior,
            "id": mbc_id,
            "artifact": rule_name,
        }

    return None


def _match_addresses(matches) -> list[str]:
    """Absolute VAs from capa's "matches", hex, in the form ghidra_function takes.

    Each entry is a [location, match-tree] pair. Only "absolute" locations are
    kept: a file-scoped rule matches with no address, and a capa_matches entry
    whose address list is empty is a navigation aid that navigates nowhere.
    """
    addresses: list[str] = []
    for entry in matches:
        if not isinstance(entry, (list, tuple)) or not entry:
            continue
        location = entry[0]
        if not isinstance(location, dict) or location.get("type") != "absolute":
            continue
        value = location.get("value")
        if isinstance(value, int) and not isinstance(value, bool):
            addresses.append(hex(value))
    return list(dict.fromkeys(addresses))


_LIMITATION_NAMESPACE = "internal/limitation"


def parse_capa(stdout: str) -> dict:
    """Parse capa's JSON output (-j flag).

    capa JSON structure:
      {
        "rules": {
          "<rule_name>": {
            "meta": {
              "att&ck": [...],   # older capa versions
              "attack":  [...],  # newer capa versions
              "namespace": "..."
            }
          }
        }
      }

    Returns a schema-shaped patch: everything sits under "indicators" -
    mitre_attack_mappings, capa_capabilities (rule namespaces, falling back to rule
    names), mbc_mappings ({objective, behavior, id, artifact} from "mbc" meta), and
    capa_matches ({rule, namespace, addresses} from the sibling "matches" key,
    which holds [location, match-tree] pairs).
    Rules under internal/limitation are not capabilities: they become a
    top-level critical_alerts entry instead.
    On JSON parse failure returns empty mappings rather than raising.
    """
    try:
        data = json.loads(stdout)
    except ValueError:  # json.JSONDecodeError subclasses ValueError
        return {
            "indicators": {
                "mitre_attack_mappings": [],
                "capa_capabilities": [],
                "mbc_mappings": [],
                "capa_matches": [],
            }
        }

    rules = data.get("rules", {})
    limitations: list[str] = []
    mappings: list[dict] = []
    mbc_mappings: list[dict] = []
    capabilities: list[str] = []
    capa_matches: list[dict] = []

    for rule_name, rule_data in rules.items():
        meta = rule_data.get("meta", {})

        namespace = meta.get("namespace", "")
        # capa's own "I could not see this file" rules. With -j capa keeps going
        # instead of stopping, so a packed stub's near-empty output would read as
        # a sample with few capabilities.
        if namespace.startswith(_LIMITATION_NAMESPACE):
            limitations.append(rule_name)
            continue

        # Collect capability label — prefer namespace, fall back to rule name.
        capabilities.append(namespace if namespace else rule_name)

        # ATT&CK entries appear under "att&ck" (older) or "attack" (newer).
        attack_entries = meta.get("att&ck") or meta.get("attack") or []
        for entry in attack_entries:
            mapping = _parse_attack_entry(entry, rule_name)
            if mapping is not None:
                mappings.append(mapping)

        for entry in meta.get("mbc") or []:
            mbc_mapping = _parse_mbc_entry(entry, rule_name)
            if mbc_mapping is not None:
                mbc_mappings.append(mbc_mapping)

        addresses = _match_addresses(rule_data.get("matches") or [])
        if addresses:
            capa_matches.append(
                {"rule": rule_name, "namespace": namespace, "addresses": addresses}
            )

    patch = {
        "indicators": {
            "mitre_attack_mappings": mappings,
            "capa_capabilities": capabilities,
            "mbc_mappings": mbc_mappings,
            "capa_matches": capa_matches,
        }
    }
    if limitations:
        patch["critical_alerts"] = [
            f"capa reports a file limitation ({'; '.join(limitations)}): it analyzed "
            f"only the code it could see, which for a packed, installer or wrapped "
            f"sample is the stub. Absent capabilities here are NOT evidence of "
            f"absence - recover the payload (upx_unpack / extract_child) and run "
            f"capa_yara_scan on the child."
        ]
    return patch


_YARA_META_RE = re.compile(r"^(\S+)\s+\[(.*?)\]\s")
_YARA_SEVERITY_RE = re.compile(r'\bseverity\s*=\s*"([^"]*)"')
_YARA_STRING_RE = re.compile(r"^0x([0-9a-fA-F]+):(\$[\w*]*)?")


def parse_yara(stdout: str, limit: int = MAX_MATCHES_PER_RULE) -> list[dict]:
    """Parse ``yara -s -m`` text output into {rule, severity, offsets,
    identifiers, offsets_truncated} records.

    With -m a header line is ``RULE [key="v",...] /path/to/file``; without it,
    ``RULE /path/to/file``. With -s each header is followed by match lines
    ``0xOFFSET:$identifier: <matched bytes>``, which belong to the header above
    them. Sorted by rule name; blank lines ignored.

    ``identifiers[i]`` is the ``$string`` that matched at ``offsets[i]``. Both are
    cut to *limit* per rule, the cap capa's matches get, and the dropped count is
    kept in ``offsets_truncated``.

    Plain output (neither flag) still parses, so an older log or a hand-run yara
    reads back as rules with no severity and no offsets.
    """
    found: dict[str, dict] = {}
    current: dict | None = None

    for line in stdout.splitlines():
        stripped = line.strip()
        if not stripped:
            continue

        offset = _YARA_STRING_RE.match(stripped)
        if offset is not None:
            # A match line belongs to the rule header above it. One with no header
            # is malformed output, not a rule - drop it rather than invent one.
            if current is None:
                continue
            if len(current["offsets"]) < limit:
                current["offsets"].append(int(offset.group(1), 16))
                current["identifiers"].append(offset.group(2) or "")
            else:
                current["offsets_truncated"] += 1
            continue

        meta = _YARA_META_RE.match(stripped)
        if meta is not None:
            rule_name = meta.group(1)
            match = _YARA_SEVERITY_RE.search(meta.group(2))
            severity = match.group(1) if match else ""
        else:
            rule_name = stripped.split()[0]
            severity = ""

        current = found.setdefault(
            rule_name,
            {"rule": rule_name, "severity": severity, "offsets": [], "identifiers": [],
             "offsets_truncated": 0},
        )
        if severity and not current["severity"]:
            current["severity"] = severity

    return [found[name] for name in sorted(found)]


def run(cfg, transport, case, sample_path: str, sample_format: str = "pe") -> dict:
    capa_res = runner.run_tool(
        cfg, transport, "capa", build_capa_argv(cfg, sample_path, sample_format), sample_path
    )
    capa_out = cap_matches(capa_res.stdout)
    transport.write_text(f"{case.tool_logs}/capa_raw.json", capa_out)

    # empty_ok: no matching rule is an empty stdout and exit 0.
    yara_res = runner.run_tool(
        cfg, transport, "yara", build_yara_argv(cfg, sample_path), sample_path,
        empty_ok=True,
    )
    transport.write_text(f"{case.tool_logs}/yara_raw.txt", yara_res.stdout)

    capa_patch = parse_capa(capa_out)
    yara_matches = parse_yara(yara_res.stdout)

    patch = {
        "indicators": {**capa_patch["indicators"], "yara_matches": yara_matches},
    }
    if capa_patch.get("critical_alerts"):
        patch["critical_alerts"] = capa_patch["critical_alerts"]
    transport.write_text(f"{case.tool_logs}/capa_yara_parsed.json", json.dumps(patch, indent=2))
    return patch
