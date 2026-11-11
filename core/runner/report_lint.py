"""Deterministic checks on a rendered report against the case it reports on (audit W6).

write_report refuses a report that contradicts the state (`refusals`) and warns,
without refusing, about IOCs no tool produced (`unverified`) and network
indicators the template says to defang (`undefanged`). An IOC can be assembled
by hand from pieces no single artifact holds, so provenance is a warning.
"""

from __future__ import annotations

import re

_VERDICT_LINE = re.compile(r"\*\*Verdict\*\*\s*:\s*\[?\s*(MALICIOUS|SUSPICIOUS|BENIGN)\b", re.I)
_FENCE = re.compile(r"```([^\n`]*)\n(.*?)```", re.S)
# The template's defanging is what marks a network indicator: an undefanged
# dotted name is prose (functions.json, System.IO).
_DEFANGED = re.compile(r"\S*(?:\[\.\]|\[:\]|\[://\]|hxxps?)\S*", re.I)
_REFANG = ((re.compile(r"hxxp", re.I), "http"), (re.compile(r"\[://\]"), "://"),
           (re.compile(r"\[\.\]"), "."), (re.compile(r"\[:\]"), ":"))
_EDGE = "`*_'\"()<>[],;:.|"
_OCTET = r"(?:25[0-5]|2[0-4]\d|1?\d?\d)"
_IPV4 = re.compile(rf"(?<![\d.]){_OCTET}(?:\.{_OCTET}){{3}}(?![\d.])")
_HASH = re.compile(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})(?![0-9a-fA-F])")
_URL = re.compile(r"https?://[^\s`'\"<>)]+", re.I)


def _normalized_rule(text: str) -> str:
    return "\n".join(line.rstrip() for line in text.strip().splitlines() if line.strip())


def refusals(markdown: str, state: dict) -> list[str]:
    problems: list[str] = []
    label = state["verdict"]["label"]
    found = _VERDICT_LINE.search(markdown)
    if not found:
        problems.append(f"the report has no '**Verdict**: {label}' line")
    elif found.group(1).upper() != label:
        problems.append(f"the report's verdict is {found.group(1).upper()} but the state's "
                        f"verdict.label is {label}")

    if label == "BENIGN":
        problems += [f"BENIGN while the hypothesis '{h.get('title') or '<untitled>'}' is "
                     f"still open: that is 'not yet analyzed', so the verdict is "
                     f"SUSPICIOUS with the gap named"
                     for h in state.get("hypotheses") or []
                     if isinstance(h, dict) and h.get("status", "open") == "open"]

    tested = _normalized_rule(state["yara_rule"]["text"])
    for lang, body in _FENCE.findall(markdown):
        if lang.strip().lower() not in ("yara", "yar"):
            continue
        if not tested:
            problems.append("the report carries a YARA rule that was never tested: run "
                            "yara_test and persist its result as yara_rule")
        elif _normalized_rule(body) != tested:
            problems.append("a YARA block in the report differs from the rule yara_test "
                            "ran (yara_rule.text); publish the tested rule, or re-test the edit")
    return problems


def _refang(token: str) -> str:
    for pattern, plain in _REFANG:
        token = pattern.sub(plain, token)
    return token


def iocs(markdown: str) -> list[str]:
    found = {_refang(t.strip(_EDGE)).lower() for t in _DEFANGED.findall(markdown)}
    found |= set(_IPV4.findall(markdown))
    found |= {h.lower() for h in _HASH.findall(markdown)}
    return sorted(f for f in found if f)


def unverified(markdown: str, corpus: str) -> list[str]:
    """The report's IOCs absent from `corpus`, which the caller lowercases."""
    return [ioc for ioc in iocs(markdown) if ioc not in corpus]


def undefanged(markdown: str) -> list[str]:
    prose = _FENCE.sub("", markdown)
    found = [u.rstrip(_EDGE) for u in _URL.findall(prose)]
    found += [ip for ip in _IPV4.findall(prose) if ip not in " ".join(found)]
    return list(dict.fromkeys(found))


def unnamed_custom_decoders(markdown: str, decoders: list[dict]) -> list[str]:
    """The source_sha256[:12] of each run-written decoder the report never names."""
    prefixes = dict.fromkeys(d["source_sha256"][:12] for d in decoders)
    return [p for p in prefixes if p not in markdown]
