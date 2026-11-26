"""Weighted signal ranking for the supervisor's priority queue.

Turns the raw indicators collected by the tool wrappers into a scored, ordered
list so the deep-analysis phase looks at the most dangerous evidence first.
Scores are heuristic and deliberately coarse — they order attention, they are
not a verdict.

Capability weights (higher = look first):
  persistence / kernel-driver ... 5
  process_injection / network / keylogging ... 4
  credential_access / collection ... 4
  discovery / ipc ... 3
  anti_analysis / crypto ... 3

A capability gets a +2 corroboration bonus when capa independently flagged it,
matched by keyword against capa's namespaces, its ATT&CK technique text and its
MBC behaviour text. One corpus, one bonus: three descriptions of one capa finding
are still one finding.

Beyond capabilities, the queue carries packing, an unverified signature, an
anomalous section, a YARA match, a C2 indicator (URL, IP or scheme-less domain),
and any command, registry, mutex, named-pipe or User-Agent string found.
Everything the state holds that bears on what to look at first should be able to
reach it.

An indicator FLOSS recovered from an obfuscation routine scores +1 over the same
one found in plaintext: the sample went to the trouble of hiding it.

A URL, IP or domain under a known vendor or CA domain is demoted rather than
suppressed - ordinary in a Windows binary, but living-off-the-land C2 through
vendor infrastructure is real, so the analyst still gets to tier it. A
deobfuscated one is exempt: a hidden Microsoft URL is not noise.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass

from ._rank_weights import WEIGHTS as _WEIGHTS

# Keywords used to decide whether capa corroborates a capability.
_CAPA_KEYWORDS: dict[str, tuple[str, ...]] = {
    "persistence": ("persist", "service", "registry-run", "autorun"),
    "kernel_driver": ("driver", "kernel"),
    "process_injection": ("inject", "hollow", "remote-thread"),
    "network": ("network", "communicat", "http", "c2", "socket", "download"),
    "keylogging": ("keylog", "capture", "keyboard"),
    "credential_access": ("credential", "token", "lsass"),
    "collection": ("capture", "screenshot", "clipboard", "hook"),
    "discovery": ("enumerate", "discovery", "snapshot"),
    "ipc": ("pipe", "mutex", "ipc"),
    "anti_analysis": ("anti", "debug", "evasion", "vm-detect", "sandbox"),
    "crypto": ("crypto", "encrypt", "decrypt", "hash"),
    "memory_manipulation": ("allocate", "memory", "rwx", "protect"),
    "managed_loader": ("assembly", "reflect", "manifest", "clr", "dotnet"),
    "execution": ("execute", "create-process", "process/create", "shell", "command"),
    "dynamic_resolution": ("resolve", "getprocaddress", "load-library", "linking"),
    "file_manipulation": ("file", "write-file", "create-file", "filesystem"),
}

# Registrable domains whose presence in a Windows binary is ordinary. Matched on
# the registrable suffix, never as a substring: "microsoft.com.evil.top" is the
# attack, not the vendor, and a substring test would demote the one indicator
# that matters most.
#
# DEMOTED, never suppressed. Living-off-the-land C2 through a vendor domain is
# real, and an indicator the ranker hides is an indicator the report cannot
# tier. Observed live: real notepad.exe yields three go.microsoft.com URLs and
# winhttp.dll two more, and they sorted above everything else in the queue.
#
# ponytail: a fixed list of the vendors that actually appear in Windows
# binaries. Extend it when a case shows a new one rather than reaching for a
# public-suffix library - this is a noise floor, not an allowlist.
_VENDOR_DOMAINS = frozenset({
    "microsoft.com", "windows.com", "windowsupdate.com", "msftconnecttest.com",
    "msftncsi.com", "live.com", "msn.com", "office.com", "azure.com",
    # nexus.passport.com came out of real winhttp.dll strings, which is the
    # documented trigger for extending this list: a case showed it.
    "passport.com",
    "verisign.com", "digicert.com", "globalsign.com", "entrust.net",
    "sectigo.com", "usertrust.com", "comodoca.com", "symcb.com", "symcd.com",
    "thawte.com", "geotrust.com", "letsencrypt.org", "sectigo.net",
    "w3.org", "oasis-open.org", "ietf.org", "xmlsoap.org",
})
_VENDOR_C2_WEIGHT = 2

_CAPA_BONUS = 2
_YARA_WEIGHT = 3
_C2_WEIGHT = 4

# Packing is arguably the strongest single triage signal, and it carried no
# weight at all: a UPX-packed dropper ranked exactly like a plain one.
_PACKING_WEIGHT = 5

# A binary carrying a signature that does not verify is a deliberate act - the
# report template's "Spoofed" case. An unsigned one is the default state of most
# software, malicious or not, so it stays visible and stays last.
_SIGNATURE_INVALID_WEIGHT = 4
_UNSIGNED_WEIGHT = 2

# A high-entropy section is a packed or encrypted payload. An odd section name on
# its own is weak - Go and MSVC binaries carry several.
_HIGH_ENTROPY_SECTION_WEIGHT = 4
_ODD_SECTION_WEIGHT = 2
_SECTION_ENTROPY_THRESHOLD = 7.2

# Weaker than a C2 indicator, stronger than nothing - which is what they scored.
_STRING_ARTIFACT_WEIGHT = 3

# Resolving an API by name at runtime instead of importing it is a deliberate act
# of hiding, so it must not score the same as declaring it in the import table.
_DYNAMIC_RESOLUTION_BONUS = 1

# An indicator that surfaced only after FLOSS decoded an obfuscation routine is
# almost never a false positive; the same string in plaintext often is. The
# provenance was computed and discarded, so both used to score identically.
_DEOBFUSCATED_BONUS = 1

# The bundled rules declare severity in their meta; the vendored third-party sets
# do not. An unknown or absent severity keeps the old flat weight rather than
# being guessed at downward - most matches have none, and demoting them all would
# be a bigger change than the one this table is making.
_YARA_SEVERITY_WEIGHT: dict[str, int] = {"high": 4, "medium": 3, "low": 2}

# Offsets cited in one YARA rationale; the full list stays in yara_matches.
_RATIONALE_OFFSETS = 5

# Score a capability drops to when Ghidra's xrefs show only runtime/stdlib code calls
# it. Not zero: it stays visible for an analyst who wants to double-check, just last.
_STDLIB_ONLY_SCORE = 1

# Callers that are the language runtime or its standard library rather than the
# sample's own code. Go statically links its stdlib into the binary, so the import
# table lists APIs the author never used - on the first live sample this put
# process_injection at the top of the queue from SetThreadContext, referenced only by
# runtime.preemptM (goroutine preemption). Prefix-matched against Ghidra function names.
_STDLIB_CALLER_PREFIXES: tuple[str, ...] = (
    "archive/", "bufio.", "bytes.", "compress/", "container/", "context.",
    "crypto.", "crypto/", "database/", "embed.", "encoding.", "encoding/",
    "errors.", "expvar.", "flag.", "fmt.", "go/", "hash.", "hash/", "html.",
    "html/", "image.", "image/", "index/", "internal/", "io.", "io/", "log.",
    "log/", "maps.", "math.", "math/", "mime.", "mime/", "net.", "net/", "os.",
    "os/", "path.", "path/", "plugin.", "reflect.", "regexp.", "regexp/",
    "runtime.", "runtime/", "slices.", "sort.", "strconv.", "strings.",
    "sync.", "sync/", "syscall.", "syscall/", "testing.", "testing/", "text/",
    "time.", "unicode.", "unicode/", "unsafe.", "vendor/",
)


@dataclass(frozen=True)
class RankedSignal:
    score: int
    category: str
    signal: str
    rationale: str


def _registrable_host(indicator: str) -> str:
    """The last two labels of an indicator's host, lowercased.

    Enough to recognise a vendor without a public-suffix list. A host under a
    two-part TLD ("bbc.co.uk") reduces to "co.uk", which is in no vendor list,
    so the failure mode is not demoting - the safe direction.
    """
    host = indicator.strip().lower()
    if "://" in host:
        host = host.split("://", 1)[1]
    host = host.split("/", 1)[0].split("?", 1)[0].split("@")[-1]
    host = host.split(":", 1)[0].rstrip(".")
    labels = [x for x in host.split(".") if x]
    return ".".join(labels[-2:]) if len(labels) >= 2 else host


def _is_vendor_noise(indicator: str) -> bool:
    return _registrable_host(indicator) in _VENDOR_DOMAINS


def _corroborates(capability: str, corpus: str) -> bool:
    """Whether capa independently flagged this capability, from any of its output.

    The corpus is capa's namespaces plus the ATT&CK and MBC text it produced from
    the same scan. Only the flat namespace list used to be read, so the richer
    mapping text the same tool had already emitted went unused. It is one corpus
    and one +2: three descriptions of one finding are still one finding.
    """
    return any(k in corpus for k in _CAPA_KEYWORDS.get(capability, ()))


def _corroboration_corpus(
    capa_capabilities: list[str],
    attack_mappings: list[dict],
    mbc_mappings: list[dict],
) -> str:
    parts = list(capa_capabilities)
    for mapping in attack_mappings:
        parts += [str(mapping.get("tactic", "")), str(mapping.get("technique_name", ""))]
    for mapping in mbc_mappings:
        parts += [str(mapping.get("objective", "")), str(mapping.get("behavior", ""))]
    return " ".join(parts).lower()


def _attributable_to_sample(
    api: str,
    api_callers: dict[str, list[str]],
    caller_origins: dict[str, str],
) -> bool:
    """True unless every known caller of *api* is runtime/stdlib/library code.

    Fails open three times over: an API with no xref entry, a caller absent from
    the origin map with an unrecognised name prefix, and an origin of "unknown"
    all count as sample code. Under-demoting leaves a false positive for the
    analyst to dismiss; over-demoting hides a real capability, which is the error
    that actually breaks an analysis.
    """
    callers = api_callers.get(api)
    if not callers:
        return True

    def _is_sample(caller: str) -> bool:
        origin = caller_origins.get(caller)
        if origin is not None:
            return origin not in ("runtime", "stdlib", "library")
        return not caller.startswith(_STDLIB_CALLER_PREFIXES)

    return any(_is_sample(c) for c in callers)


_NOT_SAMPLE = ("runtime", "stdlib", "library")


def _addr(text: str) -> int:
    # Ghidra prints "140001000", or "ram:140001000" for a non-default space.
    return int(str(text).split(":")[-1], 16)


def _function_at(va: int, functions: list[dict]) -> dict | None:
    for f in functions:
        for lo, hi in f.get("ranges") or []:
            if _addr(lo) <= va <= _addr(hi):
                return f
    return None


def _offset_to_va(offset: int, sections: list[dict], image_base: int) -> int | None:
    for s in sections:
        if s["raw_offset"] <= offset < s["raw_offset"] + s["raw_size"]:
            return image_base + s["virtual_address"] + offset - s["raw_offset"]
    return None


def _library_only(holders: list[dict | None]) -> bool:
    """Every hit sits in runtime/stdlib/library code. Fails open like
    `_attributable_to_sample`: a hit outside any function (data) or in an
    unknown-origin function counts as the sample's."""
    return bool(holders) and all(h and h.get("origin") in _NOT_SAMPLE for h in holders)


def rank_signals(
    *,
    capabilities: dict[str, list[str]] | None = None,
    resolved_capabilities: dict[str, list[str]] | None = None,
    capa_capabilities: list[str] | None = None,
    yara_matches: list[dict] | None = None,
    extracted_strings: dict[str, list[str]] | None = None,
    triage_results: dict | None = None,
    anomalous_sections: list[dict] | None = None,
    attack_mappings: list[dict] | None = None,
    mbc_mappings: list[dict] | None = None,
    api_callers: dict[str, list[str]] | None = None,
    caller_origins: dict[str, str] | None = None,
    capa_matches: list[dict] | None = None,
    functions: list[dict] | None = None,
    sections: list[dict] | None = None,
    image_base: int = 0,
) -> list[dict]:
    """Return signals ordered by descending score (ties broken by category name).

    *yara_matches* are ``parse_yara`` records: {rule, severity, offsets}.

    *resolved_capabilities* are the APIs the sample resolves at runtime, from
    Ghidra's ``api_resolution.json`` - the evidence that the import table is
    incomplete, and so the evidence that everything else here is a lower bound.

    *triage_results* and *anomalous_sections* let packing, an unverified
    signature and a high-entropy section reach the queue at all; every one of
    them used to score nothing while sitting in the state.

    *api_callers* is Ghidra's ``api_xrefs.json`` — imported API -> the functions that
    call it. When supplied, a capability whose APIs are only ever called by runtime or
    stdlib code is demoted to the bottom of the queue; without it, ranking is
    unchanged. *caller_origins* is function name -> origin from Ghidra's
    functions.json; when supplied it takes precedence over the name-prefix heuristic.

    *functions* is functions.json itself, whose ``ranges`` place a hit in the
    function that holds it: a capa rule (*capa_matches*) whose every address is in
    library code stops corroborating, and a YARA match whose every offset is
    (mapped through peinfo's *sections* and *image_base*) is demoted.
    """
    capabilities = capabilities or {}
    resolved_capabilities = resolved_capabilities or {}
    capa_capabilities = capa_capabilities or []
    yara_matches = yara_matches or []
    extracted_strings = extracted_strings or {}
    triage_results = triage_results or {}
    anomalous_sections = anomalous_sections or []
    api_callers = api_callers or {}
    caller_origins = caller_origins or {}

    functions = functions or []
    sections = sections or []

    library_rules = [
        m for m in capa_matches or []
        if _library_only([_function_at(_addr(a), functions) for a in m.get("addresses") or []])
    ]
    # One label per rule, so another rule with the same namespace keeps its own.
    capa_capabilities = list(capa_capabilities)
    for m in library_rules:
        label = m.get("namespace") or m.get("rule")
        if label in capa_capabilities:
            capa_capabilities.remove(label)
    library_rule_names = {m.get("rule") for m in library_rules}
    attack_mappings = [m for m in attack_mappings or []
                       if m.get("artifact") not in library_rule_names]
    mbc_mappings = [m for m in mbc_mappings or []
                    if m.get("artifact") not in library_rule_names]

    signals: list[RankedSignal] = []
    corpus = _corroboration_corpus(capa_capabilities, attack_mappings, mbc_mappings)

    for capability in sorted(set(capabilities) | set(resolved_capabilities)):
        imported = capabilities.get(capability) or []
        resolved = resolved_capabilities.get(capability) or []
        if not imported and not resolved:
            continue

        score = _WEIGHTS.get(capability, 2)
        parts = []
        if imported:
            parts.append(f"imports: {', '.join(sorted(set(imported)))}")
        if resolved:
            score += _DYNAMIC_RESOLUTION_BONUS
            parts.append(f"resolved at runtime: {', '.join(sorted(set(resolved)))}")
        rationale = "; ".join(parts)

        if _corroborates(capability, corpus):
            score += _CAPA_BONUS
            rationale += " (corroborated by capa)"
        # After the capa bonus, deliberately: capa scans the same statically-linked
        # stdlib bytes, so it corroborates the false positive rather than the sample.
        #
        # The demotion asks whether the sample's own code calls an imported API.
        # Nothing in a language runtime resolves an API by name at runtime, so a
        # resolved capability is never demoted - the question does not apply.
        if not resolved and not any(
            _attributable_to_sample(api, api_callers, caller_origins) for api in imported
        ):
            score = _STDLIB_ONLY_SCORE
            callers = sorted({c for api in imported for c in api_callers.get(api, [])})
            rationale += f" (demoted: called only by stdlib/runtime - {', '.join(callers)})"
        signals.append(RankedSignal(score, capability, capability, rationale))

    if triage_results.get("is_packed"):
        packer = (triage_results.get("packer_detected") or "").strip()
        code_entropy = triage_results.get("code_entropy")
        entropy = code_entropy if code_entropy is not None else triage_results.get("entropy")
        signal = packer or (f"entropy {entropy}" if entropy is not None else "packed")
        basis = "executable-section" if code_entropy is not None else "whole-file"
        rationale = (
            f"packer detected: {packer}" if packer
            else f"no packer named; flagged on {basis} entropy alone"
        )
        signals.append(RankedSignal(_PACKING_WEIGHT, "packing", signal, rationale))

    status = (triage_results.get("signature_status") or "").strip()
    if status and not triage_results.get("is_signed"):
        if status.lower() == "unsigned":
            signals.append(RankedSignal(
                _UNSIGNED_WEIGHT, "signature", "unsigned",
                "no embedded signature - weak on its own, most software is unsigned",
            ))
        else:
            signals.append(RankedSignal(
                _SIGNATURE_INVALID_WEIGHT, "signature", status,
                "carries a signature that did not verify - the template's Spoofed case",
            ))

    for section in anomalous_sections:
        entropy = section.get("entropy")
        high = entropy is not None and entropy > _SECTION_ENTROPY_THRESHOLD
        score = _HIGH_ENTROPY_SECTION_WEIGHT if high else _ODD_SECTION_WEIGHT
        reasons = ", ".join(section.get("reasons") or []) or "flagged by peinfo"
        signals.append(
            RankedSignal(score, "section", section.get("name", ""), reasons)
        )

    for match in yara_matches:
        severity = (match.get("severity") or "").lower()
        score = _YARA_SEVERITY_WEIGHT.get(severity, _YARA_WEIGHT)
        rationale = "matched bundled YARA rule"
        if severity:
            rationale += f" (severity: {severity})"
        # The offsets are what decode_blob and ghidra_function need; a rationale
        # that stops at "matched a rule" sends the analyst back to re-run yara.
        offsets = match.get("offsets") or []
        if offsets:
            more = len(offsets) - _RATIONALE_OFFSETS + (match.get("offsets_truncated") or 0)
            rationale += f" at {', '.join(hex(o) for o in offsets[:_RATIONALE_OFFSETS])}"
            if more > 0:
                rationale += f" (+{more} more)"
        holders = []
        for o in offsets:
            va = _offset_to_va(o, sections, image_base)
            holders.append(_function_at(va, functions) if va is not None else None)
        named = sorted({f"{h['name']} ({h.get('origin', 'unknown')})" for h in holders if h})
        if named:
            rationale += f" in {', '.join(named)}"
        if _library_only(holders):
            score = _STDLIB_ONLY_SCORE
            rationale += " (demoted: only in library code)"
        signals.append(RankedSignal(score, "yara", match.get("rule", ""), rationale))

    deobfuscated = set(extracted_strings.get("deobfuscated_only") or [])

    def _string_signal(score: int, category: str, value: str, rationale: str) -> None:
        if value in deobfuscated:
            score += _DEOBFUSCATED_BONUS
            rationale += (
                " (recovered only after FLOSS deobfuscation, not a plaintext artifact)"
            )
        signals.append(RankedSignal(score, category, value, rationale))

    for key in ("urls", "ips", "domains"):
        for indicator in extracted_strings.get(key, []):
            # A vendor domain the sample took the trouble to HIDE is not noise,
            # so the demotion does not apply to a deobfuscated indicator - and
            # _string_signal would otherwise add its bonus on top of a demoted
            # score, which reads as neither one thing nor the other.
            if indicator in deobfuscated or not _is_vendor_noise(indicator):
                _string_signal(_C2_WEIGHT, "network_c2", indicator,
                               "network indicator in strings")
            else:
                signals.append(RankedSignal(
                    _VENDOR_C2_WEIGHT, "network_c2", indicator,
                    "network indicator in strings, but a known vendor/CA domain - "
                    "ordinary in a Windows binary. Still reported: "
                    "living-off-the-land C2 through vendor infrastructure is real.",
                ))

    # file_paths, base64_blobs and pdb_paths are deliberately absent: they are
    # report content rather than an ordering hint, and every CRT path in a
    # binary matches, which would bury the signals above.
    for category, key in (
        ("command", "commands"),
        ("registry", "registry_paths"),
        ("mutex", "mutexes"),
        ("named_pipe", "named_pipes"),
        ("user_agent", "user_agents"),
    ):
        for value in extracted_strings.get(key, []):
            _string_signal(_STRING_ARTIFACT_WEIGHT, category, value,
                           f"{category} artifact in strings")

    signals.sort(key=lambda s: (-s.score, s.category, s.signal))
    return [asdict(s) for s in signals]
