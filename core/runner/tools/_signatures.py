"""Shared static-analysis knowledge: suspicious Windows APIs by capability.

Used by the peinfo wrapper (to flag blacklisted imports), the triage routing
hint, and rank.py (to weight signals). Names are matched case-insensitively and
with the trailing A/W/Ex variants stripped repeatedly, so both
``CreateRemoteThreadEx`` and ``RegCreateKeyExW`` reach their base name.

Every capability here needs a weight in ``_rank_weights.WEIGHTS`` and keywords in
``rank._CAPA_KEYWORDS``; a test asserts both, because a capability missing from
either silently scores below anti_analysis or can never be corroborated.
"""

from __future__ import annotations

# capability -> set of canonical API names (no A/W/Ex suffix, lowercase)
CAPABILITY_APIS: dict[str, frozenset[str]] = {
    "process_injection": frozenset(
        {
            "virtualallocex", "writeprocessmemory", "createremotethread",
            "queueuserapc", "setthreadcontext", "ntunmapviewofsection",
            "rtlcreateuserthread", "ntmapviewofsection", "openprocess",
        }
    ),
    "anti_analysis": frozenset(
        {
            "isdebuggerpresent", "checkremotedebuggerpresent",
            "ntqueryinformationprocess", "outputdebugstring",
            "gettickcount", "queryperformancecounter", "ntsetinformationthread",
            # Sleeping past a sandbox's timeout is evasion by waiting, and needs
            # no anti-debug API at all.
            "sleep", "ntdelayexecution", "waitforsingleobject",
            "findwindow", "ntquerysysteminformation", "getsystemmetrics",
        }
    ),
    "crypto": frozenset(
        {
            "cryptdecrypt", "cryptencrypt", "cryptacquirecontext",
            "bcryptdecrypt", "bcryptencrypt", "cryptgenkey", "cryptderivekey",
        }
    ),
    "network": frozenset(
        {
            "internetopen", "internetopenurl", "internetconnect",
            "httpopenrequest", "httpsendrequest", "urldownloadtofile",
            "wsastartup", "socket", "connect", "send", "recv", "winhttpopen",
            "winhttpconnect", "winhttpsendrequest", "internetreadfile",
            # A bind backdoor and a reverse one are different threats with
            # different detection guidance; only the outbound half was here.
            "bind", "listen", "accept", "wsaaccept",
            # C2 domain resolution. Without these a domain-based C2 looks like
            # it has no network capability at all.
            "getaddrinfo", "gethostbyname", "dnsquery", "dnsqueryex",
        }
    ),
    "persistence": frozenset(
        {
            "regsetvalue", "regcreatekey", "regsetvalueex",
            "createservice", "openscmanager", "startservice",
        }
    ),
    "keylogging": frozenset(
        {"getasynckeystate", "getkeyboardstate", "getforegroundwindow"}
    ),
    "kernel_driver": frozenset(
        {"deviceiocontrol", "ntloaddriver", "zwloaddriver"}
    ),
    "credential_access": frozenset(
        {
            "openprocesstoken", "adjusttokenprivileges", "logonuser",
            "credenumerate", "credread", "lsaretrieveprivatedata",
        }
    ),
    # setwindowshookex moved here from keylogging: it's a general hook/capture
    # primitive (screen/clipboard capture also route through it), not just keystrokes.
    "collection": frozenset(
        {"setwindowshookex", "bitblt", "getdibits", "getclipboarddata"}
    ),
    "discovery": frozenset(
        {
            "createtoolhelp32snapshot", "process32first", "process32next",
            "enumprocesses", "thread32first",
            # Host fingerprinting. ATT&CK files these under Discovery
            # (T1082/T1033), though sandbox fingerprinting is the malicious use.
            "getcomputername", "getusername", "getvolumeinformation",
            "getsysteminfo", "getadaptersinfo",
        }
    ),
    "ipc": frozenset(
        {"createnamedpipe", "connectnamedpipe", "createmutex", "openmutex"}
    ),
    # A packer allocates, writes, marks the page RWX and jumps. None of that was
    # in the taxonomy, so for a static analyzer whose main adversary is packing
    # the defining sequence was invisible.
    "memory_manipulation": frozenset(
        {
            "virtualalloc", "virtualprotect", "ntallocatevirtualmemory",
            "ntprotectvirtualmemory", "virtualquery", "ntwritevirtualmemory",
        }
    ),
    # A dropper that just launches another binary scored zero.
    "execution": frozenset(
        {
            "createprocess", "createprocessasuser", "createprocessinternal",
            "shellexecute", "winexec", "ntcreateuserprocess",
            "createthread", "wow64setthreadcontext",
        }
    ),
    # The signal that the import table is a lie. GhidraExport dedicates a whole
    # phase to this, so without it the two halves of the system disagreed about
    # whether it mattered.
    "dynamic_resolution": frozenset(
        {
            "loadlibrary", "getprocaddress", "getmodulehandle", "ldrloaddll",
            "ldrgetprocedureaddress", "ldrgetdllhandle", "loadlibraryex",
        }
    ),
    # Managed-only, matched against the calls the dotnet wrapper pulls out of the
    # decompiled C#. Together these three are the signature of a crypter: the
    # decompiled shell is boring and the payload is an encrypted resource.
    # A native import can never be spelled like these, so they cost nothing on
    # the PE path.
    "managed_loader": frozenset(
        {
            "assembly.load", "assembly.loadfrom", "assembly.loadfile",
            "appdomain.load", "activator.createinstance",
            "getmanifestresourcestream",
        }
    ),
    # File staging: where a dropper puts its payload before running it. Common in
    # benign software too, hence the lower weight.
    "file_manipulation": frozenset(
        {
            "createfile", "writefile", "movefile", "copyfile",
            "setfileattributes", "deletefile", "findfirstfile", "getfileattributes",
            "shfileoperation", "createdirectory",
        }
    ),
}


# Longest first. dnsapi and shlwapi spell the ANSI/wide pair with an underscore
# (DnsQuery_W), so a bare "w" strip would leave a trailing underscore behind.
_SUFFIXES = ("_ex", "_a", "_w", "ex", "a", "w")


def canonical(name: str) -> str:
    """The table's base name for an API, or the name lowercased if it has none.

    Suffixes are stripped repeatedly, not once: RegCreateKeyExW carries two, and
    stripping only the W left "regcreatekeyex", which is not in the table - so
    the most common spelling of the most common persistence API fell through
    unmatched while its neighbour RegSetValueExW matched.
    """
    n = name.strip().lower()
    candidate = n
    while True:
        if candidate in _ALL:
            return candidate
        for suffix in _SUFFIXES:
            if candidate.endswith(suffix) and len(candidate) > len(suffix) + 2:
                candidate = candidate[: -len(suffix)]
                break
        else:
            return n


_ALL = frozenset().union(*CAPABILITY_APIS.values())


def categorize_imports(imports: list[str]) -> dict[str, list[str]]:
    """Map each capability to the imported APIs (original spelling) that match it."""
    found: dict[str, list[str]] = {cap: [] for cap in CAPABILITY_APIS}
    for imp in imports:
        c = canonical(imp)
        for cap, apis in CAPABILITY_APIS.items():
            if c in apis:
                found[cap].append(imp)
    return {cap: names for cap, names in found.items() if names}
