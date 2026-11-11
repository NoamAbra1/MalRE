/*
 * Rule index scanned by the capa_yara wrapper. This file is the single entry
 * point: it includes the vendored third-party rule sets and then defines our
 * own broad triage heuristics.
 *
 * Includes are resolved relative to this file, so the whole core/yara/ tree
 * (including third_party/) must be deployed to cfg.paths.vm_yara_rules
 * preserving structure. The third_party/ rules are GPLv2 - see
 * third_party/README.md; the rules below are MIT (this repository's license).
 *
 * Our own rules are intentionally broad triage heuristics, NOT family
 * signatures - they raise attention, they do not classify. Extend over time.
 */

include "third_party/antidebug_antivm.yar"
include "third_party/capabilities.yar"
include "third_party/crypto_signatures.yar"

rule Heur_Process_Injection_APIs
{
    meta:
        description = "Imports commonly used together for process injection"
        severity    = "high"
    strings:
        $a1 = "VirtualAllocEx"     ascii wide nocase
        $a2 = "WriteProcessMemory" ascii wide nocase
        $a3 = "CreateRemoteThread" ascii wide nocase
        $a4 = "NtUnmapViewOfSection" ascii wide nocase
        $a5 = "QueueUserAPC"       ascii wide nocase
    condition:
        2 of ($a*)
}

/* Anti-debug/anti-VM heuristics are covered comprehensively by
 * third_party/antidebug_antivm.yar (64 rules), so the old broad
 * Heur_AntiDebug_Checks rule was retired to avoid duplicate findings. */

rule Heur_Persistence_Run_Key
{
    meta:
        description = "References the Windows Run key used for persistence"
        severity    = "medium"
    strings:
        $r1 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii wide nocase
        $r2 = "schtasks" ascii wide nocase
        $r3 = "CurrentControlSet\\Services" ascii wide nocase
    condition:
        any of ($r*)
}

rule Heur_Suspicious_PowerShell
{
    meta:
        description = "Encoded / hidden PowerShell execution strings"
        severity    = "medium"
    strings:
        $p1 = "powershell" ascii wide nocase
        $p2 = "-enc"       ascii wide nocase
        $p3 = "-EncodedCommand" ascii wide nocase
        $p4 = "-w hidden"  ascii wide nocase
        $p5 = "FromBase64String" ascii wide nocase
    condition:
        $p1 and 1 of ($p2, $p3, $p4, $p5)
}
