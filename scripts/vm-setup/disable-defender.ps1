# Turns Microsoft Defender off on the analysis VM so it cannot quarantine samples, tool output or
# extracted children mid-run (docs/SETUP-VM.md / docs/SETUP-VM-MAC.md). Run elevated, AFTER turning
# Tamper Protection off in the Windows Security GUI: with it on, every change below is silently ignored.
$ErrorActionPreference = 'Stop'

if ((Get-MpComputerStatus).IsTamperProtected) {
    throw 'Tamper Protection is on. Windows Security > Virus & threat protection > Manage settings > Tamper Protection: Off, then re-run.'
}

$policy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender'
New-Item -Path "$policy\Real-Time Protection" -Force | Out-Null
New-Item -Path "$policy\Spynet" -Force | Out-Null
# Policy values persist across reboots; Set-MpPreference alone is reverted by Windows over time.
Set-ItemProperty "$policy\Real-Time Protection" -Name DisableRealtimeMonitoring -Value 1 -Type DWord
Set-ItemProperty "$policy\Real-Time Protection" -Name DisableBehaviorMonitoring -Value 1 -Type DWord
Set-ItemProperty "$policy\Real-Time Protection" -Name DisableOnAccessProtection -Value 1 -Type DWord
Set-ItemProperty "$policy\Real-Time Protection" -Name DisableScanOnRealtimeEnable -Value 1 -Type DWord
Set-ItemProperty "$policy\Real-Time Protection" -Name DisableIOAVProtection -Value 1 -Type DWord
Set-ItemProperty "$policy\Spynet" -Name SpynetReporting -Value 0 -Type DWord
Set-ItemProperty "$policy\Spynet" -Name SubmitSamplesConsent -Value 2 -Type DWord

Set-MpPreference -DisableRealtimeMonitoring $true -DisableBehaviorMonitoring $true `
    -DisableIOAVProtection $true -DisableScriptScanning $true -MAPSReporting Disabled `
    -SubmitSamplesConsent NeverSend

$s = Get-MpComputerStatus
if ($s.RealTimeProtectionEnabled -or $s.BehaviorMonitorEnabled -or $s.IoavProtectionEnabled) {
    throw "Defender still active: RTP=$($s.RealTimeProtectionEnabled) BM=$($s.BehaviorMonitorEnabled) IOAV=$($s.IoavProtectionEnabled)"
}
'Defender real-time, behaviour and download scanning: off'
