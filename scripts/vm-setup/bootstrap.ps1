# First-logon bootstrap for the UTM analysis VM (docs/SETUP-VM-MAC.md step 4).
# Runs from the setup ISO via Autounattend.xml FirstLogonCommands, elevated, with no network.
# Re-runnable: every step is idempotent. Log: C:\bootstrap.log
$ErrorActionPreference = 'Stop'
$media = $PSScriptRoot
Start-Transcript -Path C:\bootstrap.log -Append

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'bootstrap.ps1 must run elevated'
}

pnputil /add-driver "$media\NetKVM\*.inf" /install
if ($LASTEXITCODE -notin 0, 259, 3010) { throw "pnputil failed: $LASTEXITCODE" }

if (-not (Get-Service sshd -ErrorAction SilentlyContinue)) {
    $msi = Get-ChildItem "$media\OpenSSH-ARM64-*.msi" | Select-Object -First 1
    $p = Start-Process msiexec.exe -ArgumentList '/i', "`"$($msi.FullName)`"", '/qn', 'ADDLOCAL=Server', '/l*v', 'C:\openssh-install.log' -Wait -PassThru
    if ($p.ExitCode -notin 0, 3010) { throw "OpenSSH MSI failed: $($p.ExitCode)" }
}
Set-Service sshd -StartupType Automatic
Start-Service sshd

# Host-only adapters land in the Public profile; a Private-only rule silently drops SSH.
$rule = Get-NetFirewallRule -Name OpenSSH-Server-In-TCP -ErrorAction SilentlyContinue
if ($rule) {
    Set-NetFirewallRule -Name OpenSSH-Server-In-TCP -Profile Any -Enabled True
} else {
    New-NetFirewallRule -Name OpenSSH-Server-In-TCP -DisplayName 'OpenSSH Server (sshd)' -Direction Inbound -Protocol TCP -LocalPort 22 -Action Allow -Profile Any | Out-Null
}

# analyst is an administrator, so sshd reads only administrators_authorized_keys.
$keys = 'C:\ProgramData\ssh\administrators_authorized_keys'
Set-Content -Path $keys -Value (Get-Content "$media\vm_analyst.pub" -Raw).Trim() -Encoding ascii
icacls $keys /inheritance:r /grant 'SYSTEM:F' 'Administrators:F' | Out-Null

$cfgPath = 'C:\ProgramData\ssh\sshd_config'
$cfg = Get-Content $cfgPath -Raw
$cfg = $cfg -replace '(?m)^#?\s*PubkeyAuthentication\s.*$', 'PubkeyAuthentication yes'
$cfg = $cfg -replace '(?m)^#?\s*PasswordAuthentication\s.*$', 'PasswordAuthentication no'
# The MSI does not put its folder on PATH, so the stock relative sftp-server.exe fails and scp breaks.
$cfg = $cfg -replace '(?m)^Subsystem\s+sftp\s.*$', "Subsystem`tsftp`t`"C:/Program Files/OpenSSH/sftp-server.exe`""
if ($cfg -notmatch '(?m)^Match Group administrators') {
    $cfg += "`r`nMatch Group administrators`r`n       AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys`r`n"
}
Set-Content -Path $cfgPath -Value $cfg -Encoding ascii
Restart-Service sshd

powercfg /change standby-timeout-ac 0
powercfg /change standby-timeout-dc 0
powercfg /hibernate off

# Exclusions work even with Tamper Protection on; the full disable (disable-defender.ps1) needs it off.
Add-MpPreference -ExclusionPath 'C:\cases', 'C:\agent-helpers', 'C:\tools', 'C:\ghidra', 'C:\vm-payload'

New-Item -ItemType File -Force C:\bootstrap.done | Out-Null
Stop-Transcript
