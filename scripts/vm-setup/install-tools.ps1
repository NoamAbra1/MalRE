# Installs the analysis toolchain from C:\vm-payload into the paths config/runner.example.toml
# names (docs/SETUP-VM-MAC.md step 6). Offline: every file was downloaded and hash-checked on the
# host. Run elevated (an administrator's SSH session already is). Re-runnable.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$payload = 'C:\vm-payload'
Start-Transcript -Path C:\install-tools.log -Append

function One($pattern) {
    $hits = @(Get-ChildItem (Join-Path $payload $pattern))
    if ($hits.Count -ne 1) { throw "expected exactly one $pattern in $payload, found $($hits.Count)" }
    $hits[0].FullName
}

function Expand-Flat($zip, $dest) {
    # Unwraps the single top-level folder some release zips carry (ghidra_*, jdk-*, upx-*).
    if (Test-Path $dest) { return }
    $tmp = Join-Path $env:TEMP ([IO.Path]::GetRandomFileName())
    Expand-Archive -Path $zip -DestinationPath $tmp
    $top = @(Get-ChildItem $tmp)
    $src = if ($top.Count -eq 1 -and $top[0].PSIsContainer) { $top[0].FullName } else { $tmp }
    New-Item -ItemType Directory -Force $dest | Out-Null
    Get-ChildItem $src -Force | Move-Item -Destination $dest -Force
    Remove-Item $tmp -Recurse -Force
}

Expand-Flat (One 'die_win64_portable_*.zip') C:\tools\die
Expand-Flat (One 'capa-*-windows.zip') C:\tools\capa
Expand-Flat (One 'floss-*-windows.zip') C:\tools\floss
Expand-Flat (One 'yara-*-win64.zip') C:\tools\yara
Expand-Flat (One 'upx-*-win64.zip') C:\tools\upx
Expand-Archive -Force (One 'Sigcheck.zip') C:\tools\sysinternals
Expand-Archive -Force (One 'Strings.zip') C:\tools\sysinternals

# x64 JDK on purpose: Ghidra ships its decompiler only as os/win_x86_64 and picks the native
# directory from the JVM's os.arch, so an ARM64 JDK makes it look for a win_arm_64 that does not exist.
Expand-Flat (One 'microsoft-jdk-*-windows-x64.zip') C:\jdk
[Environment]::SetEnvironmentVariable('JAVA_HOME', 'C:\jdk', 'Machine')
$machinePath = [Environment]::GetEnvironmentVariable('Path', 'Machine')
if ($machinePath -notlike '*C:\jdk\bin*') {
    [Environment]::SetEnvironmentVariable('Path', "$machinePath;C:\jdk\bin", 'Machine')
}
Expand-Flat (One 'ghidra_*_PUBLIC_*.zip') C:\ghidra
$launch = 'C:\ghidra\support\launch.properties'
(Get-Content $launch) -replace '^JAVA_HOME_OVERRIDE=.*$', 'JAVA_HOME_OVERRIDE=C:\jdk' | Set-Content $launch -Encoding ascii

# x64 Python on purpose: cryptography publishes no win_arm64 wheel.
$p = Start-Process (One 'python-*-amd64.exe') -ArgumentList '/quiet', 'InstallAllUsers=1', 'PrependPath=1', 'Include_test=0', 'Include_launcher=0' -Wait -PassThru
if ($p.ExitCode -notin 0, 3010) { throw "python installer failed: $($p.ExitCode)" }
$py = Get-ChildItem 'C:\Program Files\Python3*\python.exe' | Select-Object -First 1
& $py.FullName -m pip install --no-index --find-links "$payload\wheels" -r "$payload\requirements-vm.txt"
if ($LASTEXITCODE) { throw "pip install failed: $LASTEXITCODE" }

$p = Start-Process (One 'dotnet-sdk-*-win-arm64.exe') -ArgumentList '/install', '/quiet', '/norestart', '/log', 'C:\vm-payload\sdk-install.log' -Wait -PassThru
if ($p.ExitCode -notin 0, 3010) { throw ".NET SDK installer failed: $($p.ExitCode)" }
[Environment]::SetEnvironmentVariable('DOTNET_CLI_TELEMETRY_OPTOUT', '1', 'Machine')
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$nupkg = Get-Item (One 'ilspycmd.*.nupkg')
$ver = $nupkg.Name -replace '^ilspycmd\.(.+)\.nupkg$', '$1'
if (-not (Test-Path "$env:USERPROFILE\.dotnet\tools\ilspycmd.exe")) {
    & 'C:\Program Files\dotnet\dotnet.exe' tool install --global ilspycmd --version $ver --add-source $payload --ignore-failed-sources
    if ($LASTEXITCODE) { throw "ilspycmd install failed: $LASTEXITCODE" }
}

Stop-Transcript
