# Type-check a Ghidra post-script without running analyzeHeadless.
# VM-only. Ghidra compiles scripts at run time, which makes the full headless
# pipeline the de-facto compiler: JVM start, project open, then javac. This does
# only the javac part, so a syntax or override error costs seconds and needs no
# project.
param([Parameter(Mandatory=$true)][string]$Script)

$javac = if ($env:JAVA_HOME) { Join-Path $env:JAVA_HOME 'bin\javac.exe' } else { (Get-Command javac.exe -ErrorAction SilentlyContinue).Source }
if (-not $javac -or -not (Test-Path $javac)) { Write-Output "COMPILE_CHECK: javac not found (JAVA_HOME='$env:JAVA_HOME', none on PATH)"; exit 2 }
if (-not (Test-Path $Script)) { Write-Output "COMPILE_CHECK: script not found: $Script"; exit 2 }

$jars = Get-ChildItem -Path 'C:\ghidra' -Filter *.jar -Recurse -ErrorAction SilentlyContinue |
        ForEach-Object { $_.FullName }
if (-not $jars) { Write-Output 'COMPILE_CHECK: no Ghidra jars found under C:\ghidra'; exit 2 }
$cp = ($jars -join ';')

$out = Join-Path $env:TEMP ('cc_' + [System.IO.Path]::GetFileNameWithoutExtension($Script))
if (Test-Path $out) { Remove-Item $out -Recurse -Force }
New-Item -ItemType Directory -Path $out | Out-Null

Write-Output ("COMPILE_CHECK: " + $jars.Count + " jars on classpath")
& $javac -nowarn -cp $cp -d $out $Script 2>&1 | ForEach-Object { Write-Output $_ }
$rc = $LASTEXITCODE
Remove-Item $out -Recurse -Force -ErrorAction SilentlyContinue
if ($rc -eq 0) { Write-Output 'COMPILE_CHECK: OK' } else { Write-Output "COMPILE_CHECK: FAILED rc=$rc" }
exit $rc
