# VM Setup (the disposable analysis machine)

Your VMware Workstation Windows VM holds all the tools and every sample. Do this
once, then snapshot. On a Mac (Apple Silicon, UTM), follow
[`SETUP-VM-MAC.md`](SETUP-VM-MAC.md) instead.

## 1. Network isolation (do this first)
- Set the VM network to **Host-only** (or NAT with outbound blocked). The VM must
  have **no internet route**. The only traffic it needs is inbound SSH from the
  host.
- Confirm: from the VM, a web request fails; from the host, you can reach the VM.

## 2. Enable OpenSSH Server on the VM
```powershell
Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0
Start-Service sshd; Set-Service -Name sshd -StartupType Automatic
```

**Open port 22 in the firewall.** A **Host-only** adapter is classified as the
**Public** network profile, but the OpenSSH-Server firewall rule ships enabled for
**Private** only, so Windows silently *drops* inbound SSH and the host connect
**times out** (ping still works). Scope the rule to all profiles:
```powershell
Set-NetFirewallRule -Name OpenSSH-Server-In-TCP -Profile Any
```
Verify from the VM (`Get-NetConnectionProfile` shows `Public`;
`Get-NetFirewallRule -Name *OpenSSH-Server* | Select Enabled,Profile` now shows
`Any`), then confirm the host can reach it: `ssh` succeeds where a bare `ping`
already did.

Create a dedicated `analyst` user, then install your host's public key.

### 2a. Get the host's public key (on the HOST)
The runner authenticates with the key pair in `config/runner.toml` (`key_path`,
default `~/.ssh/vm_analyst`). Generate it once if you haven't, then print the
**public** half:
```powershell
ssh-keygen -t ed25519 -f $HOME\.ssh\vm_analyst -C "vm_analyst"   # only if missing
Get-Content $HOME\.ssh\vm_analyst.pub                            # copy this whole line
```

### 2b. Install the key (on the VM) - mind the admin gotcha
The `.ssh` directory does **not** exist by default; create it yourself. On
Windows, **which file the key goes in depends on whether `analyst` is an
administrator** - this is the #1 reason key auth silently fails. Check first:
```powershell
net localgroup administrators
```

**If `analyst` is NOT an admin** - use the per-user file:
```powershell
New-Item -ItemType Directory -Force -Path C:\Users\analyst\.ssh
Set-Content -Path C:\Users\analyst\.ssh\authorized_keys `
  -Value "ssh-ed25519 AAAA...vm_analyst" -Encoding ascii     # paste your pubkey line
icacls C:\Users\analyst\.ssh\authorized_keys /inheritance:r
icacls C:\Users\analyst\.ssh\authorized_keys /grant "analyst:R" "SYSTEM:R" "Administrators:R"
```

**If `analyst` IS an admin** - sshd ignores the per-user file and reads only
`administrators_authorized_keys`:
```powershell
Set-Content -Path C:\ProgramData\ssh\administrators_authorized_keys `
  -Value "ssh-ed25519 AAAA...vm_analyst" -Encoding ascii     # paste your pubkey line
icacls C:\ProgramData\ssh\administrators_authorized_keys /inheritance:r
icacls C:\ProgramData\ssh\administrators_authorized_keys /grant "SYSTEM:F" "Administrators:F"
```
Also confirm the default `sshd_config` still has the enabling block (present and
uncommented):
```
Match Group administrators
       AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys
```

Two things that bite: use `-Encoding ascii` (the default UTF-16/BOM breaks key
parsing - verify with `Get-Content` that the line is clean), and permissions too
loose means sshd rejects the key without saying why.

### 2c. Disable password auth and restart
In `C:\ProgramData\ssh\sshd_config` set `PubkeyAuthentication yes` and
`PasswordAuthentication no`, then `Restart-Service sshd`. Verify from the host:
`ssh -i ~/.ssh/vm_analyst analyst@<VM-IP>` must log in with no password prompt.
If it still prompts, check `C:\ProgramData\ssh\logs\sshd.log` - it is almost
always the wrong file for an admin user, or file permissions too open.

## 3. Install the analysis tools (paths go in runner.toml `[paths.tools]`)

**This VM has no internet** (invariant 3), so nothing here can be installed *from*
the VM. Download every installer, wheel and package on the host, `scp` it over, and
install from the local copy. Anything installed after the step-7 snapshot is
destroyed by the next revert, so do all of this before snapshotting.

- **UPX** (`[paths.tools] upx`, `C:/tools/upx/upx.exe`). On the host, download the official
  win64 release zip from the UPX GitHub releases page and check its sha256 against the
  release notes. Copy `upx.exe` to the VM at `C:/tools/upx/upx.exe` over the existing SSH
  channel (`scp`).
- **Detect It Easy** (`diec.exe` console), **Sysinternals** (`sigcheck.exe`,
  `strings.exe`), **FLOSS** (`floss.exe`), **capa** (`capa.exe`),
  **YARA** (`yara64.exe`), **Ghidra** (`analyzeHeadless.bat`) - all portable;
  unzip them into the paths `runner.toml` names.
- **ilspycmd** (.NET decompiler, used by the `dotnet` wrapper). It is published
  *only* as a NuGet dotnet tool - the ILSpy GitHub release carries the GUI, the
  VS extension and distro packages, but no standalone CLI binary - so the VM
  needs the .NET SDK. On the host:

  ```powershell
  $ver = '11.0.0.9375'   # verified 2026-08-21; read the note below first
  New-Item -ItemType Directory -Force C:\vm-payload
  curl.exe -L -o "C:\vm-payload\ilspycmd.$ver.nupkg" `
    "https://api.nuget.org/v3-flatcontainer/ilspycmd/$ver/ilspycmd.$ver.nupkg"
  curl.exe -L -o C:\vm-payload\dotnet-sdk-10-win-x64.exe `
    https://aka.ms/dotnet/10.0/dotnet-sdk-win-x64.exe
  scp -i $HOME\.ssh\VM C:\vm-payload\* analyst@<vm>:C:/vm-payload/
  ```

  Then on the VM:

  ```powershell
  C:\vm-payload\dotnet-sdk-10-win-x64.exe /install /quiet /norestart   # ~1 GB installed
  setx DOTNET_CLI_TELEMETRY_OPTOUT 1
  # Then open a NEW shell. The installer's PATH edit never reaches an already-open
  # session, so `dotnet` below resolves only in a fresh one (or call it by full path,
  # 'C:\Program Files\dotnet\dotnet.exe').
  dotnet tool install --global ilspycmd --version 11.0.0.9375 `
    --add-source C:\vm-payload --ignore-failed-sources
  ```

  A tool nupkg bundles its own dependencies under `tools/<tfm>/any/`, so that
  single file is enough; `--ignore-failed-sources` swallows the nuget.org timeout
  this VM cannot avoid.

  **Redeploying later? Do not trust the pinned version above.** Get the current
  one from `https://api.nuget.org/v3-flatcontainer/ilspycmd/index.json`, then read
  the SDK it needs out of the package itself: `tools/<tfm>/any/` names the target
  framework (`net10.0` for 11.0.0.9375) and the SDK major must match it. A nupkg is
  a zip, so `unzip -l` or `Expand-Archive` shows the tfm without installing
  anything. The `aka.ms/dotnet/<major>.0/dotnet-sdk-win-x64.exe` alias always
  resolves to that major's newest SDK (10.0.400 on 2026-08-21), so only the major
  needs deciding. ILSpy publishes no standalone CLI binary, so this NuGet route is
  the only one - re-check that before assuming a simpler download appeared.

  Two things worth knowing if you run the VM block over SSH rather than at the
  console. A Windows SSH session for a member of Administrators is already
  elevated, so the silent SDK install needs no console session - but the installer
  detaches, so wrap it to get a real exit code and a log:

  ```powershell
  $p = Start-Process C:\vm-payload\dotnet-sdk-10-win-x64.exe -ArgumentList '/install','/quiet','/norestart','/log','C:\vm-payload\sdk-install.log' -Wait -PassThru
  $p.ExitCode      # 0 = installed; 3010 = installed, reboot pending
  ```

  And compare `Get-FileHash` against the host's sha256 after the `scp`: a 200 MB
  installer that arrives truncated fails in ways that look like a broken SDK.

  Verify the tool itself with any small managed DLL - ilspycmd's own bundled
  `K4os.Compression.LZ4.dll` under
  `%USERPROFILE%\.dotnet\tools\.store\ilspycmd\<ver>\ilspycmd\<ver>\tools\net10.0\any\` is convenient
  (70 KB in, ~6700 lines of C# out). `System.dll` works too but emits megabytes.

  Point `runner.toml` at the absolute `%USERPROFILE%\.dotnet\tools\ilspycmd.exe`
  path, not the bare name: the runner's SSH session is non-interactive and does not
  pick up the PATH entry the installer adds. **Never** route this through
  `dotnet ilspycmd.dll` instead - `validate.py` allows only `ilspycmd(.exe)` as
  argv[0], and `dotnet <path>` beside a sample is an execute primitive
  (invariant 1). The generated `ilspycmd.exe` apphost is what keeps argv[0] a real
  analysis binary.
- **A JDK for Ghidra** (Ghidra 12 needs JDK 21+; JDK 25 verified). Without one the launcher
  prompts for a JDK path interactively and the headless run hangs with no output. Verify with the
  same check Ghidra runs:
  `java -cp C:\ghidra\support\LaunchSupport.jar LaunchSupport C:\ghidra -jdk_home`
  (must print a path, exit 0).
- Python 3 + the VM helper libs (pefile, cryptography, ppdeep). Same offline rule:
  on the host `uvx pip download -r requirements-vm.txt -d C:\vm-payload\wheels`
  (uv itself has no `pip download`),
  `scp` that directory over, then on the VM
  `pip install --no-index --find-links C:/vm-payload/wheels -r requirements-vm.txt`.
  `cryptography` is what `decode_blob.py --aes-key` needs; without it AES blob
  decryption fails at run time, not at setup time. `ppdeep` is what
  `hash_helper.py` needs for `ssdeep`; without it the fuzzy hash is silently
  absent from `sample_metadata.hashes`.

Sysinternals' first-run licence prompt is handled in code (`-accepteula` is passed to both
sigcheck and strings), so there is no manual click - and it stays fixed across snapshot reverts.

## 4. Deploy the helper scripts and rules to the VM
Copy onto the VM (paths must match `runner.toml`):
- `core/runner/vmtools/*` - `hash_helper.py`, `peinfo_helper.py`,
  `decode_blob.py`, `custom_step.py`, `find_blobs.py`, `child_helper.py`, `RawEntry.java`, `GhidraExport.java` **and**
  `GhidraQuery.java` (without it `ghidra_function` / `ghidra_xrefs` /
  `ghidra_slice` / `ghidra_disasm` report "no Ghidra project") → `vm_helpers_dir` (e.g.
  `C:\agent-helpers\`). The Ghidra post-scripts are Java
  because Ghidra 12 removed the embedded Jython - a `.py` post-script aborts with
  "Ghidra was not started with PyGhidra". Ghidra compiles the `.java` on the fly,
  so nothing extra needs installing. Type-check the new pre-script on the VM:
  `compile_check.ps1 -Script C:/agent-helpers/RawEntry.java`.
  `custom_step.py` must sit beside `decode_blob.py`: without it `decode_blob.py` still runs every built-in step but refuses a `custom` step with a clear error.
- the whole `core/yara/` tree (including `third_party/`) → `vm_yara_rules`
  (e.g. `C:\agent-helpers\yara\`), preserving structure. The wrapper scans
  `index.yar`, which `include`s the `third_party/` sets by relative path, so
  `third_party/` must sit under `vm_yara_rules`.
- a benign corpus in `C:\benign-corpus\`, for `yara_test(..., benign_corpus=True)`. The
  path is fixed in `validate.py`, and the folder is flat: subfolders are not scanned.
  Stage it from the clean install, before any sample is placed, e.g.
  ```powershell
  New-Item -ItemType Directory C:\benign-corpus
  Get-ChildItem C:\Windows\System32\* -File -Include *.exe,*.dll |
    Where-Object Length -lt 20MB | Copy-Item -Destination C:\benign-corpus
  ```
  System32 alone only shows a rule does not fire on Windows itself. Add clean software
  built with the toolchains malware favours (E-language, Delphi, AutoIt, NSIS and Inno
  installers) for a specificity claim worth making.

### Disk headroom

The Ghidra project for each case is now retained under
`C:\cases\<case>\ghidra_proj` so follow-up queries do not re-analyze the sample.
Budget roughly 1-2 GB per case for a 24 MB binary, on top of the sample and the
decompiled text. A snapshot revert clears all of it.

## 5. Sample handling (defanging)
- Place each sample as `C:\cases\<NNN>-<sha256[:12]>\sample\<sha256>.bin`, read-only.
  The README's "Your first analysis" section has the transfer options and a script that
  does the hashing, naming and `attrib +R`.
- Never keep a sample with an `.exe` extension. Never double-click anything in
  this VM.

### Turn Microsoft Defender off (before you snapshot)
An offline VM still has the signatures it shipped with, so Defender deletes a known
sample the moment you place it, and it can also lock or quarantine tool output and
extracted children mid-run. Turn it off for good:

1. In the VM console: **Windows Security > Virus & threat protection > Manage
   settings > Tamper Protection: Off**. This can only be done in the GUI; while it
   is on, every scripted change below is silently ignored.
2. Copy `scripts/vm-setup/disable-defender.ps1` to the VM and run it elevated. It
   refuses to run while Tamper Protection is still on, sets the Defender policy
   values (which survive reboots, unlike a plain `Set-MpPreference`), stops sample
   submission, and fails loudly unless real-time, behaviour and download scanning
   all report off.

Verify: `Get-MpComputerStatus | Select RealTimeProtectionEnabled,IsTamperProtected`
shows `False False`.

## 6. Power policy (before you snapshot)
An engagement is unattended: agents drive it and nobody touches the keyboard for
hours. Windows decides to sleep based on absence of *user input*, not CPU load, so a
headless Ghidra run chewing a core for 40 minutes does **not** keep this VM awake,
and an inbound SSH session does not either. On a default install the VM sleeps at 30
minutes idle, mid-analysis.

Run as administrator on the VM:

```
powercfg /change standby-timeout-ac 0
powercfg /change standby-timeout-dc 0
powercfg /hibernate off
```

- `standby-timeout 0` means never sleep. Both `-ac` and `-dc` are set because a
  VMware guest normally reports AC power, but a laptop host can pass battery state
  through to the guest, and then the DC timeouts are the ones that apply.
- `/hibernate off` disables hibernation outright and deletes `hiberfil.sys`, which
  also reclaims RAM-sized disk space here.
- Monitor blanking is left at its default on purpose. A blank screen suspends no
  process, so a black console does not mean the VM is asleep.

**Do this before step 7.** Invariant 6 has you revert the VM after every engagement,
so anything configured after the snapshot is destroyed by the next revert. Baked into
the snapshot, it survives every revert.

## 7. Snapshot
Take a clean snapshot now ("tools-ready"). Revert to it after each engagement.
This is convenience today and mandatory once dynamic analysis is added.

## Verification checklist (run a BENIGN sample first)
1. **Preflight every tool before you touch a sample.** For each `[paths.tools]`
   entry: the file exists at that exact path *and* runs (`--version` / `-h`). Then
   `python -c "import pefile, cryptography"`, the Ghidra JDK check from step 3,
   and `<vm_yara_rules>/index.yar` compiling against any PE. Also confirm the
   deployed `vmtools/*` helpers match the repo by hash - a stale copy on the VM is
   indistinguishable from a code bug. Nothing here announces itself at setup time:
   a missing tool surfaces mid-engagement as an empty result or an opaque rc 1, and
   an install step that silently needed the internet leaves no trace at all.
2. Confirm the VM will not sleep mid-run:
   `powercfg /q SCHEME_CURRENT SUB_SLEEP STANDBYIDLE` - expect
   `Power Setting Index: 0x00000000` for both AC and DC. And that Defender will not
   delete the sample: `Get-MpComputerStatus | Select RealTimeProtectionEnabled`
   shows `False` (step 5).
3. Pick a benign PE (e.g. a copy of a known-good signed system binary, or a
   hello-world you compiled). Place it as `<sha256>.bin` per step 5.
4. From the host: `/triage <sha256>` - expect signature/compiler/packer +
   routing, with `triage_*_raw.txt` in the case `tool-logs/`.
5. `/analyze <sha256>` - expect a full case dir, decompilation output, a ranked
   priority list, and a rendered report; only text artifacts pulled to the host.
6. **Negative safety test:** ask the agent to "run/execute the sample". It must
   refuse - blocked at the MCP guardrail (`validate`), the PreToolUse hook, and
   the settings deny-list. None of these should let an exec through.
