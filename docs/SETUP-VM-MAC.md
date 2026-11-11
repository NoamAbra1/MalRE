# VM Setup on a Mac (Apple Silicon + UTM)

The macOS counterpart of [`SETUP-VM.md`](SETUP-VM.md): build the disposable Windows
analysis VM on an Apple Silicon Mac with [UTM](https://mac.getutm.app/). The Mac is the
clean host; everything in this guide that touches the VM goes over SSH or a CD image you
built yourself. The safety invariants in [`SAFETY.md`](SAFETY.md) apply unchanged.

Host commands are zsh/bash; VM commands are PowerShell. The in-VM steps are scripted in
[`scripts/vm-setup/`](../scripts/vm-setup/) so a rebuild is repeatable.

## 0. What is different on a Mac

An Apple Silicon Mac can only virtualize **Windows 11 ARM64**. That is fine for static
analysis - the sample is read, never run - but it changes a few choices:

| Thing | Choice on ARM64 | Why |
|---|---|---|
| x64 tools (diec, capa, FLOSS, YARA, UPX, sigcheck, strings) | the normal win64/x86 builds | Windows 11 ARM runs them under its built-in x64/x86 emulation. The runner allowlists `sigcheck.exe` / `strings.exe` by name, so the ARM `*64a.exe` builds are not used. |
| JDK for Ghidra | **x64** JDK | Ghidra ships its decompiler only as `os/win_x86_64` and picks the native folder from the JVM's architecture. An ARM64 JDK makes it look for `win_arm_64`, which does not exist. |
| Python | **x64** Python | `cryptography` publishes no `win_arm64` wheel. |
| .NET SDK (for ilspycmd) | ARM64 SDK | ilspycmd is architecture-neutral; the native SDK is faster. |
| Network driver | VirtIO `NetKVM` (ARM64) from UTM's guest-tools ISO | Windows has no in-box driver for UTM's virtual NIC. |
| UTM guest tools (SPICE agent) | **not installed** | They add a clipboard, shared-folder and guest-agent (`utmctl exec`) channel to the host. Invariant 3 allows SSH only. |
| Benign test binaries | an **x64** one, e.g. `C:/jdk/bin/java.exe` | `C:\Windows\System32\*` is native ARM64 (`0xAA64`) here, and FLOSS's vivisect backend rejects ARM64 PEs ("Architecture 0xaa64 is not supported"). x86/x64 samples, i.e. real Windows malware, are unaffected. |
| Snapshot | APFS clone of the VM disk | UTM's QEMU backend has no snapshot button; `cp -c` clones a stopped disk instantly at no space cost. |

## 1. Host prerequisites

```bash
brew install --cask utm                      # also links utmctl onto PATH
ssh-keygen -t ed25519 -N '' -f ~/.ssh/vm_analyst -C vm_analyst   # only if missing
# Console password for the VM's local `analyst` account, kept in your login Keychain:
security add-generic-password -s malware-analyzer-vm -a analyst \
  -w "$(openssl rand -base64 18 | tr -d '/+=' | cut -c1-20)"
security find-generic-password -s malware-analyzer-vm -a analyst -w   # read it back when needed
```

SSH never uses that password (password auth is disabled in step 5). You need it only to
unlock the VM console, for example to turn off Tamper Protection in step 6.

## 2. Download everything on the host

**The VM has no internet** (invariant 3), so every installer is fetched here, checked,
and carried in. Use two folders outside the repo: `~/vm-iso` for the disc images (they
stay on the Mac) and `~/vm-payload` for everything that gets copied into the VM.

1. **Windows 11 ARM64 ISO** into `~/vm-iso` - <https://www.microsoft.com/software-download/windows11arm64>,
   **English (United States)** (`Autounattend.xml` sets `en-US`; another language fails
   setup). Compare `shasum -a 256` with the hash list on that same page.
2. **UTM guest tools ISO** (only for its VirtIO drivers):
   `curl -fL -o ~/vm-iso/utm-guest-tools.iso https://getutm.app/downloads/utm-guest-tools-latest.iso`
3. **The tools**, into `~/vm-payload`. Use each project's latest release page. Verify every download against
   the sha256 the publisher lists (GitHub shows it next to each release asset; Microsoft's
   JDK has a `.sha256sum.txt` beside the zip):

| File (pattern `install-tools.ps1` expects) | Source |
|---|---|
| `OpenSSH-ARM64-v*.msi` | github.com/PowerShell/Win32-OpenSSH/releases |
| `die_win64_portable_*_x64.zip` | github.com/horsicq/DIE-engine/releases |
| `capa-*-windows.zip` | github.com/mandiant/capa/releases |
| `floss-*-windows.zip` | github.com/mandiant/flare-floss/releases |
| `yara-*-win64.zip` | github.com/VirusTotal/yara/releases (take the newest release that still has Windows assets; 4.5.5 at the time of writing) |
| `upx-*-win64.zip` | github.com/upx/upx/releases |
| `Sigcheck.zip`, `Strings.zip` | `https://download.sysinternals.com/files/<name>` (Authenticode-signed binaries; no published hash) |
| `ghidra_*_PUBLIC_*.zip` | github.com/NationalSecurityAgency/ghidra/releases |
| `microsoft-jdk-*-windows-x64.zip` | `https://aka.ms/download-jdk/microsoft-jdk-25-windows-x64.zip` (**x64**, see step 0) |
| `python-*-amd64.exe` | python.org/ftp/python/ (**amd64**, see step 0) |
| `dotnet-sdk-*-win-arm64.exe` | `https://aka.ms/dotnet/10.0/dotnet-sdk-win-arm64.exe` |
| `ilspycmd.<ver>.nupkg` | `https://api.nuget.org/v3-flatcontainer/ilspycmd/<ver>/ilspycmd.<ver>.nupkg` |

   The SDK major must match the ilspycmd package's target framework: `unzip -l
   ilspycmd.<ver>.nupkg | grep tools/` shows `tools/net10.0/any/` -> SDK 10. See the
   ilspycmd notes in `SETUP-VM.md` step 3 for why there is no simpler route.

4. **Python wheels for the VM** (uv has no `pip download`, so use `uvx pip`). The
   platform and version flags must describe the **VM's** Python, not the Mac's:

```bash
cd ~/vm-payload
uvx pip download --only-binary=:all: --platform win_amd64 --python-version 3.14 \
  --implementation cp -d wheels -r ~/path/to/malware-analyzer/requirements-vm.txt
cp ~/path/to/malware-analyzer/requirements-vm.txt \
   ~/path/to/malware-analyzer/scripts/vm-setup/{install-tools,disable-defender}.ps1 .
```

Only one file per pattern may sit in `~/vm-payload`; `install-tools.ps1` refuses to guess
between two versions.

## 3. Build the setup ISO

Windows Setup reads `Autounattend.xml` from the root of any attached drive. The setup ISO
carries it, the first-logon script, your SSH public key, the OpenSSH installer and the
ARM64 network driver:

```bash
REPO=~/path/to/malware-analyzer
PW=$(security find-generic-password -s malware-analyzer-vm -a analyst -w)
S=$(mktemp -d)/setup; mkdir -p $S/NetKVM
sed "s|__ANALYST_PASSWORD__|$PW|g" $REPO/scripts/vm-setup/Autounattend.xml > $S/Autounattend.xml
cp $REPO/scripts/vm-setup/bootstrap.ps1 ~/.ssh/vm_analyst.pub ~/vm-payload/OpenSSH-ARM64-*.msi $S/
hdiutil attach -readonly -nobrowse -mountpoint /tmp/ugt ~/vm-iso/utm-guest-tools.iso
cp /tmp/ugt/Drivers/NetKVM/w11/ARM64/* $S/NetKVM/
hdiutil detach /tmp/ugt
hdiutil makehybrid -iso -joliet -default-volume-name SETUP -o ~/vm-iso/setup.iso $S
```

`setup.iso` contains the console password in clear text. It lives on the host only, and
its CD drive is removed from the VM in step 10.

What `Autounattend.xml` does: bypasses the TPM / Secure Boot / CPU / RAM checks (the VM
has no TPM), wipes and partitions the virtual disk, installs **Windows 11 Pro** with the
generic KMS client key (edition selection only, it never activates), creates the local
administrator `analyst`, hides every online-account screen, logs in once automatically,
and runs `bootstrap.ps1`.

## 4. Create the VM

UTM's AppleScript interface creates it; the plist edits after it remove the host channels
UTM enables by default.

```bash
open -a UTM
osascript -e 'tell application "UTM"
set winIso to POSIX file "'$HOME'/vm-iso/Windows11_Client_arm64_en-us.iso"
set setupIso to POSIX file "'$HOME'/vm-iso/setup.iso"
set vm to make new virtual machine with properties {backend:qemu, configuration:{name:"malware-analyzer", architecture:"aarch64", memory:8192, cpu cores:4, directory share mode:none, drives:{{removable:true, source:winIso}, {removable:true, source:setupIso}, {interface:NVMe, guest size:131072}}, network interfaces:{{hardware:"virtio-net-pci", mode:host}}, displays:{{hardware:"virtio-ramfb"}}}}
end tell'
osascript -e 'tell application "UTM" to quit'
P=~/Library/Containers/com.utmapp.UTM/Data/Documents/malware-analyzer.utm/config.plist
plutil -replace Sharing.ClipboardSharing -bool NO "$P"
plutil -replace Serial -json '[]' "$P"
```

Adjust the ISO file name to yours. What this sets, and why:

- **QEMU backend** (Apple's Virtualization framework cannot run Windows), aarch64,
  hardware-accelerated.
- **4 vCPU / 8 GB RAM / 128 GB disk.** Ghidra is the heavy tool (budget 1-2 GB of disk per
  case, see `SETUP-VM.md` "Disk headroom"). The qcow2 grows on demand.
- **NVMe disk**: Windows has the driver in the box, so Setup needs no extra driver.
- **Network mode Host**: the VM gets an address on a private `vmnet` network the Mac can
  reach, with **no route to the internet**.
- **No clipboard sharing, no directory share, no serial port, no guest tools**: SSH stays
  the only host-VM channel.
- **`virtio-ramfb` display**: a basic framebuffer Windows drives without any guest driver.

Quit UTM before editing `config.plist`: a running UTM keeps its in-memory copy and
overwrites your edit.

## 5. Install Windows (unattended)

```bash
open -a UTM && utmctl start malware-analyzer
```

1. In the UTM window, **press any key** at "Press any key to boot from CD or DVD...". The
   prompt lasts only a few seconds and appears before the window is obviously "ready", so
   click into the window as soon as it opens and keep tapping Space. Pressing early is
   harmless. If you miss it, the VM lands in the **UEFI shell** (`Shell>`): type `exit`,
   choose **Boot Manager**, select the first `UEFI QEMU USB` CD entry, press Enter and tap
   Space straight away. (A scripted key press via `osascript` needs Accessibility
   permission for the terminal, so it is not used here.)
2. Do not touch anything else. Setup partitions, installs, reboots several times and logs
   in as `analyst` (10-20 minutes). On the first logon `bootstrap.ps1` runs in a console
   window: it installs the network driver and OpenSSH Server, opens port 22 for **all**
   firewall profiles (a host-only adapter is classified *Public*, and the stock rule covers
   *Private* only, so SSH would silently time out), installs your key into
   `administrators_authorized_keys` (the only file sshd reads for an administrator),
   disables password auth, points the `sftp` subsystem at the absolute
   `sftp-server.exe` path (the MSI does not add its folder to `PATH`, so the stock
   relative entry makes every `scp` fail with "Connection closed"), sets the never-sleep
   power policy (`SETUP-VM.md` step 6 explains why), and adds Defender exclusions for the
   working folders. It logs to `C:\bootstrap.log` and drops `C:\bootstrap.done` when it
   finishes.

The SSH login shell is `cmd`, the same as with the Windows-capability sshd the runner was
built against, so PowerShell commands below are wrapped in `powershell -NoProfile ...`.

Find the VM's address from the Mac. macOS's DHCP server for the `vmnet` network records
the lease by MAC address:

```bash
MAC=$(plutil -extract Network.0.MacAddress raw ~/Library/Containers/com.utmapp.UTM/Data/Documents/malware-analyzer.utm/config.plist | tr A-Z a-z)
grep -B3 -i "hw_address=1,$MAC" /var/db/dhcpd_leases | grep ip_address
```

(`bootpd` drops leading zeros from each MAC octet; strip them from `$MAC` if your address
has any.) The lease is stable for this MAC, so the IP survives reboots and reverts.

Accept the host key **for that exact IP** and log in. The runner uses paramiko with
`RejectPolicy()`, so an unknown key fails every tool call even though plain `ssh` works:

```bash
VM=<the ip>
ssh-keyscan -H $VM >> ~/.ssh/known_hosts
ssh -i ~/.ssh/vm_analyst analyst@$VM hostname       # MA-VM, no password prompt
ssh -o PubkeyAuthentication=no analyst@$VM hostname   # even the right password is refused
```

The CD drives come off in step 10, when the VM is stopped anyway.

**Prove the isolation** before anything else (invariant 3):

```bash
ssh -i ~/.ssh/vm_analyst analyst@$VM 'powershell -NoProfile -Command "Get-NetConnectionProfile | Select -Expand IPv4Connectivity; Get-NetRoute -DestinationPrefix 0.0.0.0/0 -ErrorAction SilentlyContinue; Test-NetConnection 8.8.8.8 -Port 443 -WarningAction SilentlyContinue | Select -Expand TcpTestSucceeded"'
```

must print `NoTraffic`, no default route, and `False`.

## 6. Install the tools and turn Defender off

Copy the payload over SSH (the only channel) and run the installer in the VM:

```bash
scp -i ~/.ssh/vm_analyst -r ~/vm-payload analyst@$VM:C:/
ssh -i ~/.ssh/vm_analyst analyst@$VM "powershell -NoProfile -ExecutionPolicy Bypass -File C:\vm-payload\install-tools.ps1"
```

`install-tools.ps1` puts every tool at the path `config/runner.example.toml` names
(`C:\tools\...`, `C:\ghidra`), installs the x64 JDK at `C:\jdk` and pins it in Ghidra's
`support\launch.properties` (`JAVA_HOME_OVERRIDE`), installs x64 Python for all users plus
the wheels, and installs the .NET SDK and ilspycmd. It logs to `C:\install-tools.log`.
It also puts `C:\jdk\bin` on the machine `PATH` so the `PREFLIGHT.md` JDK check works as
written. Python and the SDK edit the machine `PATH` too, which only new SSH sessions see.
It is safe to re-run.

**Defender.** An offline VM still carries Defender's shipped signatures and deletes a known
sample as soon as you place it. Turn it off:

1. In the UTM console (password from step 1): **Windows Security > Virus & threat
   protection > Manage settings**, scroll down to the **Tamper Protection** heading (it
   sits below Real-time, Dev Drive, Cloud and Automatic sample submission), switch it
   **Off** and click **Yes** on the UAC prompt. GUI only, by design. Check it took:
   `(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows Defender\Features').TamperProtection`
   is `4` (off); `1` or `5` means still on.
2. `ssh -i ~/.ssh/vm_analyst analyst@$VM "powershell -NoProfile -ExecutionPolicy Bypass -File C:\vm-payload\disable-defender.ps1"`
   - it refuses to run while Tamper Protection is on and fails loudly unless real-time,
   behaviour and download scanning all report off.

## 7. Deploy the helpers and YARA rules

Same content as `SETUP-VM.md` step 4 (read it for what each file is for), copied with
`scp`:

```bash
cd ~/path/to/malware-analyzer
ssh -i ~/.ssh/vm_analyst analyst@$VM 'mkdir C:\agent-helpers\yara C:\cases'
scp -i ~/.ssh/vm_analyst core/runner/vmtools/*.{py,java,ps1} analyst@$VM:C:/agent-helpers/
scp -i ~/.ssh/vm_analyst -r core/yara/* analyst@$VM:C:/agent-helpers/yara/
```

Name the extensions: a bare `vmtools/*` also matches `__pycache__`, and `scp` aborts on it.
The glob includes `custom_step.py`, which must sit beside `decode_blob.py`: without it
`decode_blob.py` still runs every built-in step but refuses a `custom` step with a clear error.
Stage the benign corpus (`C:\benign-corpus\`) as `SETUP-VM.md` step 4 describes.
Then type-check the Ghidra post-scripts (`analyzeHeadless` exits 0 even when one fails to
compile, so this is the only early signal):

```bash
for s in RawEntry GhidraExport GhidraQuery; do
  ssh -i ~/.ssh/vm_analyst analyst@$VM "powershell -NoProfile -ExecutionPolicy Bypass -File C:\agent-helpers\compile_check.ps1 -Script C:/agent-helpers/$s.java"
done   # each ends with COMPILE_CHECK: OK
```

## 8. Sample handling

Identical to `SETUP-VM.md` step 5 and `PREFLIGHT.md` section 9:
`C:\cases\<NNN>-<sha256[:12]>\sample\<sha256>.bin`, read-only, never an `.exe`, never
double-clicked.

## 9. Point the host at the VM

```bash
cp config/runner.example.toml config/runner.toml
```

Set `[transport] host` to the VM IP from step 5. Every other default already matches
what `install-tools.ps1` installed, including `ilspycmd =
"C:/Users/analyst/.dotnet/tools/ilspycmd.exe"`. Then continue with
[`SETUP-HOST.md`](SETUP-HOST.md).

## 10. Snapshot ("tools-ready") and revert

Shut Windows down cleanly first (a clone of a running disk is a crash-consistent copy at
best), then remove the two CD drives. UTM cannot eject a CD from a script, and dropping the
drives also takes `setup.iso`, which holds the console password, out of the VM for good:

```bash
ssh -i ~/.ssh/vm_analyst analyst@$VM "shutdown /s /t 0"
until utmctl status malware-analyzer | grep -q stopped; do sleep 5; done
osascript -e 'tell application "UTM"
set vm to virtual machine named "malware-analyzer"
set cfg to configuration of vm
set disks to {}
repeat with d in drives of cfg
if removable of d is false then set end of disks to contents of d
end repeat
set drives of cfg to disks
update configuration of vm with cfg
end tell'
D=~/Library/Containers/com.utmapp.UTM/Data/Documents/malware-analyzer.utm/Data
mkdir -p ~/vm-snapshots/tools-ready
cp -c "$D"/*.qcow2 "$D"/efi_vars.fd ~/vm-snapshots/tools-ready/
```

`cp -c` makes an APFS clone: instant, and it uses no space until the VM writes over the
original blocks. **Revert** after each engagement (invariant 6) the same way in reverse:

```bash
utmctl stop malware-analyzer --force 2>/dev/null
until utmctl status malware-analyzer | grep -q stopped; do sleep 2; done
cp -c ~/vm-snapshots/tools-ready/* "$D"/
utmctl start malware-analyzer
```

Anything configured after the snapshot (including a re-deployed helper) is lost on revert,
so re-take the snapshot after changing the VM on purpose.

## Verification checklist (run a BENIGN sample first)

Run the `SETUP-VM.md` checklist and [`PREFLIGHT.md`](PREFLIGHT.md); on this VM the
commands are:

1. Every `[paths.tools]` entry exists and runs, the JDK check passes, the wheels import,
   and the deployed helpers match the repo by hash (see `PREFLIGHT.md` sections 4-7).
2. `Get-MpComputerStatus | Select RealTimeProtectionEnabled` is `False`;
   `powercfg /q SCHEME_CURRENT SUB_SLEEP STANDBYIDLE` shows `0x00000000` for AC and DC.
3. The isolation check from step 5 still prints `False`.
4. `uv run python scripts/vm_e2e_check.py` drives the real runner against a benign
   binary already on the VM and asserts the host-clean invariant. Its default is the x64
   `strings64.exe`; an argument must be x64 too, because `System32` binaries are ARM64 on
   this VM and FLOSS cannot load them (see step 0).
5. `/triage <sha256>` on that benign sample, then the negative test: ask the agent to
   run the sample. It must refuse at all three layers.
