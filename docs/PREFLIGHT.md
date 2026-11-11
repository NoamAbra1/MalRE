# Preflight - run this before your first `/triage` on a new lab

Every item here was a real failure during the first live engagement. Each has a command that
proves it, so nothing is assumed. Work top to bottom; the whole list takes a few minutes.

`[HOST]` = the clean control machine. `[VM]` = the analysis VM.

---

## 1. Host: Python + uv

| Need | Why | Verify |
|---|---|---|
| Python 3.11+ | `pyproject.toml` `requires-python` | `python -V` |
| `uv` **on PATH** | `adapters/claude-code/.mcp.json` launches the MCP server with bare `uv`. `python -m uv` working is NOT enough - if `uv` is not on PATH the MCP server never starts and every command silently has no tools. | `uv --version` |

If `uv --version` fails but `python -m uv --version` works, fix PATH (or install with the official
installer) before continuing.

```bash
uv sync                    # add --extra tui for the TUI, --extra dev to run the tests
```

Optional: `uv sync --extra tui` for the live analyze TUI (verify with
`uv run python -c "import claude_agent_sdk, textual"`; see [`tui/README.md`](../tui/README.md)).

## 2. Host: runner config

```bash
cp config/runner.example.toml config/runner.toml
```
Set `[transport] host/user/key_path/port` and every `[paths.tools]` entry to the VM's real paths.
`config/runner.toml` is gitignored.

## 3. Host: SSH to the VM (two separate checks)

`SSHTransport` uses paramiko with `RejectPolicy()` + `load_system_host_keys()`. **An unknown host
key is a hard failure**, so a working `ssh` on the command line is not sufficient - the key must be
in `known_hosts`.

```bash
ssh -i <key_path> <user>@<VM-IP> "hostname"      # must print the VM hostname, no password prompt
grep <VM-IP> ~/.ssh/known_hosts                  # must print a line
```
If the second command prints nothing, connect once interactively and accept the key, or
`ssh-keyscan -H <VM-IP> >> ~/.ssh/known_hosts`.

The IP in `known_hosts` must be the **same** IP written in `runner.toml`. If the VM is on DHCP and
its address changes, both must be updated.

## 4. VM: a JDK for Ghidra

Ghidra will not launch without a supported JDK (Ghidra 12 needs JDK 21+; JDK 25 is known good).
Without one the launcher prompts interactively and the run hangs.

```bat
java -version
java -cp C:\ghidra\support\LaunchSupport.jar LaunchSupport C:\ghidra -jdk_home
```
The second command must print a JDK path and exit 0. That is the exact check Ghidra itself performs.

## 5. VM: analysis tools exist at the configured paths

Every path in `[paths.tools]` must exist. Quick check:

```bat
for %T in (C:\tools\die\diec.exe C:\tools\capa\capa.exe C:\tools\floss\floss.exe ^
           C:\tools\sysinternals\sigcheck.exe C:\tools\sysinternals\strings.exe ^
           C:\tools\yara\yara64.exe C:\ghidra\support\analyzeHeadless.bat) do @if exist %T (echo OK %T) else (echo MISSING %T)
```

Sysinternals EULA is handled in code (`-accepteula` on both sigcheck and strings), so no manual
first-run click is needed - and it keeps working after a snapshot revert.

## 6. VM: Python + helper libs

```bat
python --version
python -c "import pefile, ppdeep, cryptography; print('vm libs ok')"
```
The VM has no internet, so `pip install -r requirements-vm.txt` will fail there. Download the
wheels on the host (`pip download -r requirements-vm.txt -d wheels`), copy the directory over,
and `pip install --no-index --no-deps wheels\*.whl` on the VM.

`ppdeep` missing only costs `sample_metadata.hashes.ssdeep` (hash_helper degrades quietly);
`cryptography` missing only surfaces when an AES `decode_blob` is attempted; `pefile` missing
costs the entire PE parse.

## 7. VM: deploy helpers and rules

Copy to the VM (paths must match `runner.toml`):

- `core/runner/vmtools/*` -> `vm_helpers_dir` (e.g. `C:\agent-helpers\`)
  - **`*.py` helpers**: `hash_helper.py`, `peinfo_helper.py`, `decode_blob.py`, `custom_step.py`, `find_blobs.py`
    (`decode_blob.py` runs built-in steps without `custom_step.py` but refuses custom steps with a clear
    error when it is missing)
  - **`GhidraExport.java`** - the decompilation post-script. Ghidra 12 removed the embedded Jython,
    so a `.py` post-script cannot load. Nothing to install: Ghidra compiles `.java` on the fly.
  - **`GhidraQuery.java`** - the query post-script behind `ghidra_function`/`ghidra_xrefs`/
    `ghidra_slice`/`ghidra_disasm`. Reopens the project `GhidraExport.java` left behind with `-process
    -noanalysis` instead of re-importing. Required, not optional: without it the query tools
    report "no Ghidra project" even when `ghidra_decompile` has already run.
- `core/yara/` (whole tree, including `third_party/`) -> `vm_yara_rules`, structure preserved.
  The wrapper scans `index.yar`, which `include`s `third_party/` by relative path.

```bat
dir C:\agent-helpers\hash_helper.py C:\agent-helpers\peinfo_helper.py C:\agent-helpers\decode_blob.py C:\agent-helpers\custom_step.py C:\agent-helpers\find_blobs.py C:\agent-helpers\GhidraExport.java
dir C:\agent-helpers\GhidraQuery.java
dir C:\agent-helpers\yara\index.yar
```

**Re-deploy after any snapshot revert**, and re-deploy `GhidraExport.java`/`GhidraQuery.java`
whenever either changes - a stale copy on the VM silently produces old behaviour.

## 8. VM: network isolation (safety invariant, verify every time)

```bat
ping -n 1 -w 3000 8.8.8.8
```
Must fail (100% loss). If the VM has internet, stop and fix the network before touching a sample.

## 9. Place the sample (on the VM)

```
C:\cases\<NNN>-<sha256[:12]>\sample\<sha256>.bin      read-only (attrib +R)
```
The directory name **must** match `NNN-<first 12 hex of sha256>` (e.g. `001-aa7e53ad3b05`) - the
runner's regex is `^(\d{3,})-([0-9a-f]{12})$`, and a non-matching folder is ignored, so `init_case`
will create a new empty case and report `sample_present: false`. `NNN` can be any unused number;
cases are found by the hash. The README's "Your first analysis" section scripts this step.

```bat
certutil -hashfile <path>\<sha256>.bin SHA256      REM must equal the filename
attrib <path>\<sha256>.bin                          REM must show R
```
Never keep an `.exe` extension; never double-click anything in this VM.

## 10. End-to-end smoke test

```
/triage <sha256>
```
Expect a signature/compiler/packer verdict and `routing`. Then `/analyze <sha256>`.

Sanity checks on the output - each of these caught a real bug:
- `signature_status` is populated (not empty) -> the UTF-16 decode path works.
- `strings_raw.txt` is large and contains sample strings, not licence text.
- `decompilation/functions.json` and `decompilation/decompiled/*.c` exist and are non-empty
  -> the Ghidra post-script actually ran. **`analyzeHeadless` exits 0 even when the post-script
  fails**, so an empty `decompilation/` is the only signal that something broke.
- `ghidra_raw.txt` contains `GhidraExport: done - N function(s) decompiled`. If that line is
  missing, the post-script threw - read the file for the exception.

---

## Operational limits worth knowing before you start

- **FLOSS refuses to deobfuscate files larger than 16 MB** (`0x1000000`) - a hard cap, no flag.
  Padded samples therefore yield static strings only, and "no IOCs found" may simply mean
  "not decoded". Check the file size before trusting an empty indicator set.
- **A tool that prompts will hang the run forever** - paramiko leaves stdin open, so an
  interactive prompt blocks with no output and no timeout. If a step produces nothing for a long
  time, suspect a prompt, not slowness.
- **Ghidra runtime** on a 23 MB Go binary with ~2300 functions was ~4.5 min. Slower than that with
  zero output is a hang, not work in progress.
- **Skipped functions**: `GhidraExport.java` gives each function 30s and logs a WARN on timeout.
  Grep `ghidra_raw.txt` for `WARN - could not decompile` and re-run those with
  `ghidra_function(sha256, name_or_addr)` (600s budget) before drawing conclusions - on the
  first engagement, the one skipped function was the only place the sample resolved its
  Windows APIs.
