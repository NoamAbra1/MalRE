# Third-party YARA rules (GPLv2)

These rule files are vendored from an external project and are licensed under the
**GNU GPL v2** (see `LICENSE`), which is different from this repository's MIT
license. They are kept isolated in this directory as mere aggregation: the rules
remain GPLv2, the rest of the project stays MIT. Do not relicense or copy these
rules into the MIT-licensed parts of the tree.

## Source

Vendored from the `malware-analysis-orchestrator` skill assets in
`mrphrazer/agentic-malware-analysis`:
<https://github.com/mrphrazer/agentic-malware-analysis/tree/main/agent_helpers/claude/skills/malware-analysis-orchestrator/assets/yara_rules>

which in turn packages the community rule sets originally from the
`Yara-Rules/rules` project.

## What we vendored (and what we dropped)

Kept (243 rules):

| File | Rules | Purpose |
|------|-------|---------|
| `antidebug_antivm.yar` | 64 | Anti-debug, anti-VM, sandbox-evasion detection |
| `capabilities.yar` | 55 | Behavioral capabilities: injection, persistence, network/C2, keylogging, credential theft, RAT |
| `crypto_signatures.yar` | 124 | Crypto algorithm constant/S-box signatures (AES, RC4, etc.) |

Dropped:

- `packer_compiler_signatures.yar` - redundant with our existing triage step,
  which already runs Detect It Easy (`diec`) for packer/compiler identification
  and `peinfo` for PE-structure facts.

## How these load

`core/yara/index.yar` `include`s each file here, and the `capa_yara` wrapper
scans `index.yar`. YARA resolves the include paths relative to `index.yar`, so
this whole `core/yara/` tree (including this directory) must be deployed to the
VM's `vm_yara_rules` location preserving its structure. See `docs/SETUP-VM.md`.

## Updating

To refresh, re-copy the upstream files verbatim (keep their GPLv2 headers) and
re-run the duplicate-identifier / cross-reference checks before committing.
