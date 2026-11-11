# Deep Code Analysis Methodology

Goal: reconstruct core logic from decompiler output (`ghidra_decompile` for
native, `dotnet_decompile` for managed). Use `rank_signals_tool` to decide which
functions/indicators to inspect first.

For native (Ghidra): `ghidra_decompile` now produces an **index**, not a dump.
Read it before reading any code, with `read_artifact(sha256, "decompilation/<file>")` - the case lives on the VM, so this is the only way to see it before `pull_report`:

1. `decompilation/functions.json` - every function with `origin`, size, callers,
   callees, depth, API-call count and `priority`. A function with
   `"decompiled": false` is **not yet read**, never "not present".
2. `decompilation/api_resolution.json` - every `LoadLibrary` / `GetProcAddress` /
   `LazyProc` / `Syscall` site, with each argument marked `literal` or `computed`.
   A `computed` argument means the API name is built at runtime: no plaintext API
   or C2 string will exist to find.
3. `decompilation/strings.json` - defined strings including Go string structs,
   with the functions that reference them. Use this when FLOSS returns nothing.
   An empty `api_resolution.json` means no *named* resolver (`GetProcAddress` and
   friends) was called. It does NOT mean the sample resolves its APIs statically:
   hash-based resolution that walks the PEB and matches exports by hash imports
   nothing and is invisible here. Check for that pattern by hand in the decompiled
   code of any function flagged with a large unexplained constant loop.
   Likewise `origin: "unknown"` means the toolchain was not recognised, not that
   the function is uninteresting; treat unknown as sample code.
4. `decompilation/coverage.json` - what was and was not decompiled.

`grep_artifacts(sha256, "GetProcAddress", glob="decompilation/*")` finds every file that names an API or string.

Then read the `.c` files for functions of `origin: "sample"` **or `"unknown"`**
and trace execution -> persistence -> evasion -> C2 -> action-on-objectives.
Both, everywhere in this document: only a Go binary ever gets `sample`, so on a
stripped MSVC, Delphi or packed binary the sample's own code is entirely
`unknown`, and reading only `sample` would mean reading nothing at all.

**Update every hypothesis you traced before writing the report.** Each one gets
a `status` of `confirmed` or `refuted` and a `resolution` naming the function
and what in it decided the matter, or it stays `open` and is reported as
untested. A hypothesis was formed from imports and strings before any code was
read; leaving it untouched ships that formation-time confidence as if
decompilation had endorsed it. Refuted hypotheses stay in the state - they are
the record that the question was asked. See `25-hypotheses.md`.

**No claim of absence ("no C2", "no persistence", "no injection") may be made
except within stated coverage.** Cite `coverage.json` alongside any such claim.
A `failed` entry whose function is `origin: "sample"` or `"unknown"` is a hole
in the evidence, not a detail: on case 001 exactly one such function contained
the only Windows API resolution in the binary, and the verdict drawn without it
was wrong.

`not_decompiled` matters as much as `failed`. Read its `reason`:
`sample_origin_over_budget` means the sample had more functions than the
400-slot budget and some of its own code was never decompiled - the same hole.
`below_priority_cutoff` is the non-sample bucket's 60-slot line and is not a
hole, because sample-origin and unknown-origin functions are budgeted above it.

**`decompiled` is not `read`.** Record each function in
`code_analysis.traced_functions` as you actually open its `.c` file, as either
`name` or `name@entry` - both credit the read. `pull_report` names every
function of origin `sample` **or `unknown`** that decompiled cleanly and never got
traced. `unknown` counts because only a Go binary ever gets origin `sample`: on an
MSVC binary the sample's own code is all `unknown`, so treating `unknown` as
someone else's code would silently excuse the whole sample from tracing,
and that list is a coverage hole exactly like `failed`. Case 001 decompiled all 20
of its own functions with `failed: 0`, and a later pass still reported the decoder
and the relocation stage as "NOT FOUND" because nobody opened those two files.
Where a sample buries real logic in generated filler (case 001: ~1% of 4,900 lines),
skimming the file does not count as tracing it.

### The ranked walk

Never open a `.c` file at random. That is how case 001 produced two wrong
verdicts with this same index available. Sort `functions.json` by `priority` and
walk:

0. **Read `api_resolution.json` first.** Its literal arguments usually name the
   technique before you have read a line of code. On case 002 they named
   `NtAllocateVirtualMemory` and `NtProtectVirtualMemory` against `ntdll.dll`,
   which is the whole finding.
1. **Read the #1-ranked function** whose `origin` is `sample` or `unknown`. On
   case 002 that function was the answer outright: it tested each resolved ntdll
   export's first byte for `0xE9` and advanced the pointer 5 bytes, which is EDR
   un-hooking and has no benign reading.
2. **Walk its callers one hop at a time** via `callgraph.json`, up to `main`. The
   immediate caller is the orchestrator, and it carries the constants as literal
   arguments: blob address, blob length, decode key. Where no decoder names an
   address, `find_blob_candidates` proposes regions by entropy and always
   reports the overlay - a dropper's overlay payload is often plain text, so no
   entropy threshold can find it. Its bounds are window-granular candidates,
   not extents, and an empty list means "nothing above this threshold", never
   "no payload". Case 002's was
   `FUN_004012ca(&DAT_00412000, 0x983)` calling
   `FUN_0040116c(buf, 0x983, 0x77, 0x88)`.
3. **From `main`, read the functions it calls in call order.** That is the gate
   chain. The gates define the conditions under which the sample does nothing at
   all, which is exactly what an automated sandbox gets wrong: case 002 exits
   silently below 2 CPUs or 2 GB of RAM and would be reported as benign.
4. **Discount tiny high-fan-in functions.** A four-line function called from the
   head of many others is an anti-tamper or integrity guard, not business logic.
   Case 002's `FUN_00401375` had 6 callers and only checked that two globals
   still summed to `0xFFFF` before falling into invalid instructions. High fan-in
   is not importance. Do not spend the walk's first hops on it.
5. **Read the decoder last, only to confirm the transform.** Compose its
   operations into one key before calling `decode_blob`: `^0x88` followed by
   `^0x77` is `^0xFF`. Where the decoder is not XOR, name the transform instead:
   `rc4_key=`,
   `chacha20_key=` with `chacha20_nonce=` (8 bytes: original layout, 12: RFC
   8439) and an explicit `chacha20_counter=` (a round loop whose diagonal
   quarter-rounds are not (0,5,10,15) (1,6,11,12) (2,7,8,13) (3,4,9,14) is a
   `transforms=[{"chacha20": {..., "diagonals": [[a,b,c,d], ...]}}]` chain step,
   indices read off the disassembly - check them against the round loop, not
   the decompiled C),
   `add=` (one hex byte, mod 256 - a subtraction of 0x10 is `f0`),
   `rol=` (0-7 bits - a rotate right of 3 is 5), `base64=True`,
   `inflate="zlib"|"gzip"|"raw"`, or `aes_key=` with an explicit `aes_mode` of
   cbc/ecb/ctr/cfb/gcm. One transform per call.
   A decoder no listed transform or chain expresses is a `custom` chain step ("Run-written
   decoders" under "After a decode: follow the output").
   `decode_blob` applies exactly the transform you give it, so a
   half-composed key returns noise and invites the conclusion that the blob is
   not code.
6. **Read `decode_blob` output as evidence.** `starts_with_mz` means an embedded
   PE. A prologue that contains a PEB access - `fs:[0x30]` on x86, encoded
   `64 a1 30 00 00 00`, or `gs:[0x60]` on x64, encoded
   `65 48 8b 04 25 60 00 00 00` - is position-independent shellcode walking
   the PEB to resolve its own APIs. A 16-byte hexdump line can split those
   bytes across two lines, so read them as bytes, not as a string to match.
   Such a payload has no import table and no API-name strings, so the absence
   of both is expected and is not evidence that the blob is inert. Strings
   under `reversed` are as real as strings under `forward`: on case 002 the
   bare C2 address turns up in the forward ASCII pass, but the endpoint-to-port
   mapping, channel flags, and build date - the actual configuration - were
   stored character-reversed and are recovered only from the reversed pass.
7. **Chains and batches.** When the decoder applies several operations, give
   `decode_blob` the decoder's own order: `transforms=[{"aes": {"key": ...,
   "mode": "cbc"}}, {"xor": "<16-byte key>"}, {"reverse": true}]` (case 011's
   config). When one routine decrypts a table of entries under one key with a
   different iv each, give every entry at once: `ranges=[{"offset": ...,
   "length": ..., "iv": ...}, ...]`. Never compose steps in your head.
   An aPLib depack stub - a bit-at-a-time tag loop whose match-length
   adjustments compare the offset against `0x7d00`, `0x500` and `0x80` - is the
   chain step `transforms=[{"aplib": true}]`, also accepted by `extract_child`.
   Take the stream's start from the pointer the stub is handed; the stream
   carries its own end marker, so a length that overshoots is harmless and one
   that undershoots is refused as truncated.
8. **Shellcode layers.** A shellcode child (`sc32`/`sc64`) has no import table and
   no section table, so `pe_info` returns `not_applicable`, `decode_blob` and
   `extract_child` take `offset` only, and an empty `api_resolution.json` is
   expected - the PEB-walking pattern above applies.

Where to point it: a YARA match offset (`indicators.yara_matches[].offsets`) and
a capa match address (`indicators.capa_matches[].addresses`) are both concrete
candidates the pipeline already produced. Prefer one of those over a hand-picked
address.

`decode_blob` is the only sanctioned way to read sample bytes. Nothing else may
shell out to reach them.

### The investigation loop

The index tells you a call argument is `computed`. It does not tell you what
computes it. That is what the query tools are for, and they run against the
Ghidra project retained from the index pass - no re-analysis.

1. Read `api_resolution.json`. For every site with a `computed` argument:
2. `ghidra_slice(sha256, caller, site, arg_index)` -> the producing function.
3. `ghidra_function(sha256, producer)` -> its decompiled C at a 600s budget.
4. Repeat from 2 on any computed argument inside the producer.
5. `ghidra_xrefs(sha256, symbol)` when you need who calls a function, or what
   data it touches - on a Go binary imports appear as data references, not calls.

Stop when no computed argument is unresolved, or when your budget is spent, and
**state which**. A slice with `resolved: false` carries `nodes_walked`,
`depth_reached` and `truncated_reason`: report it as an open question. It is not
evidence that the argument has no producer.

### After a decode: follow the output

A decode that does not read as plaintext is a layer, not a failure. When
`decode_blob` returns bytes that are structured but not readable - the same
prefix at the start of every fixed-size entry, every entry ending in the same
byte, entropy well below random - the cipher step was right and another
transform follows it. The code that consumes the output names that transform:
trace the output buffer FORWARD from the decrypt call to the next operation on
it (a loop over the buffer, a call that takes it, a copy into another buffer),
read that operation's constants off the code, and add it as the next step of
the same `transforms` chain. A repeating XOR over each entry, a byte-wise add
or rotate, a second cipher: each is one more step, in the decoder's order. When
the code restarts the key at each entry (an index into the key that resets per
entry, or a fresh key schedule per call), one step over the whole range is
wrong for every entry after the first: give `ranges` with one range per entry
instead.

The decoded bytes may CONFIRM a key you read off the code - a known plaintext
such as `http` or `MZ` lining up is a check - but they never SOURCE one. A key
derived from a guessed plaintext is unsourced even when it decodes every entry
(a repeating XOR recovered from `http` will): cite the instruction that
produces the key, and until you find it, report the key as a hypothesis, not a
recovery.

When the next transform is position-dependent in a way the chain cannot name
(a key that changes per byte by a formula, such as `(i+1)*K`), compute the
keystream from the code's own formula for the range and apply it as one `xor`
step, showing the arithmetic for at least two positions. Use the `transforms`
form for a key longer than 64 bytes. Built-in transforms and composed chains
stay preferred whenever they express the decoder.

Run-written decoders. Only for what the built-ins and composed chains (the
xor-keystream route included) cannot express - a modified cipher round, a
stateful or non-XOR key schedule - write one
`{"custom": {"name", "source", "params"}}` step. `source` defines
`def decode(data, params)`, bytes in and bytes out, written from the decompiled
or disassembled decoder, never from memory of a similar algorithm; prefer the
disassembly for a near-variant of a decoder you already have, and emulating a
short arithmetic loop from the disassembly text is allowed. Sample code is never
run. The gate is a positive allowlist: imports, attributes and builtins are
listed in `core/runner/vmtools/custom_step.py` (`ALLOWED_IMPORTS`,
`ALLOWED_ATTRIBUTES`, `SAFE_BUILTINS`). Identifiers and string constants
starting with `_` are refused, so `for _ in range(n)` fails - use a named loop
variable - and so are attribute assignment or deletion and `class`
statements. Accept the output only if the consumer code's own check passes
(magic, PE header, printable text); otherwise report "decoded, unverified".
The decoder is run-written and unreviewed: name every one in the report as
"run-written, unreviewed: <name> (<source_sha256[:12]>)", taking the prefix from
the echoed `source_sha256` in `source.transform`; `uv run python
scripts/pending_decoders.py` lists the decoders awaiting review.

`blocked_by: tooling` is for a transform with no built-in, no chain and no
custom step that could be written or verified; until then the blob is not
undecoded, it is half-decoded, and the report says which step is missing.

The consumer is often not in the decompiled function at all: a flattened
dispatcher jumps into code Ghidra never made into a function. That is the next
section.

### Code outside functions

When the control-flow-hole alert fires, the sample's dispatch logic lives in
regions `decompilation/holes.json` lists, and no decompiled `.c` file contains
it. `ghidra_function`, `ghidra_xrefs` and `ghidra_slice` cannot open those
addresses ("function not found"). `ghidra_disasm` can:

1. In `holes.json`, find the `unresolved_jumps` entry whose `function` is the
   one you are tracing - that is where it leaves the decompiled code.
2. The decompiled C shows the jump as an indexed table read
   (`(*(code **)(&DAT_x + idx * 8))()`, or Ghidra's `UNRECOVERED_JUMPTABLE`).
   Recover the index from the code, and read the slot size and meaning off the
   code too - the stride `K` in `idx * K`, and what is done with the loaded
   value:
   - jumped to directly: an absolute pointer (8 bytes on x64, 4 on x86);
   - added to the image base (MSVC x64): a 4-byte RVA;
   - added to the table address (clang): a signed 4-byte offset relative to the table.

   Read the slot as raw bytes with `decode_blob(sha256, va=<table + idx * K>,
   length=K)` (little-endian) and turn it into an address the way the code
   does.
3. Find the region in `holes.json` whose `start`/`end` holds that target
   (`grep_artifacts` on `decompilation/holes.json`; regions are in address
   order).
4. Read the region with `ghidra_disasm(sha256, va=<start>, length=<length>)`.
   It reads at most 0x1000 bytes per call, so step `va` through a longer region
   rather than reading one window as the whole of it. Each jump or call target is
   named, and `(outside any function)` marks the next region to read. A run of
   `db` lines means the sweep started mid-instruction or ran into data: restart
   at a known instruction boundary. Before matching a memory operand to a decompiled
   variable, map Ghidra's `local_N` to a stack offset from the function's
   prologue: with P pushes and `sub rsp, S`, `local_N` is
   `[rsp + 8*P + S - N]` once the prologue has run. Check the mapping against
   one variable whose offset you can see in both views before relying on it.
5. A jump inside the region is another slot in the same kind of table (these
   are the `unresolved_jumps` entries with no `function`): recover its index
   from the disassembly and repeat from 2.

A region you did not read is code you did not read: an absence claim (no C2,
no persistence) cannot cover it, and LIMITS names the regions left unread.

The same tool covers two more gaps:
- **A function that fails to decompile** (`failed` in `coverage.json`, or
  `ghidra_function` timing out) gets read with `ghidra_disasm` from its entry. It
  is not left unread.
- **A decompiled constant that decides the verdict or a hypothesis** (a state or
  flag value, a structure field, a key byte) gets checked against the instruction
  that stores it, when the decompiler's field order or stack naming could be
  wrong. Say which view you relied on.

For managed (.NET, ilspycmd): focus on module/type initializers (`.cctor`), main
forms, assembly-loading, and any embedded resource decryption.

`dotnet_decompile` returns the same `indicators.capabilities` vector the native
path gets, read from the assembly's `[DllImport]` declarations - a managed PE's
import table is only `mscoree.dll`, so those declarations *are* its imports. Run
`rank_signals_tool` again after it: on a .NET sample the first ranking, taken
before decompilation, had nothing to rank.

A `managed_loader` capability (`Assembly.Load`, `Activator.CreateInstance`,
`GetManifestResourceStream`) is the crypter shape: the decompiled code you are
reading is a shell, and the real payload is an encrypted resource. Treat the
decompiled source as the loader, not the malware, and say so in the report.

Reverse the obfuscation: identify custom XOR loops, RC4 key schedules, AES IVs;
recover keys/salts where present. Translate obfuscated blocks into plain
human-readable explanations.

Persist a `code_analysis` patch via `update_state`. The decompiled `.c`/`.cs`
files are in the case `decompilation/` dir (text, pulled to host on report). Cite
function names/addresses for each claim. When a routine is too packed/obfuscated
for static recovery, say so and recommend the manual VM deep-dive (dnSpy/x64dbg).
