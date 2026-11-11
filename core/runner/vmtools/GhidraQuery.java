/* Ghidra headless post-script: answer ONE targeted question about a program that has
 * already been imported and analyzed.
 *
 * VM-ONLY - this runs inside Ghidra's JVM as a GhidraScript, NOT in the host Python
 * environment, so it cannot be unit-tested on the host. Ghidra compiles it on the fly;
 * there is no build step. Its stdout and JSON contract IS testable on the host, and is
 * (core/runner/tools/ + tests/).
 *
 * One file, one public class, four modes: Ghidra compiles a single .java GhidraScript on
 * the fly and does not reliably compile sibling helper classes from the same scriptPath,
 * so three scripts would mean three copies of the JSON writer and the function lookup.
 *
 * Usage. No -import and no -deleteProject: the project the indexing pass left behind is
 * reopened, which is what makes a query cost seconds instead of the full analysis run.
 *   analyzeHeadless <proj_dir> <proj_name> -process <sha256>.bin -noanalysis
 *       -scriptPath <script_dir> -postScript GhidraQuery.java <mode> <out_dir> <arg...>
 *
 * Script args:
 *   [0] mode - "function" | "xrefs" | "slice" | "disasm"
 *   [1] absolute path to the output directory
 *   function: [2] function name or hex entry address
 *   xrefs:    [2] function name or hex entry address
 *   slice:    [2] function, [3] call site address, [4] zero-based argument index
 *   disasm:   [2] start address, [3] length in bytes (both hex, length <= MAX_DISASM_BYTES)
 *
 * Output, one artifact per run, under <out_dir>:
 *   func_<stem>.c                     raw decompiled C, no JSON wrapper
 *   xrefs_<stem>.json                 callers, callees, data_refs
 *   slice_<stem>_<site>_arg<n>.json   backward data-flow walk of one call argument
 *   disasm_<start>_<len>.txt          linear-sweep listing, one instruction per line
 * where <stem> is the sanitized function name plus its entry address.
 *
 * stdout contract parsed by the host wrappers:
 *   "GhidraQuery: mode=<mode> program=<name>"
 *   "GhidraQuery: ERROR - <reason>"
 *   "GhidraQuery: done - <mode> wrote <file>"
 * The trailing "done" line is the ONLY positive proof the script ran to completion:
 * analyzeHeadless exits 0 even when a post-script throws or fails to compile, so its
 * absence is how the wrapper detects a silent failure. Never emit it on an error path.
 *
 * The same rule inside the slice artifact: a walk that cannot be resolved reports
 * resolved=false together with nodes_walked, depth_reached and truncated_reason. An empty
 * producers list is never reported as a resolved answer - a confident "nothing found" is
 * the failure mode this pipeline exists to remove.
 */

import java.io.File;
import java.io.PrintWriter;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.util.PseudoDisassembler;
import ghidra.app.util.PseudoInstruction;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.data.StringDataInstance;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;

public class GhidraQuery extends GhidraScript {

    /* The long rung outright, not a ladder. Phase A measured the function these queries
     * exist to interrogate (main.pdbxgnfcwzkvgendyiq, 36 KB) failing at 30s and completing
     * at 300s; a query answers one question, so it can afford the wait. */
    private static final int DECOMPILE_SECS = 600;

    private static final int MAX_SLICE_NODES = 400;
    private static final int MAX_SLICE_DEPTH = 24;
    private static final int MAX_STEM_CHARS = 120;
    private static final int MAX_STRING_CHARS = 256;
    private static final int MAX_BYTES_PREVIEW = 32;
    /* ponytail: flat cap on data_refs, no ranking. A function touching more distinct data
     * addresses than this loses the tail; rank by reference count if a real target hits it. */
    private static final int MAX_DATA_REFS = 512;
    /* One window per call keeps the artifact readable; longer regions are stepped through. */
    private static final long MAX_DISASM_BYTES = 0x1000;

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 2) {
            println("GhidraQuery: ERROR - need <mode> <out_dir> <arg...>");
            return;
        }
        String mode = args[0];
        File outDir = new File(args[1]);
        outDir.mkdirs();

        try {
            println("GhidraQuery: mode=" + mode + " program=" + currentProgram.getName());
            if ("function".equals(mode)) {
                if (args.length < 3) {
                    println("GhidraQuery: ERROR - function needs <name_or_addr>");
                    return;
                }
                modeFunction(outDir, args[2]);
            } else if ("xrefs".equals(mode)) {
                if (args.length < 3) {
                    println("GhidraQuery: ERROR - xrefs needs <name_or_addr>");
                    return;
                }
                modeXrefs(outDir, args[2]);
            } else if ("slice".equals(mode)) {
                if (args.length < 5) {
                    println("GhidraQuery: ERROR - slice needs <function> <callsite> <arg_index>");
                    return;
                }
                modeSlice(outDir, args[2], args[3], args[4]);
            } else if ("disasm".equals(mode)) {
                if (args.length < 4) {
                    println("GhidraQuery: ERROR - disasm needs <start> <length>");
                    return;
                }
                modeDisasm(outDir, args[2], args[3]);
            } else {
                println("GhidraQuery: ERROR - unknown mode: " + mode);
            }
        } catch (Throwable t) {
            // No "done" line here, deliberately: it is the host's only proof of success.
            println("GhidraQuery: ERROR - fatal: " + describe(t));
        }
    }

    // --- mode: function ---

    private void modeFunction(File outDir, String needle) throws Exception {
        Function f = findFunction(needle);
        if (f == null) {
            println("GhidraQuery: ERROR - function not found: " + needle);
            return;
        }
        String cText = decompileC(f);
        if (cText == null) {
            println("GhidraQuery: ERROR - decompile failed for " + f.getName()
                    + " @ " + f.getEntryPoint() + " within " + DECOMPILE_SECS + "s");
            return;
        }
        File out = new File(outDir, "func_" + stemOf(f) + ".c");
        writeText(out, cText);
        println("GhidraQuery: done - function wrote " + out.getName());
    }

    // --- mode: xrefs ---

    private void modeXrefs(File outDir, String needle) throws Exception {
        Function f = findFunction(needle);
        if (f == null) {
            println("GhidraQuery: ERROR - function not found: " + needle);
            return;
        }
        ReferenceManager rm = currentProgram.getReferenceManager();
        JsonBuf j = new JsonBuf();
        j.obj();
        j.kv("symbol", f.getName());
        j.kv("entry", f.getEntryPoint().toString());

        j.key("callers");
        j.arr();
        try {
            ReferenceIterator ri = rm.getReferencesTo(f.getEntryPoint());
            while (ri.hasNext()) {
                if (monitor.isCancelled()) {
                    break;
                }
                Reference r = ri.next();
                if (!r.getReferenceType().isCall()) {
                    continue;
                }
                Function c = currentProgram.getFunctionManager()
                        .getFunctionContaining(r.getFromAddress());
                j.obj();
                j.kv("name", c == null ? null : c.getName());
                j.kv("entry", c == null ? null : c.getEntryPoint().toString());
                j.kv("site", r.getFromAddress().toString());
                j.end('}');
            }
        } catch (Throwable t) {
            warn("caller enumeration", t);
        }
        j.end(']');

        j.key("callees");
        j.arr();
        Set<Function> called;
        try {
            called = f.getCalledFunctions(monitor);
        } catch (Throwable t) {
            called = Collections.emptySet();
        }
        for (Function callee : called) {
            if (monitor.isCancelled()) {
                break;
            }
            Function target = callee.isThunk() ? callee.getThunkedFunction(true) : callee;
            if (target == null) {
                target = callee;
            }
            j.obj();
            j.kv("name", target.getName());
            j.kv("entry", target.getEntryPoint().toString());
            j.end('}');
        }
        j.end(']');

        j.key("data_refs");
        j.arr();
        emitDataRefs(j, rm, f);
        j.end(']');

        j.end('}');
        File out = new File(outDir, "xrefs_" + stemOf(f) + ".json");
        writeText(out, j.toString());
        println("GhidraQuery: done - xrefs wrote " + out.getName());
    }

    /* Data references, not just CALL edges, because on the live Go/386 sample there is no
     * CALL instruction to an imported API at all: the IAT slot is read as data and
     * dispatched through runtime.asmstdcall, so a call-edge-only view names none of the 44
     * imports. For a Go binary this list is where an import becomes visible, which is why
     * an address that forwards to an external function is emitted by name rather than as a
     * hex preview of four pointer bytes. */
    private void emitDataRefs(JsonBuf j, ReferenceManager rm, Function f) {
        Set<String> seen = new LinkedHashSet<>();
        try {
            AddressIterator srcs = rm.getReferenceSourceIterator(f.getBody(), true);
            while (srcs.hasNext()) {
                if (monitor.isCancelled() || seen.size() >= MAX_DATA_REFS) {
                    break;
                }
                for (Reference r : rm.getReferencesFrom(srcs.next())) {
                    Address to = r.getToAddress();
                    if (to == null || !isDataAddress(to)) {
                        continue;
                    }
                    if (!seen.add(to.toString())) {
                        continue;
                    }
                    emitDataRef(j, rm, to);
                    if (seen.size() >= MAX_DATA_REFS) {
                        break;
                    }
                }
            }
        } catch (Throwable t) {
            warn("data reference enumeration", t);
        }
    }

    private void emitDataRef(JsonBuf j, ReferenceManager rm, Address to) {
        String kind = "bytes";
        String value = null;
        Data d = dataAt(to);
        String str = stringOf(d);
        if (str != null) {
            kind = isUnicode(d) ? "unicode" : "c";
            value = str;
        } else {
            String api = importBehind(rm, to);
            if (api != null) {
                kind = "import";
                value = api;
            } else {
                value = hexPreview(to, d == null ? MAX_BYTES_PREVIEW : d.getLength());
            }
        }
        j.obj();
        j.kv("addr", to.toString());
        j.kv("kind", kind);
        j.kv("value", value);
        j.end('}');
    }

    /* One hop only, and only out of non-executable memory: an import is reached through
     * exactly one linkage slot, the IAT pointer the trampoline loads. */
    private String importBehind(ReferenceManager rm, Address to) {
        try {
            for (Reference r : rm.getReferencesFrom(to)) {
                Address next = r.getToAddress();
                if (next == null || next.equals(to)) {
                    continue;
                }
                Function f = currentProgram.getFunctionManager().getFunctionAt(next);
                if (f != null) {
                    Function target = f.isThunk() ? f.getThunkedFunction(true) : f;
                    if (target != null && target.isExternal()) {
                        return target.getName();
                    }
                }
                if (next.isExternalAddress()) {
                    Symbol s = currentProgram.getSymbolTable().getPrimarySymbol(next);
                    if (s != null) {
                        return s.getName();
                    }
                }
            }
        } catch (Throwable t) {
            // A slot that cannot be followed simply is not an import; the byte preview stands.
        }
        return null;
    }

    // --- mode: disasm ---

    /* For what the other modes cannot open: code Ghidra never made into a function, and
     * functions whose decompile fails. PseudoDisassembler decodes without creating
     * instructions, so the retained project stays exactly as the index pass left it. */
    private void modeDisasm(File outDir, String startArg, String lengthArg) throws Exception {
        long length;
        Address start;
        try {
            start = toAddress(Long.decode(startArg.trim()));
            length = Long.decode(lengthArg.trim());
        } catch (NumberFormatException e) {
            println("GhidraQuery: ERROR - disasm needs a hex start and length, got "
                    + startArg + " " + lengthArg);
            return;
        }
        if (length <= 0 || length > MAX_DISASM_BYTES) {
            println("GhidraQuery: ERROR - disasm length must be 1.."
                    + MAX_DISASM_BYTES + ", got " + lengthArg);
            return;
        }
        Memory mem = currentProgram.getMemory();
        if (start == null || !mem.contains(start)) {
            println("GhidraQuery: ERROR - " + startArg + " is not in a loaded block");
            return;
        }

        PseudoDisassembler pd = new PseudoDisassembler(currentProgram);
        FunctionManager fm = currentProgram.getFunctionManager();
        StringBuilder sb = new StringBuilder(16384);
        String where = null;
        Address a = start;
        long swept = 0;
        while (swept < length && !monitor.isCancelled()) {
            Function f = fm.getFunctionContaining(a);
            String here = f == null ? "outside any function"
                    : "in " + f.getName() + " @ " + f.getEntryPoint();
            if (!here.equals(where)) {
                sb.append("; --- ").append(here).append(" ---\n");
                where = here;
            }
            int size;
            String text;
            try {
                PseudoInstruction ins = pd.disassemble(a);
                size = ins.getLength();
                text = String.format("%-32s %s", hexBytes(ins.getBytes()), ins) + targetsOf(ins);
            } catch (Exception e) {
                byte b;
                try {
                    b = mem.getByte(a);
                } catch (MemoryAccessException me) {
                    sb.append("; end of initialized memory at ").append(a).append('\n');
                    break;
                }
                size = 1;
                text = String.format("%-32s db 0x%02x", hexBytes(new byte[] {b}), b & 0xff);
            }
            sb.append(a).append("  ").append(text).append('\n');
            swept += size;
            Address next = a.add(size);
            if (!mem.contains(next)) {
                sb.append("; end of loaded memory at ").append(next).append('\n');
                break;
            }
            a = next;
        }

        File out = new File(outDir, "disasm_" + start + "_" + Long.toHexString(length) + ".txt");
        writeText(out, sb.toString());
        println("GhidraQuery: done - disasm wrote " + out.getName());
    }

    /* Flow targets are always named, orphan code included, because "this jump lands outside
     * any function" is the finding. A scalar is named only when it hits something real: in
     * a raw shellcode import based at 0 every small constant is also a valid address. */
    private String targetsOf(Instruction ins) {
        Set<Address> flows = new LinkedHashSet<>();
        Collections.addAll(flows, ins.getFlows());
        Set<Address> operands = new LinkedHashSet<>();
        Memory mem = currentProgram.getMemory();
        for (int i = 0; i < ins.getNumOperands(); i++) {
            for (Object o : ins.getOpObjects(i)) {
                Address t = o instanceof Address ? (Address) o
                        : o instanceof Scalar ? toAddress(((Scalar) o).getUnsignedValue()) : null;
                if (t != null && mem.contains(t) && !flows.contains(t)) {
                    operands.add(t);
                }
            }
        }
        StringBuilder sb = new StringBuilder();
        for (Address t : flows) {
            sb.append("  ; ").append(t).append(' ').append(describeTarget(t, true));
        }
        for (Address t : operands) {
            String what = describeTarget(t, false);
            if (what != null) {
                sb.append("  ; ").append(t).append(' ').append(what);
            }
        }
        return sb.toString();
    }

    private String describeTarget(Address t, boolean flow) {
        FunctionManager fm = currentProgram.getFunctionManager();
        Function f = fm.getFunctionAt(t);
        if (f != null) {
            Function target = f.isThunk() ? f.getThunkedFunction(true) : f;
            return (target == null ? f : target).getName();
        }
        String str = stringOf(dataAt(t));
        if (str != null) {
            return "\"" + jsonEscape(str) + "\"";
        }
        String api = importBehind(currentProgram.getReferenceManager(), t);
        if (api != null) {
            return "import " + api;
        }
        Symbol sym = currentProgram.getSymbolTable().getPrimarySymbol(t);
        if (sym != null && sym.getSource() != SourceType.DEFAULT) {
            return sym.getName();
        }
        if (!flow) {
            return null;
        }
        Function c = fm.getFunctionContaining(t);
        return c == null ? "(outside any function)"
                : "(in " + c.getName() + "+0x" + Long.toHexString(t.subtract(c.getEntryPoint())) + ")";
    }

    private static String hexBytes(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 3);
        for (byte b : bytes) {
            if (sb.length() > 0) {
                sb.append(' ');
            }
            sb.append(Character.forDigit((b >> 4) & 0xf, 16));
            sb.append(Character.forDigit(b & 0xf, 16));
        }
        return sb.toString();
    }

    // --- mode: slice ---

    private void modeSlice(File outDir, String needle, String siteArg, String argArg)
            throws Exception {
        Function f = findFunction(needle);
        if (f == null) {
            println("GhidraQuery: ERROR - function not found: " + needle);
            return;
        }
        Address site = resolveAddress(siteArg);
        if (site == null) {
            println("GhidraQuery: ERROR - not a valid call site address: " + siteArg);
            return;
        }
        int argIndex;
        try {
            argIndex = Integer.parseInt(argArg.trim());
        } catch (NumberFormatException e) {
            println("GhidraQuery: ERROR - not a valid argument index: " + argArg);
            return;
        }
        if (argIndex < 0) {
            println("GhidraQuery: ERROR - argument index must be >= 0: " + argArg);
            return;
        }

        Slice s = new Slice();
        s.function = f.getName();
        s.callsite = site.toString();
        s.argIndex = argIndex;

        DecompInterface ifc = openDecompiler();
        try {
            DecompileResults res;
            try {
                res = ifc.decompileFunction(f, DECOMPILE_SECS, monitor);
            } catch (Throwable t) {
                res = null;
            }
            HighFunction hf = (res == null || !res.decompileCompleted())
                    ? null : res.getHighFunction();
            if (hf == null) {
                s.truncatedReason = "decompile_failed";
                println("GhidraQuery: WARN - decompile did not complete for " + f.getName()
                        + " @ " + f.getEntryPoint() + "; the slice reports resolved=false");
            } else {
                PcodeOp call = findCallOp(hf, site);
                if (call == null) {
                    println("GhidraQuery: ERROR - no call site at " + s.callsite
                            + " in " + s.function);
                    return;
                }
                if (argIndex + 1 >= call.getNumInputs()) {
                    println("GhidraQuery: ERROR - the call at " + s.callsite + " has "
                            + (call.getNumInputs() - 1) + " argument(s); arg_index "
                            + argIndex + " is out of range");
                    return;
                }
                walkSlice(call.getInput(argIndex + 1), s);
            }
        } finally {
            ifc.dispose();
        }

        File out = new File(outDir, "slice_" + stemOf(f) + "_" + site + "_arg" + argIndex
                + ".json");
        writeText(out, buildSliceJson(s));
        println("GhidraQuery: done - slice wrote " + out.getName());
    }

    private PcodeOp findCallOp(HighFunction hf, Address site) {
        // Wildcard, not Iterator<PcodeOp>: HighFunction.getPcodeOps() is declared
        // Iterator<PcodeOpAST>, which does not assign to Iterator<PcodeOp>.
        Iterator<? extends PcodeOp> ops = hf.getPcodeOps();
        while (ops.hasNext()) {
            if (monitor.isCancelled()) {
                return null;
            }
            PcodeOp op = ops.next();
            if (op.getOpcode() != PcodeOp.CALL && op.getOpcode() != PcodeOp.CALLIND) {
                continue;
            }
            if (site.equals(op.getSeqnum().getTarget())) {
                return op;
            }
        }
        return null;
    }

    /* Explicit worklist, never recursion: a p-code definition graph has loops (MULTIEQUAL
     * around a back edge) and a stack overflow inside Ghidra's JVM would surface as a
     * missing "done" line with no reason attached. */
    private void walkSlice(Varnode root, Slice s) {
        if (root == null) {
            s.unresolved = true;
            return;
        }
        Set<Varnode> seen = Collections.newSetFromMap(new IdentityHashMap<Varnode, Boolean>());
        ArrayDeque<Step> work = new ArrayDeque<>();
        seen.add(root);
        work.add(new Step(root, 0));

        while (!work.isEmpty()) {
            if (monitor.isCancelled()) {
                s.unresolved = true;
                println("GhidraQuery: WARN - slice cancelled after " + s.nodesWalked + " node(s)");
                return;
            }
            if (s.nodesWalked >= MAX_SLICE_NODES) {
                s.truncatedReason = "node_limit";
                return;
            }
            Step cur = work.removeFirst();
            s.nodesWalked++;
            if (cur.depth > s.depthReached) {
                s.depthReached = cur.depth;
            }
            Varnode vn = cur.vn;

            if (vn.isConstant()) {
                recordConstant(s, vn.getOffset());
                continue;
            }
            if (vn.isAddress()) {
                String str = stringOf(dataAt(vn.getAddress()));
                if (str != null) {
                    s.addConstant(vn.getAddress().toString(), str);
                    continue;
                }
            }
            PcodeOp def = vn.getDef();
            if (def == null) {
                // A parameter, or an input the decompiler never reached. Naming the walk
                // unresolved is the whole point; dropping it would fake an answer.
                s.unresolved = true;
                continue;
            }
            int opc = def.getOpcode();
            if (opc == PcodeOp.CALL || opc == PcodeOp.CALLIND) {
                recordProducer(s, def);
                continue;
            }
            /* LOAD and STORE carry the address-space id as input 0. Following it would
             * record a space constant such as 0x1a1 as if it were the argument's value,
             * which is exactly the confident-but-wrong answer this mode exists to avoid. */
            int first = (opc == PcodeOp.LOAD || opc == PcodeOp.STORE) ? 1 : 0;
            if (def.getNumInputs() <= first) {
                s.unresolved = true;
                if (s.truncatedReason == null) {
                    s.truncatedReason = "unsupported_opcode";
                }
                continue;
            }
            if (cur.depth >= MAX_SLICE_DEPTH) {
                s.truncatedReason = "depth_limit";
                return;
            }
            for (int i = first; i < def.getNumInputs(); i++) {
                Varnode in = def.getInput(i);
                if (in == null || !seen.add(in)) {
                    continue;
                }
                work.add(new Step(in, cur.depth + 1));
            }
        }
    }

    private void recordConstant(Slice s, long value) {
        Address a = toAddress(value);
        String str = a == null ? null : stringOf(dataAt(a));
        if (str != null) {
            s.addConstant(a.toString(), str);
            return;
        }
        s.addConstant(null, "0x" + Long.toHexString(value));
    }

    /* Naming the producer IS the answer; following into it is the agent's next query. */
    private void recordProducer(Slice s, PcodeOp def) {
        Function callee = null;
        Varnode target = def.getInput(0);
        if (target != null) {
            Address a = null;
            if (target.isAddress()) {
                a = target.getAddress();
            } else if (target.isConstant()) {
                a = toAddress(target.getOffset());
            }
            if (a != null) {
                callee = currentProgram.getFunctionManager().getFunctionAt(a);
            }
            if (callee != null && callee.isThunk()) {
                Function t = callee.getThunkedFunction(true);
                if (t != null) {
                    callee = t;
                }
            }
        }
        if (callee != null) {
            s.addProducer("call", callee.getName(), callee.getEntryPoint().toString());
        } else {
            // An indirect call whose target cannot be named is not an answer, so the walk
            // stays unresolved even though the branch ends here.
            s.addProducer("callind", null, def.getSeqnum().getTarget().toString());
            s.unresolved = true;
        }
    }

    private String buildSliceJson(Slice s) {
        boolean resolved = !s.unresolved
                && s.truncatedReason == null
                && (!s.constants.isEmpty() || !s.producers.isEmpty());
        JsonBuf j = new JsonBuf();
        j.obj();
        j.kv("function", s.function);
        j.kv("callsite", s.callsite);
        j.kv("arg_index", s.argIndex);
        j.kv("resolved", resolved);
        j.kv("nodes_walked", s.nodesWalked);
        j.kv("depth_reached", s.depthReached);
        j.key("producers");
        j.arr();
        for (Producer p : s.producers) {
            j.obj();
            j.kv("kind", p.kind);
            j.kv("name", p.name);
            j.kv("entry", p.entry);
            j.end('}');
        }
        j.end(']');
        j.key("constants");
        j.arr();
        for (Constant c : s.constants) {
            j.obj();
            j.kv("kind", c.addr == null ? "const" : "string");
            j.kv("addr", c.addr);
            j.kv("value", c.value);
            j.end('}');
        }
        j.end(']');
        j.kv("truncated_reason", s.truncatedReason);
        j.end('}');
        return j.toString();
    }

    // --- shared lookups ---

    /* Accepts a function name or a hex entry address, because the index gives the agent
     * both and forcing it to pick one is a needless failure mode. */
    private Function findFunction(String needle) {
        for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
            if (monitor.isCancelled()) {
                return null;
            }
            if (f.getName().equals(needle) || f.getName(true).equals(needle)) {
                return f;
            }
        }
        Address a = resolveAddress(needle);
        if (a != null) {
            Function f = currentProgram.getFunctionManager().getFunctionAt(a);
            if (f != null) {
                return f;
            }
            return currentProgram.getFunctionManager().getFunctionContaining(a);
        }
        return null;
    }

    /* Not parseAddress: GhidraScript already declares a public parseAddress(String), and a
     * private method with the same erasure is an illegal narrowing override that stops the
     * whole file compiling. Making it public instead would silently override a framework
     * method. Any helper added here needs a name checked against GhidraScript and
     * FlatProgramAPI first. */
    private Address resolveAddress(String text) {
        try {
            return currentProgram.getAddressFactory().getAddress(text.trim());
        } catch (Throwable t) {
            return null;
        }
    }

    private DecompInterface openDecompiler() {
        DecompInterface ifc = new DecompInterface();
        ifc.setOptions(new DecompileOptions());
        ifc.openProgram(currentProgram);
        return ifc;
    }

    /* The C text is pulled out before dispose(), never after: the interface owns the
     * decompiler process the results were parsed from. */
    private String decompileC(Function f) {
        DecompInterface ifc = openDecompiler();
        try {
            DecompileResults res = ifc.decompileFunction(f, DECOMPILE_SECS, monitor);
            if (res == null || !res.decompileCompleted()
                    || res.getDecompiledFunction() == null) {
                return null;
            }
            return res.getDecompiledFunction().getC();
        } catch (Throwable t) {
            return null;
        } finally {
            ifc.dispose();
        }
    }

    // --- small helpers ---

    private Data dataAt(Address a) {
        try {
            return currentProgram.getListing().getDataAt(a);
        } catch (Throwable t) {
            return null;
        }
    }

    private static String stringOf(Data d) {
        if (d == null) {
            return null;
        }
        try {
            StringDataInstance sdi = StringDataInstance.getStringDataInstance(d);
            if (sdi == null || sdi == StringDataInstance.NULL_INSTANCE) {
                return null;
            }
            String v = sdi.getStringValue();
            if (v == null || v.isEmpty()) {
                return null;
            }
            return v.length() > MAX_STRING_CHARS ? v.substring(0, MAX_STRING_CHARS) : v;
        } catch (Throwable t) {
            return null;
        }
    }

    private static boolean isUnicode(Data d) {
        try {
            String t = d.getDataType().getName().toLowerCase();
            return t.contains("unicode") || t.contains("utf-16") || t.contains("wchar");
        } catch (Throwable t) {
            return false;
        }
    }

    private boolean isDataAddress(Address a) {
        try {
            MemoryBlock b = currentProgram.getMemory().getBlock(a);
            return b != null && !b.isExecute();
        } catch (Throwable t) {
            return false;
        }
    }

    private Address toAddress(long offset) {
        try {
            return currentProgram.getAddressFactory().getDefaultAddressSpace()
                    .getAddress(offset);
        } catch (Throwable t) {
            return null;
        }
    }

    private String hexPreview(Address at, int length) {
        int want = Math.min(length, MAX_BYTES_PREVIEW);
        if (want <= 0) {
            return null;
        }
        byte[] buf = new byte[want];
        try {
            currentProgram.getMemory().getBytes(at, buf, 0, want);
        } catch (Exception e) {
            return null;
        }
        StringBuilder sb = new StringBuilder(want * 2);
        for (byte b : buf) {
            sb.append(Character.forDigit((b >> 4) & 0xf, 16));
            sb.append(Character.forDigit(b & 0xf, 16));
        }
        return sb.toString();
    }

    private static String stemOf(Function f) {
        String safe = safeFilename(f.getName());
        if (safe.length() > MAX_STEM_CHARS) {
            safe = safe.substring(0, MAX_STEM_CHARS);
        }
        return safe + "_" + f.getEntryPoint();
    }

    private static void writeText(File target, String body) throws Exception {
        try (PrintWriter w = new PrintWriter(target, "UTF-8")) {
            w.print(body);
        }
    }

    private void warn(String what, Throwable t) {
        println("GhidraQuery: WARN - " + what + " incomplete: " + describe(t));
    }

    private static String describe(Throwable t) {
        StackTraceElement[] st = t.getStackTrace();
        String where = st != null && st.length > 0 ? " at " + st[0] : "";
        return t.getClass().getName() + ": " + t.getMessage() + where;
    }

    private static String jsonEscape(String s) {
        StringBuilder sb = new StringBuilder(s.length() + 8);
        for (char c : s.toCharArray()) {
            switch (c) {
                case '"':  sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\n': sb.append("\\n");  break;
                case '\r': sb.append("\\r");  break;
                case '\t': sb.append("\\t");  break;
                default:
                    if (c < 0x20 || c == 0x7f) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
            }
        }
        return sb.toString();
    }

    private static String safeFilename(String name) {
        StringBuilder sb = new StringBuilder(name.length());
        for (char c : name.toCharArray()) {
            sb.append(Character.isLetterOrDigit(c) || c == '-' || c == '_' || c == '.' ? c : '_');
        }
        return sb.toString();
    }

    // --- data holders ---

    private static final class Step {
        private final Varnode vn;
        private final int depth;

        Step(Varnode vn, int depth) {
            this.vn = vn;
            this.depth = depth;
        }
    }

    private static final class Producer {
        private String kind;
        private String name;
        private String entry;
    }

    private static final class Constant {
        private String addr;
        private String value;
    }

    private static final class Slice {
        private String function;
        private String callsite;
        private int argIndex;
        private int nodesWalked;
        private int depthReached;
        private boolean unresolved;
        private String truncatedReason;
        private final List<Producer> producers = new ArrayList<>();
        private final List<Constant> constants = new ArrayList<>();
        private final Set<String> keys = new LinkedHashSet<>();

        private void addProducer(String kind, String name, String entry) {
            if (!keys.add("p|" + kind + "|" + name + "|" + entry)) {
                return;
            }
            Producer p = new Producer();
            p.kind = kind;
            p.name = name;
            p.entry = entry;
            producers.add(p);
        }

        private void addConstant(String addr, String value) {
            if (!keys.add("c|" + addr + "|" + value)) {
                return;
            }
            Constant c = new Constant();
            c.addr = addr;
            c.value = value;
            constants.add(c);
        }
    }

    /* Enough JSON to emit these two artifacts and no more. A separator is implied by the
     * previous character, so callers never have to track "is this the first element". */
    private static final class JsonBuf {
        private final StringBuilder sb = new StringBuilder(4096);

        private void sep() {
            int n = sb.length();
            if (n == 0) {
                return;
            }
            char c = sb.charAt(n - 1);
            if (c != '{' && c != '[' && c != ':' && c != ',') {
                sb.append(',');
            }
        }

        private void obj() {
            sep();
            sb.append('{');
        }

        private void arr() {
            sep();
            sb.append('[');
        }

        private void end(char c) {
            sb.append(c);
        }

        private void key(String k) {
            sep();
            sb.append('"').append(jsonEscape(k)).append("\":");
        }

        private void str(String v) {
            sep();
            if (v == null) {
                sb.append("null");
            } else {
                sb.append('"').append(jsonEscape(v)).append('"');
            }
        }

        private void kv(String k, String v) {
            key(k);
            str(v);
        }

        private void kv(String k, long v) {
            key(k);
            sb.append(v);
        }

        private void kv(String k, boolean v) {
            key(k);
            sb.append(v);
        }

        @Override
        public String toString() {
            return sb.toString();
        }
    }
}
