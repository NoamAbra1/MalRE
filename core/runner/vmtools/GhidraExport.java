/* Ghidra headless post-script: build a program model, decompile a ranked subset.
 *
 * VM-ONLY - this runs inside Ghidra's JVM as a GhidraScript, NOT in the host Python
 * environment, so it cannot be unit-tested on the host. Ghidra compiles it on the fly;
 * there is no build step and no interpreter to install. Its stdout and JSON contract IS
 * testable on the host, and is (core/runner/tools/ghidra.py +
 * tests/test_tools_ghidra_index.py).
 *
 * Java, not Python, because Ghidra 12 removed the embedded Jython: a .py post-script
 * fails to load with "Ghidra was not started with PyGhidra. Python is not available",
 * and PyGhidra would add a VM dependency that a snapshot revert wipes.
 *
 * One file, one public class: Ghidra compiles a single .java GhidraScript on the fly and
 * does not reliably compile sibling helper classes from the same scriptPath.
 *
 * Usage (called automatically by analyzeHeadless via -postScript):
 *   analyzeHeadless <proj_dir> <proj_name> -import <sample>
 *       -scriptPath <script_dir> -postScript GhidraExport.java <out_dir> <api_list>
 *
 * Script args:
 *   getScriptArgs()[0] - absolute path to the output directory.
 *   getScriptArgs()[1] - absolute path to a newline-separated list of lowercase
 *                        canonical high-severity API names (no A/W/Ex suffix). Written
 *                        by the host so there is one definition of "dangerous"; it lives
 *                        at the case root, not in the output directory.
 *
 * Output layout:
 *   <out_dir>/
 *       program.json           format, language, compiler, sections, exports, Go build info
 *       functions.json         array: attribution, xref counts, depth, flags, priority
 *       callgraph.json         caller entry -> callee entries, plus an entry -> name map
 *       xrefs.json             api_to_callers and caller_to_apis
 *       strings.json           array: defined strings, Go string structs, referenced bytes
 *       api_resolution.json    array: dynamic-API-resolution sites and argument classes
 *       coverage.json          decompiled / not_decompiled / failed, with reasons,
 *                              plus strings_truncated, unresolved_api_arg_sites and
 *                              control_flow_holes (first jumps, largest regions)
 *       holes.json             every unresolved jump and hole region, one per line,
 *                              regions in address order with start and end
 *       skipped_functions.txt  functions that failed BOTH decompile passes
 *       decompiled/
 *           <function_name>_<entry>.c
 *
 * stdout contract parsed by core/runner/tools/ghidra.py:
 *   "GhidraExport: <N> functions found in <program>"
 *   "GhidraExport: origin sample=<n> runtime=<n> stdlib=<n> library=<n> thunk=<n> unknown=<n>"
 *   "GhidraExport: <N> imported API(s) cross-referenced"
 *   "GhidraExport: <N> string(s) indexed"
 *   "GhidraExport: <N> dynamic API resolution site(s)"
 *   "GhidraExport: control-flow holes: <J> unresolved computed jump(s), <O> orphan code
 *    byte(s), <U> undefined code byte(s) outside functions"
 *   "GhidraExport: decompiling <N> function(s) (<S> sample-origin + <T> ranked)"
 *   "GhidraExport: retrying <N> function(s) at <secs>s"
 *   "GhidraExport: SKIPPED <name> @ <addr> (exceeded <secs>s in both passes)"
 *   "GhidraExport: done - <N> function(s) decompiled to <dir>"
 * The trailing "done" line is the ONLY positive proof the script ran to completion:
 * analyzeHeadless exits 0 even when a post-script throws, so its absence is how the
 * wrapper detects a silent failure. Never emit it on an error path. For the same reason
 * every phase below is individually guarded: a phase that throws must degrade to a
 * recorded gap (a missing artifact the host alerts on), not to an empty output directory.
 */

import java.io.File;
import java.io.IOException;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.StringDataInstance;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.DataIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.FlowType;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.program.model.symbol.SymbolTable;

public class GhidraExport extends GhidraScript {

    /* Two passes. The first keeps the common case fast; the second gives the few
     * stragglers room. A function skipped outright is not a cosmetic loss: on the first
     * live sample the one function over budget (main.pdbxgnfcwzkvgendyiq, 36 KB, called
     * by main.main) was the ONLY place the binary resolved Windows APIs, and analysing
     * the remaining call graph produced a confident but wrong "no C2" conclusion. */
    private static final int[] DECOMPILE_BUDGETS_SECS = {30, 300};
    private static final int MAX_STEM_CHARS = 120;

    private static final int RANKED_NON_SAMPLE_BUDGET = 60;

    /* The priority table. "unknown" scores with "sample" because on most real
     * samples it IS the sample: originOf only returns "sample" when a LangHint
     * recognised the toolchain, GoLangHint is the only hint that ever returns it
     * (MsvcLangHint returns "stdlib" or nothing), and detectHint returns null
     * outright for Delphi, Rust, MinGW, VB6 and every packed binary.
     *
     * Measured on a stripped MSVC binary before this change:
     *   origin sample=0 runtime=0 stdlib=1 library=5 thunk=9 unknown=89
     *   decompiling 60 function(s) (0 sample-origin + 60 ranked)
     * The +1000 never fired, every function scored inside a 0-85 band, and
     * select() put all 104 functions in the 60-slot non-sample bucket while the
     * 400-slot budget went entirely unused - so 44 of the sample's own functions
     * were never decompiled, and coverage.json is what every absence claim in
     * the report is scoped against.
     *
     * UNKNOWN scores just below SAMPLE rather than equal to it: where a hint DID
     * identify the sample's code, that identification is better evidence than
     * its absence, and the gap preserves that ordering on a Go binary. Both
     * dominate every other term, which together top out at 105.
     *
     * rank.py's _attributable_to_sample already treats "unknown" as sample code,
     * and says why: over-demoting hides a real capability, which is the error
     * that actually breaks an analysis. This makes the producer agree with the
     * consumer. */
    private static final int ORIGIN_SAMPLE_SCORE = 1000;
    private static final int ORIGIN_UNKNOWN_SCORE = 900;
    private static final int ORIGIN_LIBRARY_PENALTY = -50;
    private static final int COMPUTED_ARGS_SCORE = 40;
    /* A TLS callback runs BEFORE the entry point: a standard anti-debug and
     * early-execution site. Ghidra already extracted these for program.json and
     * the score table never saw them, so one could go undecompiled entirely.
     * Weighted with computedArgs, the other "this is where the interesting work
     * happens" signal. */
    private static final int TLS_CALLBACK_SCORE = 40;
    private static final int HI_SEV_API_SCORE = 20;
    /* An exported function is an entry point a caller chose to expose, and a
     * malicious DLL is defined by its exports. Binary, so it needs no threshold. */
    private static final int EXPORTED_SCORE = 15;
    /* Graduated rather than a cliff at 4. `depth >= 0 && depth <= 3` gave a
     * payload behind a gate, or a thread start, exactly nothing - not a lower
     * score, nothing. */
    private static final int DEPTH_NEAR_SCORE = 15;
    private static final int DEPTH_MID_SCORE = 8;
    private static final int DEPTH_NEAR_MAX = 3;
    private static final int DEPTH_MID_MAX = 6;
    /* Two independent signals, scored independently. `suspicious || cryptoConst`
     * gave a function with BOTH the same score as one with either. */
    private static final int SUSPICIOUS_SCORE = 10;
    private static final int CRYPTO_CONST_SCORE = 10;
    /* "Every sample-origin function" is unbounded only because case 001 had 20 of them.
     * A stripped binary whose toolchain we cannot recognise, or a packer that inlines
     * everything into one namespace, can put thousands here - which would silently
     * restore the full-corpus decompile this change replaces. Bound it, and SAY SO. */
    private static final int SAMPLE_ORIGIN_BUDGET = 400;

    /* The api scan climbs the same budget ladder as the main pass, but only this many
     * callers may reach the long rung. Case 001 needed exactly one; a binary where every
     * resolver caller is over budget would otherwise turn a bounded scan into hours. A
     * caller refused the long rung keeps its honest args_unresolved record. */
    private static final int API_SCAN_LONG_RETRY_BUDGET = 8;

    private static final int MAX_DEFINED_STRING_ENTRIES = 50000;
    private static final int MAX_GO_STRING_ENTRIES = 20000;
    private static final int MAX_STRING_CHARS = 256;
    private static final int MAX_BYTES_PREVIEW = 64;
    private static final int MAX_REFS_PER_STRING = 32;
    private static final int GO_MIN_STRING_LEN = 3;
    private static final int GO_MAX_STRING_LEN = 4096;
    private static final long MAX_BLOCK_SCAN_BYTES = 64L * 1024 * 1024;
    /* ponytail: one linear pass per candidate word, no index. Raise or index the data
     * section if a sample ever exhausts this before the scan reaches its strings. */
    private static final long GO_SCAN_CANDIDATE_BUDGET = 4000000L;
    /* ponytail: the crypto-constant term of the priority table is a scalar sweep with a
     * program-wide ceiling. Past it the term is simply not awarded; nothing else breaks. */
    private static final long SCALAR_SCAN_INSN_BUDGET = 2000000L;
    private static final long HOLE_SCAN_INSN_BUDGET = 5000000L;
    private static final int MAX_HOLE_JUMPS = 50;
    private static final int MAX_HOLE_REGIONS = 20;
    private static final int MAX_HOLE_FILE_ENTRIES = 10000;

    private static final String[] DYNAMIC_RESOLVERS = {
        "loadlibrary", "loadlibraryex", "getprocaddress", "getmodulehandle",
        "ldrloaddll", "ldrgetprocedureaddress",
        "syscall.loaddll", "syscall.loadlibrary", "syscall.getprocaddress",
        "(*dll).findproc", "(*lazydll).load", "(*lazyproc).find", "(*lazyproc).call",
        "syscall.syscall", "syscall.syscall6", "syscall.syscall9", "syscall.syscalln",
    };

    /* Copied verbatim from core/runner/rank.py's _STDLIB_CALLER_PREFIXES. Two copies of
     * one list is the price of the post-script not being able to import Python. */
    private static final String[] GO_STDLIB_PREFIXES = {
        "archive/", "bufio.", "bytes.", "compress/", "container/", "context.",
        "crypto.", "crypto/", "database/", "embed.", "encoding.", "encoding/",
        "errors.", "expvar.", "flag.", "fmt.", "go/", "hash.", "hash/", "html.",
        "html/", "image.", "image/", "index/", "internal/", "io.", "io/", "log.",
        "log/", "maps.", "math.", "math/", "mime.", "mime/", "net.", "net/", "os.",
        "os/", "path.", "path/", "plugin.", "reflect.", "regexp.", "regexp/",
        "runtime.", "runtime/", "slices.", "sort.", "strconv.", "strings.",
        "sync.", "sync/", "syscall.", "syscall/", "testing.", "testing/", "text/",
        "time.", "unicode.", "unicode/", "unsafe.", "vendor/",
    };

    private static final String[] MSVC_CRT_PREFIXES = {
        "__scrt_", "_RTC_", "__security_", "_onexit", "__acrt_", "__crt",
    };
    private static final String[] MSVC_CRT_NAMES = {
        "_initterm", "_initterm_e", "_amsg_exit", "__report_gsfailure",
        "mainCRTStartup", "wmainCRTStartup", "WinMainCRTStartup", "wWinMainCRTStartup",
        "_DllMainCRTStartup",
    };

    private static final String[] SUSPICIOUS_STRING_MARKERS = {
        "http://", "https://", "ftp://", ".onion", "user-agent", "cmd.exe",
        "powershell", "rundll32", "regsvr32", "schtasks", "vssadmin", "bcdedit",
        "wmic ", "net user", "currentversion\\run", "\\\\.\\pipe\\", "-encodedcommand",
        "software\\microsoft\\windows\\currentversion", "appdata\\roaming",
        "temp\\", ".ps1", ".vbs", "beacon", "c2", "kernel32.dll", "ntdll.dll",
    };

    /* Initialisation constants of MD5/SHA1/SHA2, TEA/xxhash, CRC32 and FNV. Presence of
     * one in a function's operands is a hint that it implements crypto or hashing. */
    private static final long[] CRYPTO_CONSTANTS = {
        0x67452301L, 0xefcdab89L, 0x98badcfeL, 0x10325476L, 0xc3d2e1f0L,
        0x5a827999L, 0x6ed9eba1L, 0x8f1bbcdcL, 0xca62c1d6L,
        0x6a09e667L, 0xbb67ae85L, 0x3c6ef372L, 0xa54ff53aL, 0x510e527fL, 0x1f83d9abL,
        0x9e3779b9L, 0x61c88647L, 0xedb88320L, 0x5bd1e995L,
        0x811c9dc5L, 0x01000193L, 0x243f6a88L,
    };

    private static final String[] API_SUFFIXES = {"ex", "a", "w"};

    private final List<FuncInfo> infos = new ArrayList<>();
    private final Map<String, FuncInfo> byEntry = new LinkedHashMap<>();
    private final Map<String, List<String>> edges = new LinkedHashMap<>();
    private final Map<String, TreeSet<String>> apiToCallers = new TreeMap<>();
    private final Map<String, TreeSet<String>> callerToApis = new TreeMap<>();
    private final Map<Long, String> stringByAddr = new HashMap<>();
    private final List<ApiSite> apiSites = new ArrayList<>();
    /* entry -> reason, for functions lost outside the two decompile passes (the
     * api-resolution scan, or an unwritable output file). */
    private final Map<String, String> lostOutsidePasses = new LinkedHashMap<>();
    /* entry -> C text already paid for by the api-resolution scan, handed to the decompile
     * pass so the budget ladder is climbed once per function instead of twice. */
    private final Map<String, String> preDecompiled = new LinkedHashMap<>();
    private final Set<String> dynamicResolvers =
            new HashSet<>(Arrays.asList(DYNAMIC_RESOLVERS));

    private Set<String> hiSevApis = new HashSet<>();
    private boolean isGo;
    private String goModule;
    private String goVersion;
    private boolean stringsTruncated;
    private boolean goStringsTruncated;
    private int unresolvedArgSites;
    private HoleScan holes;
    private int apiScanLongRetries;
    private long scalarBudget = SCALAR_SCAN_INSN_BUDGET;

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length == 0) {
            println("GhidraExport: ERROR - no output directory passed via -postScript arg");
            return;
        }
        File outDir = new File(args[0]);
        /* decompiled/ is created lazily at the first .c write, never here: the host gates
         * export_ok on out_dir being non-empty *because the post-script wrote something*,
         * and an eagerly created directory makes that half of the guard vacuous for any
         * script that merely compiles. */
        File decompDir = new File(outDir, "decompiled");
        outDir.mkdirs();

        if (args.length > 1) {
            hiSevApis = readApiList(new File(args[1]));
        } else {
            println("GhidraExport: WARN - no high-severity API list passed;"
                    + " priority loses its imported-API term");
        }

        try {
            export(outDir, decompDir);
        } catch (Throwable t) {
            // No "done" line here, deliberately: it is the host's only proof of success.
            println("GhidraExport: ERROR - fatal: " + describe(t));
        }
    }

    private void export(File outDir, File decompDir) throws Exception {
        collectFunctions();
        println(String.format("GhidraExport: %d functions found in %s",
                infos.size(), currentProgram.getName()));

        LangHint hint = null;
        try {
            hint = detectHint();
        } catch (Throwable t) {
            warn("toolchain detection", t);
        }
        classifyOrigins(hint);
        printOriginCounts();

        /* Both feed scorePriorities, so they are collected here rather than as a
         * side effect of buildProgramJson - which happens to run first today and
         * is not a dependency worth relying on. */
        try {
            tlsCallbackEntries.addAll(tlsCallbacks());
        } catch (Throwable t) {
            warn("TLS callback collection", t);
        }
        try {
            markExports();
        } catch (Throwable t) {
            warn("export marking", t);
        }

        try {
            writeText(new File(outDir, "program.json"), buildProgramJson());
        } catch (Throwable t) {
            fail("program.json", t);
        }

        try {
            buildCallGraph();
        } catch (Throwable t) {
            fail("call graph", t);
        }
        println(String.format("GhidraExport: %d imported API(s) cross-referenced",
                apiToCallers.size()));
        try {
            computeDepths();
        } catch (Throwable t) {
            fail("entry-point BFS", t);
        }
        try {
            writeText(new File(outDir, "callgraph.json"), buildCallgraphJson());
        } catch (Throwable t) {
            fail("callgraph.json", t);
        }
        try {
            writeText(new File(outDir, "xrefs.json"), buildXrefsJson());
        } catch (Throwable t) {
            fail("xrefs.json", t);
        }

        int stringCount = 0;
        try {
            stringCount = indexStrings(outDir);
        } catch (Throwable t) {
            fail("string index", t);
        }
        println(String.format("GhidraExport: %d string(s) indexed", stringCount));

        try {
            scanControlFlowHoles();
            println(String.format("GhidraExport: control-flow holes: %d unresolved computed jump(s),"
                    + " %d orphan code byte(s), %d undefined code byte(s) outside functions%s",
                    holes.jumpCount(), holes.orphanInsnBytes, holes.undefinedCodeBytes,
                    holes.truncated ? " (scan truncated)" : ""));
        } catch (Throwable t) {
            holes = null;
            fail("control-flow hole scan", t);
        }

        List<FuncInfo> selectedSample = new ArrayList<>();
        List<FuncInfo> selectedRanked = new ArrayList<>();
        List<FuncInfo> overBudget = new ArrayList<>();
        List<FuncInfo> belowCutoff = new ArrayList<>();
        List<FuncInfo> failed = new ArrayList<>();

        DecompInterface ifc = new DecompInterface();
        ifc.setOptions(new DecompileOptions());
        ifc.openProgram(currentProgram);
        try {
            try {
                scanApiResolution(ifc);
            } catch (Throwable t) {
                fail("api resolution scan", t);
            }
            println(String.format("GhidraExport: %d dynamic API resolution site(s)",
                    apiSites.size()));
            try {
                writeText(new File(outDir, "api_resolution.json"), buildApiResolutionJson());
            } catch (Throwable t) {
                fail("api_resolution.json", t);
            }

            scorePriorities();
            select(selectedSample, selectedRanked, overBudget, belowCutoff);

            List<FuncInfo> pending = new ArrayList<>(selectedSample);
            pending.addAll(selectedRanked);
            println(String.format(
                    "GhidraExport: decompiling %d function(s) (%d sample-origin + %d ranked)",
                    pending.size(), selectedSample.size(), selectedRanked.size()));
            if (!overBudget.isEmpty()) {
                println(String.format(
                        "GhidraExport: WARN - %d sample-origin function(s) over the %d budget"
                        + " were NOT decompiled; attribution may be too coarse for this toolchain",
                        overBudget.size(), SAMPLE_ORIGIN_BUDGET));
            }

            for (int pass = 0; pass < DECOMPILE_BUDGETS_SECS.length; pass++) {
                if (pending.isEmpty()) {
                    break;
                }
                if (pass > 0) {
                    println(String.format("GhidraExport: retrying %d function(s) at %ds",
                            pending.size(), DECOMPILE_BUDGETS_SECS[pass]));
                }
                pending = decompilePass(ifc, decompDir, pending, DECOMPILE_BUDGETS_SECS[pass]);
            }
            failed = pending;
        } finally {
            ifc.dispose();
        }

        int decompiled = 0;
        for (FuncInfo fi : infos) {
            if (fi.decompiled) {
                decompiled++;
            }
        }

        try {
            writeText(new File(outDir, "coverage.json"),
                    buildCoverageJson(overBudget, belowCutoff, failed));
        } catch (Throwable t) {
            fail("coverage.json", t);
        }
        if (holes != null) {
            try {
                writeText(new File(outDir, "holes.json"), buildHolesJson());
            } catch (Throwable t) {
                fail("holes.json", t);
            }
        }
        try {
            writeText(new File(outDir, "functions.json"), buildFunctionsJson());
        } catch (Throwable t) {
            fail("functions.json", t);
        }
        try {
            reportSkipped(outDir, failed);
        } catch (Throwable t) {
            fail("skipped_functions.txt", t);
        }

        println(String.format("GhidraExport: done - %d function(s) decompiled to %s",
                decompiled, outDir.getAbsolutePath()));
    }

    // --- phase 1: functions and attribution ---

    private void collectFunctions() {
        FunctionIterator iter = currentProgram.getFunctionManager().getFunctions(true);
        for (Function f : iter) {
            if (monitor.isCancelled()) {
                break;
            }
            FuncInfo fi = new FuncInfo();
            fi.fn = f;
            fi.name = f.getName();
            fi.entry = f.getEntryPoint().toString();
            fi.namespace = namespaceOf(f);
            try {
                fi.size = f.getBody().getNumAddresses();
            } catch (Throwable t) {
                fi.size = 0;
            }
            infos.add(fi);
            byEntry.put(fi.entry, fi);
        }
    }

    private void classifyOrigins(LangHint hint) {
        for (FuncInfo fi : infos) {
            if (monitor.isCancelled()) {
                break;
            }
            try {
                fi.origin = originOf(fi.fn, hint);
            } catch (Throwable t) {
                fi.origin = "unknown";
            }
        }
        for (FuncInfo fi : infos) {
            if (fi.origin == null) {
                fi.origin = "unknown";
            }
        }
    }

    /* Precedence matters: a thunk into a stdlib function is a thunk, and a FID-matched
     * CRT function is library even when its name looks like the sample's. Getting this
     * backwards is what put runtime.preemptM's SetThreadContext at the top of the
     * priority queue on case 001. */
    private String originOf(Function f, LangHint hint) {
        if (f.isThunk()) return "thunk";
        if (f.isExternal()) return "library";
        if (matchedFidLibrary(f)) return "library";     // works for MSVC/Delphi/Borland CRTs
        String enriched = hint == null ? null : hint.classify(f);
        if (enriched != null) return enriched;          // "sample" | "runtime" | "stdlib"
        return "unknown";
    }

    /* A FunctionID hit means "this body is a known library routine". An IMPORTED symbol
     * source alone does NOT, so the plan's broader test is narrowed here to symbols that
     * live in an external namespace: a PE carrying a PDB gives every one of the SAMPLE's
     * own functions an IMPORTED symbol, and origin "library" is both never decompiled and
     * demoted to the bottom of rank.py's queue. That would hide the sample's own code. */
    private boolean matchedFidLibrary(Function f) {
        try {
            Symbol s = f.getSymbol();
            if (s != null && s.getSource() == SourceType.IMPORTED) {
                Namespace ns = s.getParentNamespace();
                if (ns != null && ns.isExternal()) {
                    return true;
                }
            }
        } catch (Throwable t) {
            // fall through to the bookmark test
        }
        try {
            Bookmark[] marks = currentProgram.getBookmarkManager()
                    .getBookmarks(f.getEntryPoint());
            for (Bookmark b : marks) {
                if (mentionsFunctionId(b.getCategory()) || mentionsFunctionId(b.getComment())) {
                    return true;
                }
            }
        } catch (Throwable t) {
            // FID bookmarks are best effort; absence just means no library evidence.
        }
        return false;
    }

    /* Ghidra exposes no scriptable query for "did FunctionID match this body"; the only
     * public trace is the bookmark its analyzer leaves, whose category is "Function ID
     * Analyzer". Importing ghidra.feature.fid directly would be exact but turns a missing
     * extension into a compile failure of the whole script.
     *
     * Kept deliberately narrow. A miss is silent but harmless-ish (the body ranks as
     * unknown, which fails open); a false positive pins origin to "library", which is
     * never decompiled and carries -50. The generic bookmark comment "Library Function -
     * ..." was tried and reverted for exactly that asymmetry. */
    private static boolean mentionsFunctionId(String s) {
        if (s == null) {
            return false;
        }
        String v = s.toLowerCase();
        return v.contains("function id") || v.contains("functionid");
    }

    private void printOriginCounts() {
        int cs = 0, cr = 0, cst = 0, cl = 0, ct = 0, cu = 0;
        for (FuncInfo fi : infos) {
            if ("sample".equals(fi.origin)) cs++;
            else if ("runtime".equals(fi.origin)) cr++;
            else if ("stdlib".equals(fi.origin)) cst++;
            else if ("library".equals(fi.origin)) cl++;
            else if ("thunk".equals(fi.origin)) ct++;
            else cu++;
        }
        println(String.format(
                "GhidraExport: origin sample=%d runtime=%d stdlib=%d library=%d thunk=%d unknown=%d",
                cs, cr, cst, cl, ct, cu));
    }

    /* Entry addresses of *TlsCallback* symbols, collected once. A miss leaves the
     * set empty, which costs the score term and nothing else. */
    private final Set<String> tlsCallbackEntries = new HashSet<>();

    private void markExports() {
        SymbolTable st = currentProgram.getSymbolTable();
        AddressIterator it = st.getExternalEntryPointIterator();
        while (it.hasNext()) {
            FuncInfo fi = byEntry.get(it.next().toString());
            if (fi != null) {
                fi.exported = true;
            }
        }
    }

    private LangHint detectHint() {
        if (looksGo()) {
            isGo = true;
            recoverGoBuildInfo();
            return new GoLangHint(goModule);
        }
        if (looksMsvc()) {
            return new MsvcLangHint();
        }
        return null;
    }

    private boolean looksGo() {
        if (findBlock(".go.buildinfo") != null) {
            return true;
        }
        String comp = compilerId();
        if (comp != null && comp.toLowerCase().contains("golang")) {
            return true;
        }
        int runtimeNames = 0;
        boolean main = false;
        for (FuncInfo fi : infos) {
            if (fi.name.startsWith("runtime.")) runtimeNames++;
            else if (fi.name.startsWith("main.")) main = true;
        }
        return runtimeNames >= 20 && main;
    }

    private boolean looksMsvc() {
        if (findBlock(".00cfg") != null || findBlock(".textbss") != null
                || findBlock(".msvcjmc") != null) {
            return true;
        }
        MemoryBlock headers = findBlock("Headers");
        if (headers != null) {
            byte[] buf = readBlock(headers);
            if (buf != null && indexOf(buf, "Rich".getBytes(StandardCharsets.US_ASCII), 0) >= 0) {
                return true;
            }
        }
        return false;
    }

    /* Go stores its build info as "path\t<module>\nmod\t<module>\t<version>...". In older
     * Go it sits in .go.buildinfo; from 1.18 the header there points at a blob in the
     * read-only data section, so both are scanned before giving up. */
    private void recoverGoBuildInfo() {
        String[] candidates = {".go.buildinfo", ".rodata", ".rdata", ".data"};
        byte[] pathKey = "path\t".getBytes(StandardCharsets.US_ASCII);
        byte[] verKey = "go1.".getBytes(StandardCharsets.US_ASCII);
        for (String name : candidates) {
            if (goModule != null && goVersion != null) {
                return;
            }
            MemoryBlock b = findBlock(name);
            if (b == null) {
                continue;
            }
            byte[] buf = readBlock(b);
            if (buf == null) {
                continue;
            }
            if (goModule == null) {
                int at = indexOf(buf, pathKey, 0);
                while (at >= 0 && goModule == null) {
                    String v = readAsciiLine(buf, at + pathKey.length, 200);
                    /* No dot-or-slash test: case 001's module path was the bare name
                     * "bakAIkfmgUfOEvHpmI", which that test rejected, and go_build_info
                     * came back {module: null}. A space is what still disqualifies a
                     * chance "path\t" hit in ordinary .rdata text - a module path has
                     * none, and readAsciiLine has already rejected anything non-ASCII. */
                    if (v != null && v.length() > 2 && v.indexOf(' ') < 0) {
                        goModule = v;
                    }
                    at = indexOf(buf, pathKey, at + 1);
                }
            }
            if (goVersion == null) {
                int at = indexOf(buf, verKey, 0);
                if (at >= 0) {
                    String v = readAsciiToken(buf, at, 16);
                    if (v != null && v.length() > 3) {
                        goVersion = v;
                    }
                }
            }
        }
    }

    private interface LangHint {
        String classify(Function f);
    }

    private static final class GoLangHint implements LangHint {
        private final String module;

        GoLangHint(String module) {
            this.module = module == null || module.isEmpty() ? null : module;
        }

        @Override
        public String classify(Function f) {
            String n = f.getName();
            if (n.startsWith("main.")) return "sample";
            // Before the stdlib list on purpose: "runtime." is in it.
            if (n.startsWith("runtime.") || n.startsWith("runtime/")) return "runtime";
            if (n.startsWith("type..") || n.startsWith("go:") || n.startsWith("gcWriteBarrier")) {
                return "runtime";
            }
            if (module != null && n.startsWith(module)) return "sample";
            for (String p : GO_STDLIB_PREFIXES) {
                if (n.startsWith(p)) return "stdlib";
            }
            return null;
        }
    }

    private static final class MsvcLangHint implements LangHint {
        @Override
        public String classify(Function f) {
            String n = f.getName();
            for (String p : MSVC_CRT_PREFIXES) {
                if (n.startsWith(p)) return "stdlib";
            }
            for (String p : MSVC_CRT_NAMES) {
                if (n.equals(p)) return "stdlib";
            }
            return null;
        }
    }

    // --- phase 2: call graph, API xrefs, depth ---

    /* imported API -> the functions that call it, and the inverse. Lets the host ranker
     * tell the sample's own code from statically-linked stdlib: a Go binary imports
     * SetThreadContext, but if runtime.preemptM is its only caller that is goroutine
     * preemption, not process injection - which is exactly how it came top of the
     * priority queue on sample 1. */
    private void buildCallGraph() {
        ReferenceManager rm = currentProgram.getReferenceManager();
        Map<String, String> apiBehindAddr = new HashMap<>();
        for (FuncInfo fi : infos) {
            if (monitor.isCancelled()) {
                break;
            }
            TreeSet<String> calleeKeys = new TreeSet<>();
            TreeSet<String> apis = new TreeSet<>();
            Set<Function> called;
            try {
                called = fi.fn.getCalledFunctions(monitor);
            } catch (Throwable t) {
                called = Collections.emptySet();
            }
            for (Function callee : called) {
                String ck = callee.getEntryPoint().toString();
                if (byEntry.containsKey(ck)) {
                    calleeKeys.add(ck);
                }
            }
            walkReferences(rm, fi, calleeKeys, apis, apiBehindAddr);
            edges.put(fi.entry, new ArrayList<>(calleeKeys));
            fi.callees = calleeKeys.size();
            for (String ck : calleeKeys) {
                FuncInfo callee = byEntry.get(ck);
                if (callee != null) {
                    callee.callers++;
                }
            }
            for (String api : apis) {
                TreeSet<String> callers = apiToCallers.get(api);
                if (callers == null) {
                    callers = new TreeSet<>();
                    apiToCallers.put(api, callers);
                }
                callers.add(fi.name);
                if (apiMatches(hiSevApis, api)) {
                    fi.hiSev = true;
                }
            }
            if (!apis.isEmpty()) {
                TreeSet<String> mine = callerToApis.get(fi.name);
                if (mine == null) {
                    mine = new TreeSet<>();
                    callerToApis.put(fi.name, mine);
                }
                mine.addAll(apis);
            }
            fi.apiCalls = apis.size();
            fi.cryptoConst = hasCryptoConstant(fi.fn);
        }
    }

    /* getCalledFunctions reports CALL edges only, and on a real toolchain that is neither
     * "uses this API" nor even "reaches this function". Two gaps it left, both measured on
     * case 001:
     *   - Go dispatches every import through runtime.asmstdcall with the address loaded
     *     out of its IAT slot, so there is no CALL to the external function anywhere. 43 of
     *     the 44 imported APIs had no edge at all and xrefs.json named exactly one
     *     (TlsAlloc, the one site Ghidra resolved through a register). That silently
     *     disarmed the +20 high-severity term for the whole binary AND the host's ability
     *     to demote a capability to its only caller, which is the SetThreadContext /
     *     runtime.preemptM false positive this index exists to kill.
     *   - the PE entry point is a 5-byte tail JMP (rt0_386_windows -> rt0_386 ->
     *     runtime.rt0_go), so the entry had zero callees and the depth BFS terminated at
     *     depth 0 with 2325 of 2326 functions left unreachable.
     * Both are recovered from the function's own outgoing references instead. */
    private void walkReferences(ReferenceManager rm, FuncInfo fi, TreeSet<String> calleeKeys,
            TreeSet<String> apis, Map<String, String> memo) {
        try {
            AddressIterator srcs = rm.getReferenceSourceIterator(fi.fn.getBody(), true);
            while (srcs.hasNext()) {
                if (monitor.isCancelled()) {
                    return;
                }
                for (Reference r : rm.getReferencesFrom(srcs.next())) {
                    Address to = r.getToAddress();
                    if (to == null) {
                        continue;
                    }
                    if (r.getReferenceType().isJump()) {
                        String tk = to.toString();
                        if (!tk.equals(fi.entry) && byEntry.containsKey(tk)) {
                            calleeKeys.add(tk);
                        }
                    }
                    String api = apiBehind(rm, to, memo, 1);
                    if (api != null) {
                        apis.add(api);
                    }
                }
            }
        } catch (Throwable t) {
            // Partial attribution for one function beats losing the whole call graph.
        }
    }

    /* An import is reached either directly (a CALL/JMP to the external function, or to a
     * thunk of it) or through exactly one linkage slot: the IAT pointer a trampoline loads.
     * Hence the single hop, and hence the hop is only taken into non-executable memory -
     * that prunes every intra-function branch target, which is the bulk of the references
     * and can never be a linkage slot. Memoised by address because one slot is read from
     * hundreds of sites and most addresses (string literals, plain globals) resolve to
     * nothing; "" is the cached negative and also breaks a pointer cycle. */
    private String apiBehind(ReferenceManager rm, Address to, Map<String, String> memo,
            int depth) {
        String key = to.toString();
        String cached = memo.get(key);
        if (cached != null) {
            return cached.isEmpty() ? null : cached;
        }
        memo.put(key, "");
        String found = null;
        Function f = currentProgram.getFunctionManager().getFunctionAt(to);
        if (f != null) {
            Function target = f.isThunk() ? f.getThunkedFunction(true) : f;
            if (target != null && target.isExternal()) {
                found = target.getName();
            }
        } else if (to.isExternalAddress()) {
            Symbol s = currentProgram.getSymbolTable().getPrimarySymbol(to);
            found = s == null ? null : s.getName();
        } else if (depth > 0 && isDataAddress(to)) {
            for (Reference r : rm.getReferencesFrom(to)) {
                Address next = r.getToAddress();
                if (next == null || next.equals(to)) {
                    continue;
                }
                found = apiBehind(rm, next, memo, depth - 1);
                if (found != null) {
                    break;
                }
            }
        }
        if (found != null) {
            memo.put(key, found);
        } else if (depth <= 0) {
            // A miss at the bottom of the hop is not a miss for a later direct reference to
            // the same address, which arrives with a hop still to spend. Only the guard
            // entry above is dropped; nothing recurses from depth 0, so no cycle reopens.
            memo.remove(key);
        }
        return found;
    }

    private boolean isDataAddress(Address a) {
        try {
            MemoryBlock b = currentProgram.getMemory().getBlock(a);
            return b != null && !b.isExecute();
        } catch (Throwable t) {
            return false;
        }
    }

    private boolean hasCryptoConstant(Function f) {
        if (scalarBudget <= 0) {
            return false;
        }
        try {
            InstructionIterator it = currentProgram.getListing().getInstructions(f.getBody(), true);
            while (it.hasNext()) {
                if (scalarBudget-- <= 0) {
                    return false;
                }
                Instruction insn = it.next();
                for (int i = 0; i < insn.getNumOperands(); i++) {
                    Scalar s = insn.getScalar(i);
                    if (s == null) {
                        continue;
                    }
                    long v = s.getUnsignedValue() & 0xffffffffL;
                    for (long c : CRYPTO_CONSTANTS) {
                        if (v == c) {
                            return true;
                        }
                    }
                }
            }
        } catch (Throwable t) {
            return false;
        }
        return false;
    }

    private void computeDepths() {
        ArrayDeque<String> queue = new ArrayDeque<>();
        SymbolTable st = currentProgram.getSymbolTable();
        AddressIterator eps = st.getExternalEntryPointIterator();
        while (eps.hasNext()) {
            if (monitor.isCancelled()) {
                break;
            }
            FuncInfo fi = byEntry.get(eps.next().toString());
            if (fi != null && fi.depth < 0) {
                fi.depth = 0;
                queue.add(fi.entry);
            }
        }
        while (!queue.isEmpty()) {
            if (monitor.isCancelled()) {
                break;
            }
            String cur = queue.removeFirst();
            FuncInfo from = byEntry.get(cur);
            List<String> next = edges.get(cur);
            if (from == null || next == null) {
                continue;
            }
            for (String ck : next) {
                FuncInfo to = byEntry.get(ck);
                if (to != null && to.depth < 0) {
                    to.depth = from.depth + 1;
                    queue.add(ck);
                }
            }
        }
    }

    // --- phase 3: strings ---

    private int indexStrings(File outDir) throws Exception {
        ReferenceManager refs = currentProgram.getReferenceManager();
        JsonBuf j = new JsonBuf();
        j.arr();
        int count = 0;
        boolean truncated = false;

        DataIterator di = currentProgram.getListing().getDefinedData(true);
        while (di.hasNext()) {
            if (monitor.isCancelled()) {
                break;
            }
            if (count >= MAX_DEFINED_STRING_ENTRIES) {
                truncated = true;
                break;
            }
            Data d = di.next();
            Address at = d.getMinAddress();
            String value = null;
            String kind = null;
            try {
                StringDataInstance sdi = StringDataInstance.getStringDataInstance(d);
                if (sdi != null && sdi != StringDataInstance.NULL_INSTANCE) {
                    value = sdi.getStringValue();
                    kind = isUnicode(d) ? "unicode" : "c";
                }
            } catch (Throwable t) {
                value = null;
            }
            boolean referenced;
            try {
                referenced = refs.hasReferencesTo(at);
            } catch (Throwable t) {
                referenced = false;
            }
            long len;
            if (value != null) {
                len = value.length();
                stringByAddr.put(at.getOffset(), value);
            } else {
                if (!referenced) {
                    continue;
                }
                value = hexPreview(at, d.getLength());
                if (value == null) {
                    continue;
                }
                kind = "bytes";
                len = value.length() / 2;
            }
            emitString(j, at, kind, value, len, referenced ? refsTo(refs, at, value) : null);
            count++;
        }

        if (isGo) {
            try {
                count += scanGoStrings(j, refs);
            } catch (Throwable t) {
                fail("Go string reconstruction", t);
            }
        }

        j.end(']');
        // Before the write, not after: a throw here must still leave coverage.json able to
        // say the string index is incomplete, and "no strings.json at all" is the most
        // incomplete it gets.
        stringsTruncated = truncated || goStringsTruncated;
        writeText(new File(outDir, "strings.json"), j.toString());
        if (stringsTruncated) {
            println("GhidraExport: WARN - string index truncated (defined="
                    + truncated + " go=" + goStringsTruncated
                    + "); strings.json is incomplete, see strings_truncated in coverage.json");
        }
        return count;
    }

    private void emitString(JsonBuf j, Address at, String kind, String value, long len,
            List<String> refs) {
        j.obj();
        j.kv("addr", at.toString());
        j.kv("kind", kind);
        j.kv("value", value.length() > MAX_STRING_CHARS
                ? value.substring(0, MAX_STRING_CHARS) : value);
        j.kv("len", len);
        j.key("refs");
        j.arr();
        if (refs != null) {
            for (String r : refs) {
                j.str(r);
            }
        }
        j.end(']');
        j.end('}');
    }

    /* Referencing functions by name, plus the per-function counters the priority table
     * reads. A reference from outside any function degrades to its raw address. */
    private List<String> refsTo(ReferenceManager refs, Address at, String value) {
        List<String> out = new ArrayList<>();
        boolean suspicious = isSuspicious(value);
        try {
            ReferenceIterator ri = refs.getReferencesTo(at);
            int n = 0;
            while (ri.hasNext() && n < MAX_REFS_PER_STRING) {
                n++;
                Reference r = ri.next();
                Function c = currentProgram.getFunctionManager()
                        .getFunctionContaining(r.getFromAddress());
                String label = c != null ? c.getName() : r.getFromAddress().toString();
                if (!out.contains(label)) {
                    out.add(label);
                }
                if (c != null) {
                    FuncInfo fi = byEntry.get(c.getEntryPoint().toString());
                    if (fi != null) {
                        fi.stringRefs++;
                        if (suspicious) {
                            fi.suspicious = true;
                        }
                    }
                }
            }
        } catch (Throwable t) {
            // A ref lookup failure costs this string its callers, nothing else.
        }
        return out;
    }

    private static boolean isSuspicious(String value) {
        String v = value.toLowerCase();
        for (String m : SUSPICIOUS_STRING_MARKERS) {
            if (v.contains(m)) {
                return true;
            }
        }
        return false;
    }

    /* Go strings are a pointer plus a length word with no terminator, so neither
     * strings.exe nor FLOSS can see them - and FLOSS refused case 001 outright at its
     * hard 16 MB cap. Reconstructing the struct is the only path to them.
     *
     * Its own entry budget, deliberately not shared with the defined-data pass: defined
     * data is consumed first and case 001 alone produced ~22.7k entries there, so a shared
     * cap lets ordinary .rdata literals starve out the one recovery path that no other
     * tool in the pipeline can perform. */
    private int scanGoStrings(JsonBuf j, ReferenceManager refs) {
        int ptrSize = currentProgram.getDefaultPointerSize();
        if (ptrSize != 4 && ptrSize != 8) {
            return 0;
        }
        boolean bigEndian = currentProgram.getLanguage().isBigEndian();
        Memory mem = currentProgram.getMemory();
        long candidates = GO_SCAN_CANDIDATE_BUDGET;
        int emitted = 0;

        for (MemoryBlock b : mem.getBlocks()) {
            if (monitor.isCancelled() || candidates <= 0) {
                break;
            }
            if (!b.isInitialized() || b.isExecute()) {
                continue;
            }
            byte[] buf = readBlock(b);
            if (buf == null) {
                continue;
            }
            for (int off = 0; off + 2 * ptrSize <= buf.length; off += ptrSize) {
                if (candidates-- <= 0) {
                    goStringsTruncated = true;
                    break;
                }
                if (monitor.isCancelled()) {
                    break;
                }
                if (emitted >= MAX_GO_STRING_ENTRIES) {
                    goStringsTruncated = true;
                    return emitted;
                }
                long p = readWord(buf, off, ptrSize, bigEndian);
                long n = readWord(buf, off + ptrSize, ptrSize, bigEndian);
                if (p == 0 || n < GO_MIN_STRING_LEN || n > GO_MAX_STRING_LEN) {
                    continue;
                }
                if (stringByAddr.containsKey(p)) {
                    continue;
                }
                Address sa = toAddress(p);
                if (sa == null || !mem.contains(sa)) {
                    continue;
                }
                String value = readPrintable(mem, sa, (int) n);
                if (value == null) {
                    continue;
                }
                stringByAddr.put(p, value);
                emitString(j, sa, "go", value, n, refsTo(refs, sa, value));
                emitted++;
            }
        }
        return emitted;
    }

    private String readPrintable(Memory mem, Address at, int n) {
        int want = Math.min(n, MAX_STRING_CHARS);
        byte[] buf = new byte[want];
        try {
            mem.getBytes(at, buf, 0, want);
        } catch (Exception e) {
            return null;
        }
        for (byte b : buf) {
            int c = b & 0xff;
            if (c != 0x09 && c != 0x0a && c != 0x0d && (c < 0x20 || c > 0x7e)) {
                return null;
            }
        }
        return new String(buf, 0, want, StandardCharsets.UTF_8);
    }

    // --- phase 4: dynamic API resolution sites ---

    /* Every LoadLibrary / GetProcAddress / syscall.LazyProc site, with each argument
     * classified literal or computed. On case 001 the single function that resolved
     * Windows APIs was the one the decompiler gave up on, and its absence from the call
     * graph produced a confident "no C2". A site is therefore recorded even when the
     * caller cannot be decompiled: an unrecorded site is that same blind spot. */
    private void scanApiResolution(DecompInterface ifc) {
        List<Function> resolvers = new ArrayList<>();
        for (FuncInfo fi : infos) {
            if (monitor.isCancelled()) {
                break;
            }
            if (isResolver(fi.fn)) {
                resolvers.add(fi.fn);
            }
        }
        try {
            FunctionIterator ext = currentProgram.getFunctionManager().getExternalFunctions();
            while (ext.hasNext()) {
                if (monitor.isCancelled()) {
                    break;
                }
                Function f = ext.next();
                if (isResolver(f)) {
                    resolvers.add(f);
                }
            }
        } catch (Throwable t) {
            warn("external function enumeration", t);
        }

        ReferenceManager refs = currentProgram.getReferenceManager();
        Map<String, List<ApiSite>> byCaller = new LinkedHashMap<>();
        Set<String> seen = new HashSet<>();
        for (Function r : resolvers) {
            if (monitor.isCancelled()) {
                break;
            }
            String api = resolvedName(r);
            ReferenceIterator ri;
            try {
                ri = refs.getReferencesTo(r.getEntryPoint());
            } catch (Throwable t) {
                continue;
            }
            while (ri.hasNext()) {
                Reference ref = ri.next();
                if (!ref.getReferenceType().isCall()) {
                    continue;
                }
                Function caller = currentProgram.getFunctionManager()
                        .getFunctionContaining(ref.getFromAddress());
                if (caller == null || caller.isThunk()) {
                    continue;
                }
                FuncInfo fi = byEntry.get(caller.getEntryPoint().toString());
                if (fi == null) {
                    continue;
                }
                ApiSite s = new ApiSite();
                s.caller = fi;
                s.site = ref.getFromAddress().toString();
                s.api = api;
                if (!seen.add(s.site + "|" + s.api)) {
                    continue;
                }
                List<ApiSite> bucket = byCaller.get(fi.entry);
                if (bucket == null) {
                    bucket = new ArrayList<>();
                    byCaller.put(fi.entry, bucket);
                }
                bucket.add(s);
            }
        }

        for (Map.Entry<String, List<ApiSite>> e : byCaller.entrySet()) {
            if (monitor.isCancelled()) {
                break;
            }
            FuncInfo fi = byEntry.get(e.getKey());
            if (fi == null) {
                continue;
            }
            Map<String, PcodeOp> callOps = new HashMap<>();
            boolean decompiled = false;
            try {
                DecompileResults res = decompileForApiScan(ifc, fi.fn);
                if (res != null) {
                    if (res.getDecompiledFunction() != null
                            && res.getDecompiledFunction().getC() != null) {
                        preDecompiled.put(fi.entry, res.getDecompiledFunction().getC());
                    }
                    HighFunction hf = res.getHighFunction();
                    if (hf != null) {
                        decompiled = true;
                        // Wildcard, not Iterator<PcodeOp>: HighFunction.getPcodeOps()
                        // is declared Iterator<PcodeOpAST>, which does not assign to
                        // Iterator<PcodeOp>.
                        Iterator<? extends PcodeOp> ops = hf.getPcodeOps();
                        while (ops.hasNext()) {
                            PcodeOp op = ops.next();
                            if (op.getOpcode() == PcodeOp.CALL
                                    || op.getOpcode() == PcodeOp.CALLIND) {
                                callOps.put(op.getSeqnum().getTarget().toString(), op);
                            }
                        }
                    }
                }
            } catch (Throwable t) {
                decompiled = false;
            }
            if (!decompiled) {
                lostOutsidePasses.put(fi.entry, "exceeded " + maxDecompileBudget()
                        + "s in the api-resolution scan");
            }
            for (ApiSite s : e.getValue()) {
                fi.dynResolution = true;
                PcodeOp op = callOps.get(s.site);
                if (op == null) {
                    /* An empty "args" is otherwise indistinguishable from a genuinely
                     * zero-argument call, so the gap has to be named. The site is still
                     * emitted, because an unrecorded site is the blind spot this whole scan
                     * exists to remove.
                     *
                     * Counted here and surfaced as a coverage.json scalar rather than
                     * pushed into lostOutsidePasses: that list renders as coverage.failed,
                     * which the host words as "could not be decompiled" - a false statement
                     * about a function whose .c file is on disk. It would also be dropped
                     * anyway, since buildCoverageJson skips entries whose fi.decompiled is
                     * true, and a resolver caller is nearly always sample-origin and so
                     * always selected. */
                    s.unresolvedArgs = true;
                    unresolvedArgSites++;
                }
                if (op != null) {
                    s.args = classifyArgs(op);
                    for (Arg a : s.args) {
                        if ("computed".equals(a.kind)) {
                            fi.computedArgs = true;
                        }
                    }
                }
                apiSites.add(s);
            }
        }
        Collections.sort(apiSites);
    }

    /* The scan used to get a single 30s budget of its own, and the caller it most needed
     * was the one that does not fit in 30s: on case 001 main.pdbxgnfcwzkvgendyiq (36 KB)
     * only decompiles on the 300s rung, so the scan got no HighFunction, fell to the
     * op == null path, and BOTH of its sites - the LoadLibrary and GetProcAddress that the
     * whole engagement turned on - came out args_unresolved while the main pass later
     * wrote its .c file quite happily. Same ladder here, capped by
     * API_SCAN_LONG_RETRY_BUDGET. */
    private DecompileResults decompileForApiScan(DecompInterface ifc, Function f) {
        for (int pass = 0; pass < DECOMPILE_BUDGETS_SECS.length; pass++) {
            if (pass > 0) {
                if (apiScanLongRetries >= API_SCAN_LONG_RETRY_BUDGET) {
                    return null;
                }
                apiScanLongRetries++;
            }
            DecompileResults res;
            try {
                res = ifc.decompileFunction(f, DECOMPILE_BUDGETS_SECS[pass], monitor);
            } catch (Throwable t) {
                res = null;
            }
            if (res != null && res.decompileCompleted()) {
                return res;
            }
            if (monitor.isCancelled()) {
                return null;
            }
        }
        return null;
    }

    /* The receiver-form entries - the ones starting with '(' - can only ever match as a
     * suffix: Go emits them package-qualified as syscall.(*LazyProc).Call, so exact set
     * membership never fires and no A/W/Ex round bridges the gap. Case 001 resolved its
     * APIs through exactly this shape (syscall.LazyDLL{"kernel32.dll"} + LazyProc), and
     * without the suffix arm attribution falls back to the syscall.Syscall frame one level
     * deeper, which names the wrong function. */
    private boolean isResolver(Function f) {
        try {
            String name = resolvedName(f);
            String canonical = canonicalApi(name);
            for (String r : DYNAMIC_RESOLVERS) {
                if (r.charAt(0) == '(' && canonical.endsWith(r)) {
                    return true;
                }
            }
            return apiMatches(dynamicResolvers, name);
        } catch (Throwable t) {
            return false;
        }
    }

    private static String resolvedName(Function f) {
        Function target = f.isThunk() ? f.getThunkedFunction(true) : f;
        return target == null ? f.getName() : target.getName();
    }

    private List<Arg> classifyArgs(PcodeOp op) {
        List<Arg> out = new ArrayList<>();
        for (int i = 1; i < op.getNumInputs(); i++) {
            Arg a = new Arg();
            a.index = i - 1;
            Varnode vn = op.getInput(i);
            String literal = literalOf(vn, 1);
            if (literal != null) {
                a.kind = "literal";
                a.value = literal;
            } else {
                a.kind = "computed";
            }
            out.add(a);
        }
        return out;
    }

    private String literalOf(Varnode vn, int depth) {
        if (vn == null) {
            return null;
        }
        if (vn.isConstant()) {
            String s = stringByAddr.get(vn.getOffset());
            return s != null ? s : "0x" + Long.toHexString(vn.getOffset());
        }
        if (vn.isAddress()) {
            String s = stringByAddr.get(vn.getAddress().getOffset());
            if (s != null) {
                return s;
            }
        }
        if (depth <= 0) {
            return null;
        }
        PcodeOp def = vn.getDef();
        if (def == null) {
            return null;
        }
        int opc = def.getOpcode();
        if (opc == PcodeOp.COPY || opc == PcodeOp.CAST) {
            return literalOf(def.getInput(0), depth - 1);
        }
        return null;
    }

    // --- phase 5: score, select, decompile ---

    private void scorePriorities() {
        for (FuncInfo fi : infos) {
            int p = 0;
            if ("sample".equals(fi.origin)) {
                p += ORIGIN_SAMPLE_SCORE;
            } else if ("unknown".equals(fi.origin)) {
                p += ORIGIN_UNKNOWN_SCORE;
            }
            if (fi.computedArgs) p += COMPUTED_ARGS_SCORE;
            if (tlsCallbackEntries.contains(fi.entry)) p += TLS_CALLBACK_SCORE;
            if (fi.hiSev) p += HI_SEV_API_SCORE;
            if (fi.exported) p += EXPORTED_SCORE;
            if (fi.depth >= 0 && fi.depth <= DEPTH_NEAR_MAX) {
                p += DEPTH_NEAR_SCORE;
            } else if (fi.depth > DEPTH_NEAR_MAX && fi.depth <= DEPTH_MID_MAX) {
                p += DEPTH_MID_SCORE;
            }
            if (fi.suspicious) p += SUSPICIOUS_SCORE;
            if (fi.cryptoConst) p += CRYPTO_CONST_SCORE;
            if ("library".equals(fi.origin)) p += ORIGIN_LIBRARY_PENALTY;
            fi.priority = p;
        }
    }

    /* Whether this origin is the sample's own code as far as the budget is
     * concerned. See the ORIGIN_UNKNOWN_SCORE comment: "unknown" means no hint
     * recognised the toolchain, which on a stripped MSVC, Delphi or packed
     * binary is every one of the sample's functions. */
    private static boolean isSampleOrigin(String origin) {
        return "sample".equals(origin) || "unknown".equals(origin);
    }

    private void select(List<FuncInfo> selectedSample, List<FuncInfo> selectedRanked,
            List<FuncInfo> overBudget, List<FuncInfo> belowCutoff) {
        List<FuncInfo> sample = new ArrayList<>();
        List<FuncInfo> other = new ArrayList<>();
        for (FuncInfo fi : infos) {
            if (isSampleOrigin(fi.origin)) {
                sample.add(fi);
            } else {
                other.add(fi);
            }
        }
        Collections.sort(sample);
        Collections.sort(other);
        for (int i = 0; i < sample.size(); i++) {
            if (i < SAMPLE_ORIGIN_BUDGET) {
                selectedSample.add(sample.get(i));
            } else {
                overBudget.add(sample.get(i));
            }
        }
        for (int i = 0; i < other.size(); i++) {
            if (i < RANKED_NON_SAMPLE_BUDGET) {
                selectedRanked.add(other.get(i));
            } else {
                belowCutoff.add(other.get(i));
            }
        }
    }

    /* Decompile every function in *pending* with the given timeout; return those that
     * failed, for the next pass. A cancel drops the remainder into the returned list so
     * they are reported as skipped rather than silently vanishing from both counts. */
    private List<FuncInfo> decompilePass(DecompInterface ifc, File decompDir,
            List<FuncInfo> pending, int timeoutSecs) {
        List<FuncInfo> failed = new ArrayList<>();
        boolean cancelled = false;

        for (FuncInfo fi : pending) {
            if (cancelled || monitor.isCancelled()) {
                cancelled = true;
                failed.add(fi);
                continue;
            }
            String cText = preDecompiled.remove(fi.entry);
            if (cText == null) {
                DecompileResults res;
                try {
                    res = ifc.decompileFunction(fi.fn, timeoutSecs, monitor);
                } catch (Throwable t) {
                    res = null;
                }
                if (res == null || !res.decompileCompleted()) {
                    failed.add(fi);
                    continue;
                }
                cText = res.getDecompiledFunction() == null
                        ? null : res.getDecompiledFunction().getC();
            }
            if (cText == null) {
                failed.add(fi);
                continue;
            }
            String stem = fileStem(fi.name, fi.fn);
            File target = new File(decompDir, stem + ".c");
            decompDir.mkdirs();
            try (PrintWriter fh = new PrintWriter(target, "UTF-8")) {
                fh.print(cText);
            } catch (IOException e) {
                // One unwritable filename must not lose the remaining functions. The
                // combined decompiled.c that used to hold a copy is gone, so this is a
                // real gap and coverage.json has to say so.
                println("GhidraExport: WARN - could not write file for " + fi.name
                        + " (" + e.getMessage() + ")");
                lostOutsidePasses.put(fi.entry, "decompiled but could not be written to disk");
                continue;
            }
            fi.decompiled = true;
            fi.file = stem + ".c";
        }
        if (cancelled) {
            println("GhidraExport: WARN - cancelled with " + failed.size()
                    + " function(s) unprocessed");
        }
        return failed;
    }

    private void reportSkipped(File outDir, List<FuncInfo> skipped) throws Exception {
        try (PrintWriter sw = new PrintWriter(new File(outDir, "skipped_functions.txt"), "UTF-8")) {
            for (FuncInfo fi : skipped) {
                sw.println(fi.name + " @ " + fi.entry);
            }
        }
        int maxBudget = maxDecompileBudget();
        for (FuncInfo fi : skipped) {
            // Machine-readable: the wrapper turns each of these into a critical alert,
            // because an incomplete call graph can invert the analysis conclusion.
            println("GhidraExport: SKIPPED " + fi.name + " @ " + fi.entry
                    + " (exceeded " + maxBudget + "s in both passes)");
        }
    }

    // --- JSON emitters ---

    private String buildProgramJson() {
        JsonBuf j = new JsonBuf();
        j.obj();
        j.kv("name", currentProgram.getName());
        j.kv("format", safeCall(currentProgram.getExecutableFormat()));
        j.kv("language", languageId());
        j.kv("compiler", compilerId());
        j.kv("image_base", currentProgram.getImageBase().toString());
        Address entry = programEntry();
        j.kv("entry", entry == null ? null : entry.toString());

        j.key("tls_callbacks");
        j.arr();
        for (String a : tlsCallbackEntries) {
            j.str(a);
        }
        j.end(']');

        j.key("exports");
        j.arr();
        try {
            SymbolTable st = currentProgram.getSymbolTable();
            AddressIterator eps = st.getExternalEntryPointIterator();
            while (eps.hasNext()) {
                Address a = eps.next();
                Symbol s = st.getPrimarySymbol(a);
                j.obj();
                j.kv("name", s == null ? null : s.getName());
                j.kv("addr", a.toString());
                j.end('}');
            }
        } catch (Throwable t) {
            warn("export enumeration", t);
        }
        j.end(']');

        j.key("sections");
        j.arr();
        try {
            for (MemoryBlock b : currentProgram.getMemory().getBlocks()) {
                j.obj();
                j.kv("name", b.getName());
                j.kv("start", b.getStart().toString());
                j.kv("size", b.getSize());
                j.end('}');
            }
        } catch (Throwable t) {
            warn("section enumeration", t);
        }
        j.end(']');

        j.key("go_build_info");
        if (goModule == null && goVersion == null) {
            j.nulValue();
        } else {
            j.obj();
            j.kv("module", goModule);
            j.kv("version", goVersion);
            j.end('}');
        }
        j.end('}');
        return j.toString();
    }

    /* Collected before any JSON is written, so a failure mid-body leaves an empty
     * list (no attribution, which rank.py treats as sample code) and never a
     * half-written array. */
    private static List<String[]> bodyRanges(Function f) {
        List<String[]> out = new ArrayList<>();
        try {
            for (AddressRange r : f.getBody()) {
                out.add(new String[] {r.getMinAddress().toString(), r.getMaxAddress().toString()});
            }
        } catch (Throwable t) {
            out.clear();
        }
        return out;
    }

    private String buildFunctionsJson() {
        JsonBuf j = new JsonBuf();
        j.arr();
        for (FuncInfo fi : infos) {
            j.obj();
            j.kv("name", fi.name);
            j.kv("entry", fi.entry);
            j.kv("size", fi.size);
            // size is an address count, so entry+size misses a split function's
            // later chunks; rank.py places YARA/capa hits by these instead.
            j.key("ranges");
            j.arr();
            for (String[] r : bodyRanges(fi.fn)) {
                j.arr();
                j.str(r[0]);
                j.str(r[1]);
                j.end(']');
            }
            j.end(']');
            j.kv("namespace", fi.namespace);
            j.kv("origin", fi.origin);
            j.kv("callers", fi.callers);
            j.kv("callees", fi.callees);
            j.kv("depth", fi.depth);
            j.kv("api_calls", fi.apiCalls);
            j.kv("string_refs", fi.stringRefs);
            j.kv("exported", fi.exported);
            j.key("flags");
            j.arr();
            if (fi.dynResolution) {
                j.str("dynamic_api_resolution");
            }
            if (fi.computedArgs) {
                j.str("computed_api_args");
            }
            j.end(']');
            j.kv("priority", fi.priority);
            j.kv("decompiled", fi.decompiled);
            j.kv("file", fi.file);
            j.end('}');
        }
        j.end(']');
        return j.toString();
    }

    private String buildCallgraphJson() {
        JsonBuf j = new JsonBuf();
        j.obj();
        j.key("edges");
        j.obj();
        for (Map.Entry<String, List<String>> e : edges.entrySet()) {
            j.key(e.getKey());
            j.arr();
            for (String c : e.getValue()) {
                j.str(c);
            }
            j.end(']');
        }
        j.end('}');
        j.key("names");
        j.obj();
        for (FuncInfo fi : infos) {
            j.kv(fi.entry, fi.name);
        }
        j.end('}');
        j.end('}');
        return j.toString();
    }

    private String buildXrefsJson() {
        JsonBuf j = new JsonBuf();
        j.obj();
        j.key("api_to_callers");
        writeStringMultimap(j, apiToCallers);
        j.key("caller_to_apis");
        writeStringMultimap(j, callerToApis);
        j.end('}');
        return j.toString();
    }

    private void writeStringMultimap(JsonBuf j, Map<String, TreeSet<String>> map) {
        j.obj();
        for (Map.Entry<String, TreeSet<String>> e : map.entrySet()) {
            j.key(e.getKey());
            j.arr();
            for (String v : e.getValue()) {
                j.str(v);
            }
            j.end(']');
        }
        j.end('}');
    }

    private String buildApiResolutionJson() {
        JsonBuf j = new JsonBuf();
        j.arr();
        for (ApiSite s : apiSites) {
            j.obj();
            j.kv("caller", s.caller.name);
            j.kv("caller_entry", s.caller.entry);
            j.kv("site", s.site);
            j.kv("api", s.api);
            if (s.unresolvedArgs) {
                j.kv("args_unresolved", true);
            }
            j.key("args");
            j.arr();
            for (Arg a : s.args) {
                j.obj();
                j.kv("index", a.index);
                j.kv("kind", a.kind);
                if (a.value != null) {
                    j.kv("value", a.value);
                }
                j.end('}');
            }
            j.end(']');
            j.end('}');
        }
        j.end(']');
        return j.toString();
    }

    private String buildCoverageJson(List<FuncInfo> overBudget, List<FuncInfo> belowCutoff,
            List<FuncInfo> failed) {
        int maxBudget = maxDecompileBudget();
        JsonBuf j = new JsonBuf();
        j.obj();
        j.kv("total", infos.size());
        /* Carried here rather than left as a stdout WARN no host regex matches: coverage.json
         * is one of the two artifacts the host already parses, so a truncated string index
         * reaches state instead of dying in the log. */
        j.kv("strings_truncated", stringsTruncated);
        /* Same reason: api_resolution.json is never opened by the host, so a site whose
         * arguments could not be classified would otherwise reach nobody. */
        j.kv("unresolved_api_arg_sites", unresolvedArgSites);
        /* Absent, never zero-filled, when the scan threw: the host reads a missing key as
         * "unmeasured" and alerts, while zeros would claim there is no code outside functions. */
        if (holes != null) {
            j.key("control_flow_holes");
            j.obj();
            j.kv("exec_bytes", holes.execBytes);
            j.kv("in_function_bytes", holes.inFunctionBytes);
            j.kv("orphan_instruction_bytes", holes.orphanInsnBytes);
            j.kv("undefined_code_bytes", holes.undefinedCodeBytes);
            j.kv("truncated", holes.truncated);
            j.key("unresolved_jumps_by_origin");
            j.obj();
            for (Map.Entry<String, Long> e : holes.jumpsByOrigin.entrySet()) {
                j.kv(e.getKey(), e.getValue().longValue());
            }
            j.end('}');
            j.key("unresolved_jumps");
            j.arr();
            for (String[] s : holes.jumps.subList(0, Math.min(MAX_HOLE_JUMPS, holes.jumps.size()))) {
                emitHoleJump(j, s);
            }
            j.end(']');
            j.key("regions");
            j.arr();
            for (HoleRegion r : holes.regions.subList(0,
                    Math.min(MAX_HOLE_REGIONS, holes.regions.size()))) {
                emitHoleRegion(j, r);
            }
            j.end(']');
            j.end('}');
        }

        j.key("decompiled");
        j.arr();
        for (FuncInfo fi : infos) {
            if (!fi.decompiled) {
                continue;
            }
            j.obj();
            j.kv("name", fi.name);
            j.kv("entry", fi.entry);
            j.kv("file", fi.file);
            j.end('}');
        }
        j.end(']');

        /* The three buckets are mutually exclusive: summarize_index counts each one, so a
         * function in two of them inflates the coverage figures and hands the analyst two
         * reasons that contradict each other. */
        Set<String> listed = new HashSet<>();

        j.key("not_decompiled");
        j.arr();
        // The host alerts on this reason specifically, so it must not be merged with
        // below_priority_cutoff: one is a budget the analyst has to know about, the
        // other is the ranking working as designed.
        for (FuncInfo fi : overBudget) {
            listed.add(fi.entry);
            emitReason(j, fi, "sample_origin_over_budget");
        }
        for (FuncInfo fi : belowCutoff) {
            listed.add(fi.entry);
            emitReason(j, fi, "below_priority_cutoff");
        }
        j.end(']');

        j.key("failed");
        j.arr();
        // Disjoint from the two above by construction: select() draws all four lists in one
        // pass, so nothing pending can also be over budget or below the cutoff.
        for (FuncInfo fi : failed) {
            listed.add(fi.entry);
            emitReason(j, fi, "exceeded " + maxBudget + "s in both passes");
        }
        /* not_decompiled wins over this drain, deliberately. Phase 4 runs before select(),
         * so a resolver caller can fail its 30s api-scan decompile and then never be
         * selected at all; the honest reason it has no .c file is that it was never
         * attempted at the full budget, and "failed" renders host-side as "could not be
         * decompiled", which would be false. Such a function is necessarily non-sample
         * origin - sample origin forces priority 1000, which is always selected - so no
         * alert is lost by preferring the cutoff reason. */
        for (Map.Entry<String, String> e : lostOutsidePasses.entrySet()) {
            FuncInfo fi = byEntry.get(e.getKey());
            if (fi == null || fi.decompiled || listed.contains(fi.entry)) {
                continue;
            }
            listed.add(fi.entry);
            emitReason(j, fi, e.getValue());
        }
        j.end(']');

        j.end('}');
        return j.toString();
    }

    /* One entry per line: grep_artifacts matches line by line and cuts lines at 2000
     * characters, and finding the region that holds an address is a read of start/end in
     * address order. coverage.json carries only the first jumps and the largest regions. */
    private String buildHolesJson() {
        List<HoleRegion> byStart = new ArrayList<>(holes.regions);
        byStart.sort((a, b) -> a.start.compareTo(b.start));
        StringBuilder sb = new StringBuilder();
        sb.append("{\"scan_truncated\":").append(holes.truncated)
                .append(",\"listing_truncated\":").append(holes.listingTruncated)
                .append(",\n\"unresolved_jumps\":[\n");
        for (int i = 0; i < holes.jumps.size(); i++) {
            JsonBuf j = new JsonBuf();
            emitHoleJump(j, holes.jumps.get(i));
            sb.append(j).append(i + 1 < holes.jumps.size() ? ",\n" : "\n");
        }
        sb.append("],\n\"regions\":[\n");
        for (int i = 0; i < byStart.size(); i++) {
            JsonBuf j = new JsonBuf();
            emitHoleRegion(j, byStart.get(i));
            sb.append(j).append(i + 1 < byStart.size() ? ",\n" : "\n");
        }
        sb.append("]}\n");
        return sb.toString();
    }

    private static void emitHoleJump(JsonBuf j, String[] s) {
        j.obj();
        j.kv("address", s[0]);
        j.kv("function", s[1]);
        j.kv("entry", s[2]);
        j.kv("origin", s[3]);
        j.end('}');
    }

    private static void emitHoleRegion(JsonBuf j, HoleRegion r) {
        j.obj();
        j.kv("start", r.start.toString());
        j.kv("end", r.end.toString());
        j.kv("length", r.length);
        j.kv("kind", r.kind);
        j.end('}');
    }

    private void emitReason(JsonBuf j, FuncInfo fi, String reason) {
        j.obj();
        j.kv("name", fi.name);
        j.kv("entry", fi.entry);
        j.kv("reason", reason);
        j.end('}');
    }

    // --- control-flow holes ---

    /* Code Ghidra never made into a function is invisible to every count in coverage.json:
     * it is not in functions.json, never decompiled, never listed as not_decompiled. A
     * flattened dispatcher whose jump-table index is disguised arithmetic leaves exactly
     * this behind (case 005's C2 loop lived in such blocks), so it is measured
     * here instead of letting coverage read as complete. */
    private void scanControlFlowHoles() throws Exception {
        HoleScan h = new HoleScan();
        Memory mem = currentProgram.getMemory();
        AddressSet exec = new AddressSet();
        for (MemoryBlock b : mem.getBlocks()) {
            if (b.isExecute() && b.isInitialized() && !b.isExternalBlock()) {
                exec.addRange(b.getStart(), b.getEnd());
            }
        }
        h.execBytes = exec.getNumAddresses();

        AddressSet inFunctions = new AddressSet();
        FunctionIterator fit = currentProgram.getFunctionManager().getFunctions(true);
        while (fit.hasNext()) {
            inFunctions.add(fit.next().getBody());
        }
        AddressSet outside = exec.subtract(inFunctions);
        h.inFunctionBytes = h.execBytes - outside.getNumAddresses();

        // Separate budgets: the jump pass walks all code, and sharing one would let a large
        // sample starve the orphan pass, misfiling every orphan byte as "undefined" below.
        long budget = HOLE_SCAN_INSN_BUDGET;
        InstructionIterator it = currentProgram.getListing().getInstructions(exec, true);
        while (it.hasNext()) {
            if (budget-- <= 0) {
                h.truncated = true;
                break;
            }
            Instruction ins = it.next();
            FlowType ft = ins.getFlowType();
            if (!ft.isJump() || !ft.isComputed() || jumpTargetKnown(ins)) {
                continue;
            }
            Function f = getFunctionContaining(ins.getAddress());
            FuncInfo fi = f == null ? null : byEntry.get(f.getEntryPoint().toString());
            String origin = f == null ? "none" : (fi == null ? "unknown" : fi.origin);
            h.jumpsByOrigin.merge(origin, 1L, Long::sum);
            if (h.jumps.size() < MAX_HOLE_FILE_ENTRIES) {
                h.jumps.add(new String[] {ins.getAddress().toString(),
                        f == null ? null : f.getName(),
                        f == null ? null : f.getEntryPoint().toString(), origin});
            } else {
                h.listingTruncated = true;
            }
        }

        AddressSet orphan = new AddressSet();
        budget = HOLE_SCAN_INSN_BUDGET;
        InstructionIterator oi = currentProgram.getListing().getInstructions(outside, true);
        while (oi.hasNext()) {
            if (budget-- <= 0) {
                h.truncated = true;
                break;
            }
            Instruction ins = oi.next();
            orphan.addRange(ins.getMinAddress(), ins.getMaxAddress());
        }
        h.orphanInsnBytes = orphan.getNumAddresses();

        AddressSet data = new AddressSet();
        DataIterator di = currentProgram.getListing().getDefinedData(outside, true);
        while (di.hasNext()) {
            Data d = di.next();
            data.addRange(d.getMinAddress(), d.getMaxAddress());
        }

        List<HoleRegion> regions = new ArrayList<>();
        for (AddressRange r : orphan) {
            regions.add(new HoleRegion(r.getMinAddress(), r.getMaxAddress(), r.getLength(),
                    "orphan_code"));
        }
        long readBudget = MAX_BLOCK_SCAN_BYTES;
        for (AddressRange r : outside.subtract(orphan).subtract(data)) {
            long len = r.getLength();
            if (len > readBudget) {
                h.truncated = true;
                break;
            }
            readBudget -= len;
            byte[] buf = new byte[(int) len];
            int got = mem.getBytes(r.getMinAddress(), buf);
            long real = 0;
            for (int i = 0; i < got; i++) {
                int b = buf[i] & 0xff;
                if (b != 0xcc && b != 0x90 && b != 0x00) {
                    real++;
                }
            }
            h.undefinedCodeBytes += real;
            if (real > 0) {
                regions.add(new HoleRegion(r.getMinAddress(), r.getMaxAddress(), len, "undefined"));
            }
        }
        regions.sort((a, b) -> Long.compare(b.length, a.length));
        h.listingTruncated |= regions.size() > MAX_HOLE_FILE_ENTRIES;
        h.regions.addAll(regions.subList(0, Math.min(MAX_HOLE_FILE_ENTRIES, regions.size())));
        holes = h;
    }

    /* A computed jump is only a hole when Ghidra recorded nowhere for it to go. A resolved
     * switch table leaves flow destinations, and an IAT tail-call (jmp [rip+imp]) references
     * a pointer whose own reference is external or a function. */
    private boolean jumpTargetKnown(Instruction ins) {
        if (ins.getFlows().length > 0) {
            return true;
        }
        ReferenceManager refs = currentProgram.getReferenceManager();
        for (Reference r : ins.getReferencesFrom()) {
            if (r.isExternalReference() || getFunctionAt(r.getToAddress()) != null) {
                return true;
            }
            for (Reference r2 : refs.getReferencesFrom(r.getToAddress())) {
                if (r2.isExternalReference() || getFunctionAt(r2.getToAddress()) != null) {
                    return true;
                }
            }
        }
        return false;
    }

    // --- small helpers ---

    /* Each artifact is written inside a try that also encloses its builder call. A guard
     * that wraps only the write is not a guard: the builder runs first, as an argument, so
     * a throw during construction escapes to the fatal handler and suppresses the "done"
     * line - turning one missing artifact (which the host alerts on) into an apparent
     * total post-script failure. */
    private static int maxDecompileBudget() {
        return DECOMPILE_BUDGETS_SECS[DECOMPILE_BUDGETS_SECS.length - 1];
    }

    private static void writeText(File target, String body) throws Exception {
        try (PrintWriter w = new PrintWriter(target, "UTF-8")) {
            w.print(body);
        }
    }

    private Set<String> readApiList(File f) {
        Set<String> out = new HashSet<>();
        try {
            for (String line : Files.readAllLines(f.toPath(), StandardCharsets.UTF_8)) {
                String s = line.trim().toLowerCase();
                if (!s.isEmpty()) {
                    out.add(s);
                }
            }
        } catch (Throwable t) {
            println("GhidraExport: WARN - could not read the high-severity API list "
                    + f + " (" + describe(t) + ")");
        }
        return out;
    }

    private static String canonicalApi(String name) {
        String s = name == null ? "" : name.trim().toLowerCase();
        int sep = s.lastIndexOf("::");
        if (sep >= 0) {
            s = s.substring(sep + 2);
        }
        return s;
    }

    /* Mirrors core/runner/tools/_signatures.canonical: match on the bare name, then on
     * the name with its A/W/Ex decoration removed, so LoadLibraryExW matches
     * loadlibraryex and CreateRemoteThreadEx matches createremotethread. */
    private static boolean apiMatches(Set<String> set, String name) {
        if (set.isEmpty()) {
            return false;
        }
        String s = canonicalApi(name);
        if (set.contains(s)) {
            return true;
        }
        for (int round = 0; round < 2; round++) {
            boolean stripped = false;
            for (String suffix : API_SUFFIXES) {
                if (s.length() > suffix.length() + 2 && s.endsWith(suffix)) {
                    s = s.substring(0, s.length() - suffix.length());
                    if (set.contains(s)) {
                        return true;
                    }
                    stripped = true;
                    break;
                }
            }
            if (!stripped) {
                break;
            }
        }
        return false;
    }

    private static String namespaceOf(Function f) {
        try {
            Namespace ns = f.getParentNamespace();
            if (ns != null && !ns.isGlobal()) {
                return ns.getName();
            }
        } catch (Throwable t) {
            // fall through to the name-derived package
        }
        String n = f.getName();
        int dot = n.lastIndexOf('.');
        return dot > n.lastIndexOf('/') && dot > 0 ? n.substring(0, dot) : null;
    }

    private String languageId() {
        try {
            return currentProgram.getLanguage().getLanguageID().getIdAsString();
        } catch (Throwable t) {
            return null;
        }
    }

    private String compilerId() {
        try {
            return currentProgram.getCompilerSpec().getCompilerSpecID().getIdAsString();
        } catch (Throwable t) {
            return null;
        }
    }

    private Address programEntry() {
        try {
            AddressIterator eps = currentProgram.getSymbolTable().getExternalEntryPointIterator();
            Address first = null;
            while (eps.hasNext()) {
                Address a = eps.next();
                if (first == null) {
                    first = a;
                }
                if (byEntry.containsKey(a.toString())) {
                    return a;
                }
            }
            return first;
        } catch (Throwable t) {
            return null;
        }
    }

    private List<String> tlsCallbacks() {
        List<String> out = new ArrayList<>();
        try {
            SymbolIterator si = currentProgram.getSymbolTable()
                    .getSymbolIterator("*TlsCallback*", false);
            while (si.hasNext()) {
                out.add(si.next().getAddress().toString());
            }
        } catch (Throwable t) {
            warn("TLS callback lookup", t);
        }
        return out;
    }

    private MemoryBlock findBlock(String name) {
        try {
            for (MemoryBlock b : currentProgram.getMemory().getBlocks()) {
                if (name.equalsIgnoreCase(b.getName())) {
                    return b;
                }
            }
        } catch (Throwable t) {
            return null;
        }
        return null;
    }

    private byte[] readBlock(MemoryBlock b) {
        try {
            long size = b.getSize();
            if (!b.isInitialized() || size <= 0 || size > MAX_BLOCK_SCAN_BYTES) {
                return null;
            }
            byte[] buf = new byte[(int) size];
            b.getBytes(b.getStart(), buf);
            return buf;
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

    private Address toAddress(long offset) {
        try {
            return currentProgram.getAddressFactory().getDefaultAddressSpace()
                    .getAddress(offset);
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

    private static long readWord(byte[] buf, int off, int size, boolean bigEndian) {
        long v = 0;
        for (int i = 0; i < size; i++) {
            int b = buf[off + (bigEndian ? i : size - 1 - i)] & 0xff;
            v = (v << 8) | b;
        }
        return v;
    }

    private static int indexOf(byte[] hay, byte[] needle, int from) {
        outer:
        for (int i = Math.max(from, 0); i + needle.length <= hay.length; i++) {
            for (int k = 0; k < needle.length; k++) {
                if (hay[i + k] != needle[k]) {
                    continue outer;
                }
            }
            return i;
        }
        return -1;
    }

    private static String readAsciiLine(byte[] buf, int from, int max) {
        StringBuilder sb = new StringBuilder();
        for (int i = from; i < buf.length && sb.length() < max; i++) {
            int c = buf[i] & 0xff;
            if (c == 0x0a || c == 0x00) {
                break;
            }
            if (c < 0x20 || c > 0x7e) {
                return null;
            }
            sb.append((char) c);
        }
        return sb.length() == 0 ? null : sb.toString();
    }

    private static String readAsciiToken(byte[] buf, int from, int max) {
        StringBuilder sb = new StringBuilder();
        for (int i = from; i < buf.length && sb.length() < max; i++) {
            int c = buf[i] & 0xff;
            if (c <= 0x20 || c > 0x7e) {
                break;
            }
            sb.append((char) c);
        }
        return sb.length() == 0 ? null : sb.toString();
    }

    private static String safeCall(String s) {
        return s == null || s.isEmpty() ? null : s;
    }

    private void warn(String what, Throwable t) {
        println("GhidraExport: WARN - " + what + " unavailable: " + describe(t));
    }

    private void fail(String what, Throwable t) {
        println("GhidraExport: ERROR - " + what + " failed: " + describe(t));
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

    /* Append the entry address unconditionally, not only when the name is truncated.
     * Distinct Go generic names sanitize to the same stem: on case 001 that silently
     * overwrote 8 of 2,325 files, and decompiled.c was the only reason nothing was
     * lost. That fallback is being removed, so the stem must be unique on its own.
     *
     * MAX_STEM_CHARS exists for the other half: Windows caps a path component at 255
     * chars, and Go's mangled generic names blow straight past it (observed: a 380-char
     * slices.SortFunc[...] name aborting the run). The truncation is what makes collisions
     * likely in the first place, which is why the address is appended unconditionally. */
    private static String fileStem(String name, Function f) {
        String safe = safeFilename(name);
        if (safe.length() > MAX_STEM_CHARS) {
            safe = safe.substring(0, MAX_STEM_CHARS);
        }
        return safe + "_" + f.getEntryPoint();
    }

    private static String safeFilename(String name) {
        StringBuilder sb = new StringBuilder(name.length());
        for (char c : name.toCharArray()) {
            sb.append(Character.isLetterOrDigit(c) || c == '-' || c == '_' || c == '.' ? c : '_');
        }
        return sb.toString();
    }

    // --- data holders ---

    private static final class HoleScan {
        private long execBytes;
        private long inFunctionBytes;
        private long orphanInsnBytes;
        private long undefinedCodeBytes;
        private boolean truncated;
        private boolean listingTruncated;
        private final Map<String, Long> jumpsByOrigin = new TreeMap<>();
        private final List<String[]> jumps = new ArrayList<>();
        private final List<HoleRegion> regions = new ArrayList<>();

        private long jumpCount() {
            long n = 0;
            for (long v : jumpsByOrigin.values()) {
                n += v;
            }
            return n;
        }
    }

    private static final class HoleRegion {
        private final Address start;
        private final Address end;
        private final long length;
        private final String kind;

        private HoleRegion(Address start, Address end, long length, String kind) {
            this.start = start;
            this.end = end;
            this.length = length;
            this.kind = kind;
        }
    }

    private static final class FuncInfo implements Comparable<FuncInfo> {
        private Function fn;
        private String name;
        private String entry;
        private String namespace;
        private String origin = "unknown";
        private long size;
        private int callers;
        private int callees;
        private int depth = -1;
        private int apiCalls;
        private int stringRefs;
        private boolean dynResolution;
        private boolean exported;
        private boolean computedArgs;
        private boolean hiSev;
        private boolean suspicious;
        private boolean cryptoConst;
        private int priority;
        private boolean decompiled;
        private String file;

        @Override
        public int compareTo(FuncInfo o) {
            if (o.priority != priority) {
                return o.priority - priority;
            }
            return entry.compareTo(o.entry);
        }
    }

    private static final class ApiSite implements Comparable<ApiSite> {
        private FuncInfo caller;
        private String site;
        private String api;
        private boolean unresolvedArgs;
        private List<Arg> args = new ArrayList<>();

        @Override
        public int compareTo(ApiSite o) {
            int c = caller.entry.compareTo(o.caller.entry);
            return c != 0 ? c : site.compareTo(o.site);
        }
    }

    private static final class Arg {
        private int index;
        private String kind;
        private String value;
    }

    /* Enough JSON to emit these seven artifacts and no more. A separator is implied by
     * the previous character, so callers never have to track "is this the first element". */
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

        private void nulValue() {
            sep();
            sb.append("null");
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
