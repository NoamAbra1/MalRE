//Mark the shellcode entry of a raw (BinaryLoader) import so auto-analysis has a start.
//@category Analysis
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;

public class RawEntry extends GhidraScript {

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        long entry = args.length > 0 ? Long.decode(args[0]) : 0L;
        Address addr = currentProgram.getMinAddress().add(entry);
        if (!currentProgram.getMemory().contains(addr)) {
            println("RawEntry: FAILED, " + addr + " is outside the imported memory");
            return;
        }
        disassemble(addr);
        createFunction(addr, "shellcode_entry");
        if (getFunctionAt(addr) == null) {
            println("RawEntry: FAILED to create a function at " + addr);
            return;
        }
        currentProgram.getSymbolTable().addExternalEntryPoint(addr);
        println("RawEntry: entry at " + addr);
    }
}
