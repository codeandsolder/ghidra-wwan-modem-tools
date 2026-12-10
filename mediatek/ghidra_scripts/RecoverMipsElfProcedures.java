// Recover procedure entry addresses and ISA modes retained in stripped MIPS ELF files.
//@category MIPS
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.Map;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.mem.Memory;

/**
 * GNU MIPS ELF .pdr records are eight 32-bit words. Their first word is the
 * linked procedure address; bit zero records the compressed ISA mode.
 */
public class RecoverMipsElfProcedures extends GhidraScript {
    private static final int RECORD_SIZE = 32;

    private Address executableAddress(Memory memory, long raw) {
        var space = currentProgram.getAddressFactory().getDefaultAddressSpace();
        long aligned = raw & ~1L;
        var low = space.getAddress(aligned);
        var block = memory.getBlock(low);
        Address result = block != null && block.isExecute() ? low : null;
        if (space.getSize() > 32 && (aligned & 0x80000000L) != 0) {
            var high = space.getAddress((long)(int)aligned);
            block = memory.getBlock(high);
            if (block != null && block.isExecute()) {
                if (result != null && !result.equals(high)) {
                    return null;
                }
                result = high;
            }
        }
        return result;
    }

    @Override public void run() throws Exception {
        if (!"MIPS".equals(currentProgram.getLanguage().getProcessor().toString())
                || !currentProgram.getExecutableFormat().contains("ELF")) {
            throw new IllegalArgumentException("Expected a MIPS ELF program");
        }
        var memory = currentProgram.getMemory();
        var pdr = memory.getBlock(".pdr");
        if (pdr == null || !pdr.isInitialized() || pdr.isExecute()
                || pdr.getSize() % RECORD_SIZE != 0 || pdr.getSize() > 32L * 1024 * 1024) {
            throw new IllegalArgumentException("Missing or malformed .pdr section");
        }
        var modeRegister = currentProgram.getLanguage().getRegister("ISA_MODE");
        var context = currentProgram.getProgramContext();
        Map<Address, Integer> entries = new LinkedHashMap<>();
        int skipped = 0;
        for (long offset = 0; offset < pdr.getSize(); offset += RECORD_SIZE) {
            monitor.checkCancelled();
            Address record = pdr.getStart().add(offset);
            long raw = Integer.toUnsignedLong(memory.getInt(record));
            int mode = (int)(raw & 1);
            int frameRegister = memory.getInt(record.add(24));
            int returnRegister = memory.getInt(record.add(28));
            Address entry = executableAddress(memory, raw);
            if (raw == 0 || entry == null || frameRegister < 0 || frameRegister > 31
                    || returnRegister < 0 || returnRegister > 31
                    || (modeRegister == null && mode != 0)
                    || (mode == 0 && (raw & 3) != 0)) {
                skipped++;
                continue;
            }
            Integer previous = entries.putIfAbsent(entry, mode);
            if (previous != null && previous != mode) {
                entries.put(entry, -1);
            }
        }
        // Seed all mode bits before following any flows. This is especially
        // useful as a pre-analysis script on stripped mixed-mode firmware.
        int conflicts = 0;
        var accepted = new ArrayList<Address>();
        for (var entry : entries.entrySet()) {
            monitor.checkCancelled();
            Address address = entry.getKey();
            int mode = entry.getValue();
            if (mode < 0) {
                conflicts++;
                continue;
            }
            var instruction = getInstructionContaining(address);
            if (instruction != null && (!instruction.getAddress().equals(address)
                    || (modeRegister != null && !BigInteger.valueOf(mode).equals(
                        context.getValue(modeRegister, address, false))))) {
                // Do not silently erase previously analyzed or user-defined code.
                println("Conflicting existing instruction at " + address + "; reimport with this pre-script.");
                conflicts++;
                continue;
            }
            if (modeRegister != null && instruction == null) {
                context.setValue(modeRegister, address, address, BigInteger.valueOf(mode));
            }
            currentProgram.getSymbolTable().addExternalEntryPoint(address);
            accepted.add(address);
        }
        int seeded = 0;
        for (Address address : accepted) {
            monitor.checkCancelled();
            if (getInstructionAt(address) == null) {
                var block = memory.getBlock(address);
                var command = new DisassembleCommand(address,
                    new AddressSet(block.getStart(), block.getEnd()), false);
                command.applyTo(currentProgram, monitor);
            }
            if (getFunctionAt(address) == null && getInstructionAt(address) != null
                    && createFunction(address, null) != null) {
                seeded++;
            }
        }
        println("MIPS_PDR entries=" + entries.size() + " seeded=" + seeded
            + " skipped=" + skipped + " conflicts=" + conflicts);
    }
}
