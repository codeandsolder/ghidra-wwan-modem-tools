// Correlate MTC dictionary IDs with direct trace calls in an ARM modem program.
//@category Firmware.UNISOC
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import java.nio.charset.Charset;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import vnaolte.ghidra.unisoc.MtcTraceDictionary;

public class ImportUnisocMtcTrace extends GhidraScript {
    private static final long U32_MASK = 0xffffffffL;
    private static final int MAX_DEPTH = 32;

    @Override public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 5 && args.length != 6) {
            throw new IllegalArgumentException(
                "Expected DLL, trace callee VA, zero-based ID argument index, immutable literal start/end-exclusive, [charset]");
        }
        byte[] image = Files.readAllBytes(Path.of(args[0]));
        Charset charset = Charset.forName(args.length == 6 ? args[5] : "GB18030");
        var tables = MtcTraceDictionary.locate(image, charset);
        if (tables.size() != 1) {
            throw new IllegalArgumentException("Expected one MTC table, found " + tables.size());
        }
        var table = tables.getFirst();
        Map<Long, MtcTraceDictionary.Entry> dictionary = new HashMap<>();
        for (var entry : table.entries()) {
            if (entry.flags() != 254) {
                dictionary.put(entry.id(), entry);
            }
        }
        Address callee = toAddr(Long.decode(args[1]));
        int argument = Integer.parseInt(args[2]);
        long start = Long.decode(args[3]);
        long end = Long.decode(args[4]);
        if (argument < 0 || argument >= 64 || start < 0 || end <= start || end > U32_MASK + 1) {
            throw new IllegalArgumentException("Invalid trace call argument or literal interval");
        }
        Set<Function> callers = new HashSet<>();
        for (var reference : getReferencesTo(callee)) {
            if (!reference.getReferenceType().isCall()) {
                continue;
            }
            Function caller = getFunctionContaining(reference.getFromAddress());
            if (caller != null) {
                callers.add(caller);
            }
        }
        int matches = 0;
        int annotated = 0;
        int failed = 0;
        Set<Function> resolved = new HashSet<>();
        var decompiler = new DecompInterface();
        try {
            if (!decompiler.openProgram(currentProgram)) {
                throw new IllegalStateException("Could not open program in decompiler");
            }
            for (Function caller : callers.stream().sorted(
                    java.util.Comparator.comparing(Function::getEntryPoint)).toList()) {
                monitor.checkCancelled();
                var result = decompiler.decompileFunction(caller, 20, monitor);
                if (!result.decompileCompleted()) {
                    failed++;
                    continue;
                }
                var iterator = result.getHighFunction().getPcodeOps();
                while (iterator.hasNext()) {
                    var op = iterator.next();
                    if (op.getOpcode() != PcodeOp.CALL || op.getInput(0).getOffset() != callee.getOffset() ||
                            op.getNumInputs() <= argument + 1) {
                        continue;
                    }
                    Long id = constant(op.getInput(argument + 1), start, end, 0);
                    var entry = dictionary.get(id);
                    if (entry == null) {
                        continue;
                    }
                    Address site = op.getSeqnum().getTarget();
                    String comment = "MTC " + Long.toHexString(id) + " [" + entry.group() + "] " +
                        entry.source() + ":" + entry.line() + " " + entry.format().replace("\r", "\\r").replace("\n", "\\n");
                    String old = getEOLComment(site);
                    if (old == null || !old.contains(comment)) {
                        setEOLComment(site, old == null ? comment : old + "\n" + comment);
                        annotated++;
                    }
                    println("MTC_MATCH " + caller.getEntryPoint() + " " + site + " " + comment);
                    matches++;
                    resolved.add(caller);
                }
            }
        } finally {
            decompiler.dispose();
        }
        println("MTC_SUMMARY records=" + dictionary.size() + " callers=" + callers.size() +
            " matches=" + matches + " functions=" + resolved.size() +
            " annotated=" + annotated + " decompile_failed=" + failed);
    }

    /** Resolve immutable literal loads and simple integer SSA expressions; reject unknown data. */
    private Long constant(Varnode value, long start, long end, int depth) throws MemoryAccessException {
        if (depth >= MAX_DEPTH || value.getSize() > 4) {
            return null;
        }
        long mask = (1L << (value.getSize() * 8)) - 1;
        if (value.isConstant()) {
            return value.getOffset() & mask;
        }
        PcodeOp def = value.getDef();
        if (value.getAddress().isMemoryAddress() &&
                (def == null || def.getOpcode() == PcodeOp.INDIRECT ||
                    def.getOpcode() == PcodeOp.MULTIEQUAL)) {
            // Unknown calls cause Ghidra to synthesize INDIRECT and phi nodes
            // for globals. They cannot change explicitly declared immutable ROM.
            return literal(value.getOffset(), value.getSize(), start, end);
        }
        if (def == null) {
            return null;
        }
        return switch (def.getOpcode()) {
            case PcodeOp.COPY, PcodeOp.CAST, PcodeOp.INT_ZEXT -> {
                Long input = constant(def.getInput(0), start, end, depth + 1);
                yield input == null ? null : input & mask;
            }
            case PcodeOp.LOAD -> {
                Long address = constant(def.getInput(1), start, end, depth + 1);
                yield address == null ? null : literal(address, value.getSize(), start, end);
            }
            case PcodeOp.INT_ADD, PcodeOp.INT_SUB -> {
                Long a = constant(def.getInput(0), start, end, depth + 1);
                Long b = constant(def.getInput(1), start, end, depth + 1);
                yield a == null || b == null ? null :
                    (def.getOpcode() == PcodeOp.INT_ADD ? a + b : a - b) & mask;
            }
            default -> null;
        };
    }

    private Long literal(long address, int size, long start, long end) throws MemoryAccessException {
        if (address < start || address > end - size || size <= 0) {
            return null;
        }
        var a = toAddr(address);
        var memory = currentProgram.getMemory();
        var block = memory.getBlock(a);
        if (block == null || !block.isInitialized() || address + size - 1 > block.getEnd().getOffset()) {
            return null;
        }
        return switch (size) {
            case 1 -> (long) Byte.toUnsignedInt(memory.getByte(a));
            case 2 -> (long) Short.toUnsignedInt(memory.getShort(a));
            case 4 -> Integer.toUnsignedLong(memory.getInt(a));
            default -> null;
        };
    }
}
