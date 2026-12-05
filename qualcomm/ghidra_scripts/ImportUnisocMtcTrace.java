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
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import vnaolte.ghidra.unisoc.MtcTraceDictionary;

public class ImportUnisocMtcTrace extends GhidraScript {
    private static final long U32_MASK = 0xffffffffL;
    private static final int MAX_DEPTH = 32;

    private record Match(Address function, Address site, long callee, MtcTraceDictionary.Entry entry) {}
    private record Batch(List<Match> matches, List<Address> failed) {}

    @Override public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 5 || args.length > 8) {
            throw new IllegalArgumentException(
                "Expected DLL, comma-separated trace callee VAs, zero-based ID argument index, immutable literal start/end-exclusive, [charset], [workers], [timeout-seconds]");
        }
        byte[] image = Files.readAllBytes(Path.of(args[0]));
        Charset charset = Charset.forName(args.length >= 6 ? args[5] : "GB18030");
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
        Set<Long> callees = new HashSet<>();
        for (String target : args[1].split(",", -1)) {
            long address = Long.decode(target);
            if (address < 0 || address > U32_MASK || !callees.add(address)) {
                throw new IllegalArgumentException("Invalid or duplicate trace target: " + target);
            }
        }
        int workers = args.length >= 7 ? Integer.parseInt(args[6]) : 2;
        if (workers < 1 || workers > 16) {
            throw new IllegalArgumentException("Worker count must be between 1 and 16");
        }
        int timeout = args.length == 8 ? Integer.parseInt(args[7]) : 20;
        if (timeout <= 0 || timeout > 600) {
            throw new IllegalArgumentException("Invalid per-function timeout");
        }
        int argument = Integer.parseInt(args[2]);
        long start = Long.decode(args[3]);
        long end = Long.decode(args[4]);
        if (argument < 0 || argument >= 64 || start < 0 || end <= start || end > U32_MASK + 1) {
            throw new IllegalArgumentException("Invalid trace call argument or literal interval");
        }
        Set<Function> callers = new HashSet<>();
        for (long callee : callees) {
            for (var reference : getReferencesTo(toAddr(callee))) {
                if (!reference.getReferenceType().isCall()) {
                    continue;
                }
                Function caller = getFunctionContaining(reference.getFromAddress());
                if (caller != null) {
                    callers.add(caller);
                }
            }
        }
        List<Function> ordered = callers.stream().sorted(
                Comparator.comparing(Function::getEntryPoint)).toList();
        AtomicInteger next = new AtomicInteger();
        AtomicInteger done = new AtomicInteger();
        List<Match> matches = new ArrayList<>();
        List<Address> failed = new ArrayList<>();
        println("MTC_START records=" + dictionary.size() + " callers=" + callers.size() +
                " callees=" + callees.size() + " workers=" + workers);
        try (var executor = Executors.newFixedThreadPool(workers)) {
            List<Callable<Batch>> jobs = new ArrayList<>();
            for (int i = 0; i < Math.min(workers, ordered.size()); i++) {
                jobs.add(() -> analyze(ordered, next, done, callees, dictionary, argument, start, end, timeout));
            }
            for (var future : executor.invokeAll(jobs)) {
                Batch batch = future.get();
                matches.addAll(batch.matches());
                failed.addAll(batch.failed());
            }
        }
        matches.sort(Comparator.comparing(Match::site).thenComparingLong(Match::callee)
                .thenComparingLong(m -> m.entry().id()));
        int annotated = 0;
        Set<Address> resolved = new HashSet<>();
        Map<Address, Set<Long>> siteIds = new HashMap<>();
        for (Match match : matches) {
            monitor.checkCancelled();
            var entry = match.entry();
            String comment = "MTC " + Long.toHexString(entry.id()) + " [" + entry.group() + "] " +
                    entry.source() + ":" + entry.line() + " " + entry.format().replace("\r", "\\r").replace("\n", "\\n");
            String old = getEOLComment(match.site());
            if (old == null || !old.contains(comment)) {
                setEOLComment(match.site(), old == null ? comment : old + "\n" + comment);
                annotated++;
            }
            println("MTC_MATCH " + match.function() + " " + match.site() + " " + comment);
            resolved.add(match.function());
            siteIds.computeIfAbsent(match.site(), ignored -> new HashSet<>()).add(entry.id());
        }
        failed.stream().sorted().forEach(a -> println("MTC_FAILED " + a));
        println("MTC_SUMMARY records=" + dictionary.size() + " callers=" + callers.size() +
            " observations=" + matches.size() + " unique_sites=" + siteIds.size() +
            " ambiguous_sites=" + siteIds.values().stream().filter(ids -> ids.size() > 1).count() +
            " functions=" + resolved.size() +
            " annotated=" + annotated + " decompile_failed=" + failed.size());
    }

    private Batch analyze(List<Function> callers, AtomicInteger next, AtomicInteger done, Set<Long> callees,
            Map<Long, MtcTraceDictionary.Entry> dictionary, int argument, long start, long end, int timeout)
            throws Exception {
        List<Match> matches = new ArrayList<>();
        List<Address> failed = new ArrayList<>();
        var decompiler = new DecompInterface();
        try {
            decompiler.toggleCCode(false);
            if (!decompiler.openProgram(currentProgram)) {
                throw new IllegalStateException("Could not open program in decompiler");
            }
            while (true) {
                monitor.checkCancelled();
                int index = next.getAndIncrement();
                if (index >= callers.size()) {
                    break;
                }
                Function caller = callers.get(index);
                var result = decompiler.decompileFunction(caller, timeout, monitor);
                int completed = done.incrementAndGet();
                if (completed % 250 == 0) {
                    println("MTC_PROGRESS " + completed + "/" + callers.size());
                }
                if (!result.decompileCompleted()) {
                    failed.add(caller.getEntryPoint());
                    continue;
                }
                var iterator = result.getHighFunction().getPcodeOps();
                while (iterator.hasNext()) {
                    var op = iterator.next();
                    if (op.getOpcode() != PcodeOp.CALL || !callees.contains(op.getInput(0).getOffset()) ||
                            op.getNumInputs() <= argument + 1) {
                        continue;
                    }
                    Long id = constant(op.getInput(argument + 1), start, end, 0);
                    var entry = dictionary.get(id);
                    if (entry != null) {
                        matches.add(new Match(caller.getEntryPoint(), op.getSeqnum().getTarget(),
                                op.getInput(0).getOffset(), entry));
                    }
                }
            }
        } finally {
            decompiler.dispose();
        }
        return new Batch(List.copyOf(matches), List.copyOf(failed));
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
