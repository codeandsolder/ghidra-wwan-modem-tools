// Declare explicit memory-mapped peripheral regions volatile so the decompiler preserves MMIO accesses.
// @category Firmware
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.MemoryBlock;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

public class MapVolatileMmio extends GhidraScript {
    private record Region(String name, Address start, Address end, MemoryBlock existing) {}

    @Override public void run() throws Exception {
        if (currentProgram == null || getScriptArgs().length == 0) {
            throw new IllegalArgumentException("Expected name:start:end ... (half-open hex MMIO ranges)");
        }
        var memory = currentProgram.getMemory();
        var space = currentProgram.getAddressFactory().getDefaultAddressSpace();
        List<Region> regions = new ArrayList<>();
        Set<String> names = new HashSet<>();
        // Preflight every range. Never reinterpret a partially overlapping or executable block.
        for (String arg : getScriptArgs()) {
            monitor.checkCancelled();
            String[] parts = arg.split(":", -1);
            if (parts.length != 3 || parts[0].isBlank() || !names.add(parts[0])) {
                throw new IllegalArgumentException("Expected unique name:start:end: " + arg);
            }
            long first = parseHex(parts[1]);
            var start = space.getAddress(first);
            // End is inclusive internally; allow a half-open upper bound of 2^32.
            long exclusive = parseHex(parts[2]);
            if (exclusive == 0) {
                throw new IllegalArgumentException("Empty or wrapped MMIO range: " + arg);
            }
            var end = space.getAddress(exclusive - 1);
            if (start.getOffset() != first || end.getOffset() != exclusive - 1
                    || start.compareTo(end) > 0 || end.subtract(start) < 0
                    || end.subtract(start) == Long.MAX_VALUE) {
                throw new IllegalArgumentException("Empty or reversed MMIO range: " + arg);
            }
            MemoryBlock existing = null;
            for (var block : memory.getBlocks()) {
                if (block.getName().equals(parts[0]) && !block.getStart().equals(start)) {
                    throw new IllegalArgumentException("MMIO block name already used: " + parts[0]);
                }
                if (overlaps(start, end, block.getStart(), block.getEnd())) {
                    if (!block.getStart().equals(start) || !block.getEnd().equals(end)
                            || block.isExecute() || block.isInitialized() || block.isMapped()) {
                        throw new IllegalArgumentException("MMIO range conflicts with block: " + block.getName());
                    }
                    existing = block;
                }
            }
            for (var region : regions) {
                if (overlaps(start, end, region.start(), region.end())) {
                    throw new IllegalArgumentException("Overlapping requested MMIO ranges: " + arg);
                }
            }
            regions.add(new Region(parts[0], start, end, existing));
        }
        for (var region : regions) {
            monitor.checkCancelled();
            MemoryBlock block = region.existing();
            if (block == null) {
                block = memory.createUninitializedBlock(region.name(), region.start(),
                        region.end().subtract(region.start()) + 1, false);
                block.setRead(true);
                block.setWrite(true);
                block.setExecute(false);
                block.setComment("Explicit MMIO range; hardware values unknown");
            }
            block.setVolatile(true);
            println("Volatile MMIO " + block.getName() + " " + block.getStart() + ".." + block.getEnd());
        }
    }

    private static boolean overlaps(Address aStart, Address aEnd, Address bStart, Address bEnd) {
        return aStart.getAddressSpace().equals(bStart.getAddressSpace())
                && aStart.compareTo(bEnd) <= 0 && bStart.compareTo(aEnd) <= 0;
    }

    private static long parseHex(String s) {
        return Long.parseUnsignedLong(s.replaceFirst("^0[xX]", ""), 16);
    }
}
