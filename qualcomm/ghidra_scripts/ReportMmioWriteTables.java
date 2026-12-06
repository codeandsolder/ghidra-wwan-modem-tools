// Find candidate tables of absolute 32-bit MMIO register writes in initialized firmware memory.
// @category UNISOC
import ghidra.app.script.GhidraScript;
import java.io.IOException;
import java.io.PrintWriter;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import vnaolte.ghidra.unisoc.MmioWriteTable;

public class ReportMmioWriteTables extends GhidraScript {
    private static final long MAX_BLOCK_BYTES = 64L * 1024 * 1024;

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (currentProgram == null || args.length < 5 || currentProgram.getDefaultPointerSize() != 4) {
            throw new IllegalArgumentException("Expected 32-bit program; usage: output.tsv min-entries min-distinct target-alignment start:end ... (hex half-open ranges)");
        }
        int minEntries = Integer.parseInt(args[1]);
        int minDistinct = Integer.parseInt(args[2]);
        int alignment = Integer.parseInt(args[3]);
        List<MmioWriteTable.Range> ranges = parseRanges(args);
        ByteOrder order = currentProgram.getLanguage().isBigEndian() ? ByteOrder.BIG_ENDIAN : ByteOrder.LITTLE_ENDIAN;
        int candidates = 0;
        try (var writer = new PrintWriter(Files.newBufferedWriter(Path.of(args[0])))) {
            writer.println("candidate\tentries\tdistinct_targets\tslot\ttarget\tvalue\tinstruction_overlap\tstart_references");
            for (var block : currentProgram.getMemory().getBlocks()) {
                monitor.checkCancelled();
                if (!block.isInitialized() || !block.isLoaded()) {
                    continue;
                }
                long skip = (4 - (block.getStart().getOffset() & 3)) & 3;
                long length = block.getSize() - skip;
                if (length < 8) {
                    continue;
                }
                if (length > MAX_BLOCK_BYTES) {
                    throw new IOException("MMIO table scan block too large: " + block.getName());
                }
                var start = block.getStart().add(skip);
                byte[] bytes = new byte[(int) length];
                if (currentProgram.getMemory().getBytes(start, bytes) != bytes.length) {
                    throw new IOException("Incomplete MMIO table scan read: " + block.getName());
                }
                var buffer = ByteBuffer.wrap(bytes).order(order);
                for (var candidate : MmioWriteTable.find(bytes, order, ranges, alignment, minEntries, minDistinct)) {
                    monitor.checkCancelled();
                    var first = start.add(candidate.offset());
                    int refs = currentProgram.getReferenceManager().getReferenceCountTo(first);
                    for (int i = 0; i < candidate.entries(); i++) {
                        monitor.checkCancelled();
                        int offset = candidate.offset() + i * 8;
                        var slot = start.add(offset);
                        boolean instruction = false;
                        for (int j = 0; j < 8 && !instruction; j++) {
                            instruction = currentProgram.getListing().getInstructionContaining(slot.add(j)) != null;
                        }
                        writer.printf("%s\t%d\t%d\t%s\t%08x\t%08x\t%s\t%d%n", first,
                                candidate.entries(), candidate.distinctTargets(), slot, buffer.getInt(offset),
                                buffer.getInt(offset + 4), instruction, refs);
                    }
                    candidates++;
                }
            }
            if (writer.checkError()) {
                throw new IOException("Could not write MMIO table report");
            }
        }
        println("MMIO_WRITE_TABLE_CANDIDATES=" + candidates);
    }

    private static List<MmioWriteTable.Range> parseRanges(String... args) {
        var ranges = new ArrayList<MmioWriteTable.Range>();
        for (int i = 4; i < args.length; i++) {
            String[] parts = args[i].split(":", -1);
            if (parts.length != 2) {
                throw new IllegalArgumentException("Expected half-open hex range: " + args[i]);
            }
            ranges.add(new MmioWriteTable.Range(parseHex(parts[0]), parseHex(parts[1])));
        }
        return List.copyOf(ranges);
    }

    private static long parseHex(String value) {
        return Long.parseUnsignedLong(value.replaceFirst("^0[xX]", ""), 16);
    }
}
