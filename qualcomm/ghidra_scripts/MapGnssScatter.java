// Reconstruct Unisoc GNSS direct-address scatter RAM before analysis.
// @category UNISOC
import ghidra.app.script.GhidraScript;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.symbol.SourceType;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;
import java.util.HashSet;
import vnaolte.ghidra.unisoc.GnssScatterImage;

public class MapGnssScatter extends GhidraScript {
    @Override public void run() throws Exception {
        if (currentProgram == null || !"ARM".equals(currentProgram.getLanguage().getProcessor().toString()) ||
            currentProgram.getLanguage().isBigEndian() || currentProgram.getDefaultPointerSize() != 4) {
            throw new IOException("Expected a little-endian 32-bit ARM raw import");
        }
        var memory = currentProgram.getMemory();
        var raw = memory.getBlock(toAddr(0));
        var listing = currentProgram.getListing();
        if (raw == null || !raw.getStart().equals(toAddr(0)) || !raw.isInitialized() ||
            raw.getSize() > 64 * 1024 * 1024 || memory.getBlocks().length != 1 ||
            listing.getInstructions(true).hasNext() || listing.getDefinedData(true).hasNext()) {
            throw new IOException("Use a fresh raw import at address zero");
        }
        byte[] image = new byte[(int) raw.getSize()];
        if (memory.getBytes(raw.getStart(), image) != image.length) {
            throw new IOException("Short GNSS image read");
        }
        var layout = GnssScatterImage.restore(image);
        var thumb = currentProgram.getRegister("TMode");
        var vectors = ByteBuffer.wrap(image).order(ByteOrder.LITTLE_ENDIAN);
        memory.removeBlock(raw, monitor);
        long firstRuntime = layout.regions().getFirst().destination();
        if (firstRuntime < image.length) {
            // Preserve a contiguous copy of the original trailer, which can contain
            // log dictionaries spanning multiple runtime scatter regions.
            addBlock("GNSS_original_trailer", firstRuntime,
                Arrays.copyOfRange(image, (int) firstRuntime, image.length), false, false, true);
        }
        int cursor = 0;
        for (var region : layout.regions()) {
            monitor.checkCancelled();
            long start = region.destination();
            long end = start + region.bytes().length;
            addRaw(image, cursor, (int) Math.min(start, image.length), layout.tableStart());
            addBlock("GNSS_" + region.operation() + "_" + Long.toHexString(start), start, region.bytes(), true, false, false);
            cursor = (int) Math.min(end, image.length);
        }
        addRaw(image, cursor, image.length, layout.tableStart());
        var code = memory.getBlock(toAddr(0));
        currentProgram.getProgramContext().setValue(thumb, code.getStart(), code.getEnd(), BigInteger.ONE);
        var seeded = new HashSet<Long>();
        for (int p = 0; p < 0x120; p += 4) {
            createData(toAddr(p), DWordDataType.dataType);
        }
        for (int p = 4; p < 0x120; p += 4) {
            long pointer = Integer.toUnsignedLong(vectors.getInt(p));
            if ((pointer & 1) == 0 || pointer < 0x121 || pointer >= layout.tableStart() || !seeded.add(pointer)) {
                continue;
            }
            var target = toAddr(pointer & ~1L);
            String name = p == 4 ? "Reset" : "vector_" + Integer.toHexString(p / 4);
            createLabel(target, name, true, SourceType.ANALYSIS);
            currentProgram.getSymbolTable().addExternalEntryPoint(target);
            if (getInstructionAt(target) == null) {
                disassemble(target);
            }
            if (getInstructionAt(target) != null && getFunctionContaining(target) == null) {
                createFunction(target, name);
            }
        }
        println("GNSS scatter restored " + layout.regions().size() + " regions, codec " + layout.codec());
    }

    private void addRaw(byte[] image, int start, int end, int codeEnd) throws Exception {
        if (start >= end) {
            return;
        }
        int position = start;
        int boundary = Math.min(end, codeEnd);
        if (start < boundary) {
            addBlock("GNSS_code_" + Integer.toHexString(start), start, Arrays.copyOfRange(image, start, boundary), false, true, false);
            position = boundary;
        }
        if (position < end) {
            addBlock("GNSS_file_data_" + Integer.toHexString(position), position, Arrays.copyOfRange(image, position, end), false, false, false);
        }
    }

    private void addBlock(String name, long start, byte[] bytes, boolean writable,
            boolean executable, boolean overlay) throws Exception {
        try (var stream = new ByteArrayInputStream(bytes)) {
            var block = currentProgram.getMemory().createInitializedBlock(name, toAddr(start), stream, bytes.length, monitor, overlay);
            block.setRead(true);
            block.setWrite(writable);
            block.setExecute(executable);
        }
    }
}
