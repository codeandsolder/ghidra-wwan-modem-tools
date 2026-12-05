// Reconstruct the verified Marlin2 scatter-loader layout before automatic analysis.
// @category UNISOC

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.HashSet;
import java.util.List;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.symbol.SourceType;
import vnaolte.ghidra.unisoc.MarlinScatterImage;

public class MapMarlinScatter extends GhidraScript {
    private static final int VECTOR_END = 0x11c;
    private static final int MAX_IMAGE = 64 * 1024 * 1024;

    @Override
    protected void run() throws Exception {
        if (currentProgram == null || !"ARM".equals(currentProgram.getLanguage().getProcessor().toString()) ||
                currentProgram.getLanguage().isBigEndian() || currentProgram.getDefaultPointerSize() != 4) {
            throw new IllegalArgumentException("Expected little-endian 32-bit ARM Cortex raw import");
        }
        var memory = currentProgram.getMemory();
        var listing = currentProgram.getListing();
        var raw = memory.getBlock(toAddr(0));
        if (raw == null || !raw.getStart().equals(toAddr(0)) || !raw.isInitialized() ||
                raw.getSize() > MAX_IMAGE || listing.getInstructions(true).hasNext() ||
                listing.getDefinedData(true).hasNext() || memory.getBlocks().length != 1) {
            throw new IOException("Use a fresh raw import at address zero before analysis");
        }
        byte[] image = new byte[(int) raw.getSize()];
        if (memory.getBytes(raw.getStart(), image) != image.length) {
            throw new IOException("Short raw image read");
        }
        List<MarlinScatterImage.RuntimeRegion> regions = MarlinScatterImage.runtimeRegions(image);
        if (regions.isEmpty() || regions.getFirst().address() < VECTOR_END ||
                regions.getFirst().address() >= image.length) {
            throw new IOException("Invalid Marlin runtime prefix");
        }
        var prefixEnd = toAddr(regions.getFirst().address());
        memory.split(raw, prefixEnd);
        memory.removeBlock(memory.getBlock(prefixEnd), monitor);
        raw.setName("Marlin_code_and_constants");
        raw.setExecute(true);
        var vectors = ByteBuffer.wrap(image).order(ByteOrder.LITTLE_ENDIAN);
        var thumb = currentProgram.getRegister("TMode");
        currentProgram.getProgramContext().setValue(thumb, raw.getStart(), raw.getEnd(), BigInteger.ONE);
        for (var region : regions) {
            monitor.checkCancelled();
            String name = "Marlin_" + region.operation() + "_" + Long.toHexString(region.address());
            boolean executable = region.operation() == MarlinScatterImage.Operation.COPY &&
                    hasVector(vectors, region.address(), region.bytes().length);
            try (var stream = new ByteArrayInputStream(region.bytes())) {
                var block = memory.createInitializedBlock(name, toAddr(region.address()), stream,
                        region.bytes().length, monitor, false);
                block.setRead(true);
                block.setWrite(true);
                block.setExecute(executable);
                if (executable) {
                    currentProgram.getProgramContext().setValue(thumb, block.getStart(), block.getEnd(), BigInteger.ONE);
                }
            }
        }
        var seeded = new HashSet<Long>();
        for (int p = 0; p < VECTOR_END; p += 4) {
            createData(toAddr(p), DWordDataType.dataType);
        }
        for (int p = 4; p < VECTOR_END; p += 4) {
            monitor.checkCancelled();
            long pointer = Integer.toUnsignedLong(vectors.getInt(p));
            if ((pointer & 1) == 0 || !seeded.add(pointer)) {
                continue;
            }
            var target = toAddr(pointer & ~1L);
            var block = memory.getBlock(target);
            if (block == null || !block.isExecute()) {
                continue;
            }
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
        println("Marlin scatter restored " + regions.size() + " runtime regions");
    }

    private static boolean hasVector(ByteBuffer vectors, long address, int size) {
        for (int p = 4; p < VECTOR_END; p += 4) {
            long raw = Integer.toUnsignedLong(vectors.getInt(p));
            long target = raw & ~1L;
            if ((raw & 1) != 0 && target >= address && target - address < size) {
                return true;
            }
        }
        return false;
    }
}
