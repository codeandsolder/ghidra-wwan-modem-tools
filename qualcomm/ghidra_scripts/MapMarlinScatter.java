// Reconstruct verified Marlin and Marlin2 scatter-loader layouts before automatic analysis.
// @category UNISOC

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.HashSet;
import java.util.Arrays;
import java.util.Set;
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
            throw new IllegalArgumentException("Expected little-endian 32-bit ARM raw import");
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
        if (MarlinScatterImage.variant(image) == MarlinScatterImage.Variant.LEGACY_ARM) {
            mapLegacy(image, regions);
            return;
        }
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

    /** Legacy images retain non-contiguous raw code around the scatter writes. */
    private void mapLegacy(byte[] image, List<MarlinScatterImage.RuntimeRegion> regions) throws Exception {
        if (currentProgram.getLanguageID().getIdAsString().contains("Cortex") ||
                currentProgram.getLanguageID().getIdAsString().contains("v8-m")) {
            throw new IOException("Legacy Marlin requires ARM/Thumb interworking language, e.g. ARM:LE:32:v5t");
        }
        Set<Long> executableCopies = new HashSet<>();
        for (String arg : getScriptArgs()) {
            long address = Long.decode(arg);
            if (regions.stream().noneMatch(r -> r.address() == address &&
                    r.operation() == MarlinScatterImage.Operation.COPY)) {
                throw new IOException("Executable copy address is not a scatter COPY destination: " + arg);
            }
            executableCopies.add(address);
        }
        if (!armVectors(image)) {
            throw new IOException("Invalid legacy ARM vector table");
        }
        var memory = currentProgram.getMemory();
        memory.removeBlock(memory.getBlock(toAddr(0)), monitor);
        long cursor = 0;
        for (var region : regions) {
            monitor.checkCancelled();
            addLegacyRaw(image, cursor, Math.min(region.address(), image.length));
            boolean vectors = armVectors(region.bytes());
            addLegacyBlock(region.address(), region.bytes(), region.operation().name(),
                    vectors || executableCopies.contains(region.address()), true);
            cursor = region.address() + region.bytes().length;
        }
        addLegacyRaw(image, cursor, image.length);
        seedArmVectors(0, image);
        for (var region : regions) {
            if (region.operation() == MarlinScatterImage.Operation.COPY && armVectors(region.bytes())) {
                seedArmVectors(region.address(), region.bytes());
            }
        }
        println("Legacy Marlin scatter restored " + regions.size() + " runtime regions and retained raw gaps");
    }

    private void addLegacyRaw(byte[] image, long start, long end) throws Exception {
        if (start >= end) {
            return;
        }
        byte[] bytes = Arrays.copyOfRange(image, (int) start, (int) end);
        boolean nonzero = false;
        for (byte value : bytes) {
            if (value != 0) {
                nonzero = true;
                break;
            }
        }
        addLegacyBlock(start, bytes, "raw", nonzero, false);
    }

    private void addLegacyBlock(long address, byte[] bytes, String kind, boolean executable,
            boolean writable) throws Exception {
        try (var stream = new ByteArrayInputStream(bytes)) {
            var block = currentProgram.getMemory().createInitializedBlock(
                    "Marlin_" + kind + "_" + Long.toHexString(address), toAddr(address), stream,
                    bytes.length, monitor, false);
            block.setRead(true);
            block.setWrite(writable);
            block.setExecute(executable);
        }
    }

    private static boolean armVectors(byte[] bytes) {
        if (bytes.length < 0x40) {
            return false;
        }
        var data = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        for (int p = 0; p < 0x20; p += 4) {
            if (data.getInt(p) != 0xe59ff018) {
                return false;
            }
        }
        return true;
    }

    private void seedArmVectors(long base, byte[] bytes) throws Exception {
        if (!armVectors(bytes)) {
            throw new IOException("Invalid legacy ARM vector table");
        }
        var data = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        var seeded = new HashSet<Long>();
        var thumb = currentProgram.getRegister("TMode");
        for (int p = 0; p < 0x20; p += 4) {
            createData(toAddr(base + 0x20 + p), DWordDataType.dataType);
        }
        for (int p = 0; p < 0x20; p += 4) {
            monitor.checkCancelled();
            var vector = toAddr(base + p);
            if (getInstructionAt(vector) == null) {
                currentProgram.getProgramContext().setValue(thumb, vector, vector, BigInteger.ZERO);
                disassemble(vector);
            }
            long pointer = Integer.toUnsignedLong(data.getInt(0x20 + p));
            var target = toAddr(pointer & ~1L);
            var block = currentProgram.getMemory().getBlock(target);
            if (block == null || !block.isExecute() || !seeded.add(pointer)) {
                continue;
            }
            String name = "arm_vector_" + Long.toHexString(base) + "_" + Integer.toHexString(p / 4);
            BigInteger mode = BigInteger.valueOf(pointer & 1);
            if (getInstructionAt(target) == null) {
                currentProgram.getProgramContext().setValue(thumb, target, target, mode);
                disassemble(target);
            } else if (!mode.equals(currentProgram.getProgramContext().getValue(thumb, target, false))) {
                printerr("Skipping conflicting vector target " + target);
                continue;
            }
            createLabel(target, name, true, SourceType.ANALYSIS);
            currentProgram.getSymbolTable().addExternalEntryPoint(target);
            if (getInstructionAt(target) != null && getFunctionContaining(target) == null) {
                createFunction(target, name);
            }
        }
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
