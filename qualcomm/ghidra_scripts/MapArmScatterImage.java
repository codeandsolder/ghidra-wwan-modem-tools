// Map ARM scatter-loaded initialized and zero-initialized memory.
//@category Firmware.UNISOC
import ghidra.app.script.GhidraScript;
import ghidra.program.model.mem.MemoryBlock;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.Set;
import vnaolte.ghidra.unisoc.ArmScatterImage;

public class MapArmScatterImage extends GhidraScript {
    private record Mapping(ArmScatterImage.Region region, byte[] contents) {}

    @Override public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 6) {
            throw new IllegalArgumentException("Expected image, base, relative-table anchor, decompress, copy, zero handler, [executable destination addresses...] (hex)");
        }
        byte[] image = Files.readAllBytes(Path.of(args[0]));
        long base = Long.decode(args[1]);
        var regions = ArmScatterImage.parse(image, base, Long.decode(args[2]),
            Long.decode(args[3]), Long.decode(args[4]), Long.decode(args[5]));
        Set<Long> executable = new HashSet<>();
        for (int i = 6; i < args.length; i++) {
            executable.add(Long.decode(args[i]));
        }
        var mem = currentProgram.getMemory();
        // Preflight all regions before changing the program.
        var mappings = new ArrayList<Mapping>();
        for (var region : regions) {
            monitor.checkCancelled();
            var start = toAddr(region.destination());
            var end = start.addNoWrap(region.length() - 1);
            for (MemoryBlock block : mem.getBlocks()) {
                if (block.getStart().compareTo(end) <= 0 && block.getEnd().compareTo(start) >= 0) {
                    throw new IOException("Scatter destination overlaps existing block: " + block.getName());
                }
            }
            byte[] data = null;
            if (region.operation() == ArmScatterImage.Operation.COPY) {
                int offset = Math.toIntExact(region.source() - base);
                data = java.util.Arrays.copyOfRange(image, offset, offset + Math.toIntExact(region.length()));
            } else if (region.operation() == ArmScatterImage.Operation.DECOMPRESS) {
                long endSource = base + image.length;
                for (var other : regions) {
                    if (other.operation() != ArmScatterImage.Operation.ZERO && other.source() > region.source()) {
                        endSource = Math.min(endSource, other.source());
                    }
                }
                var decoded = ArmScatterImage.decode(image, Math.toIntExact(region.source() - base),
                    Math.toIntExact(endSource - base), Math.toIntExact(region.length()));
                data = decoded.bytes();
                println("Compressed bytes consumed: " + decoded.consumed());
            }
            mappings.add(new Mapping(region, data));
        }
        for (long address : executable) {
            if (mappings.stream().noneMatch(m -> m.region().destination() == address && m.contents() != null)) {
                throw new IOException("Executable destination is not an initialized region");
            }
        }
        for (var mapping : mappings) {
            monitor.checkCancelled();
            var region = mapping.region();
            var start = toAddr(region.destination());
            String name = "scatter_" + region.operation().name().toLowerCase(java.util.Locale.ROOT) + "_" + start;
            MemoryBlock block;
            if (mapping.contents() == null) {
                block = mem.createUninitializedBlock(name, start, region.length(), false);
            } else {
                try (var stream = new ByteArrayInputStream(mapping.contents())) {
                    block = mem.createInitializedBlock(name, start, stream, region.length(), monitor, false);
                }
            }
            block.setRead(true);
            block.setWrite(true);
            block.setExecute(executable.contains(region.destination()));
            block.setComment("ARM scatter-loader " + region.operation() + " source 0x" + Long.toHexString(region.source()));
            println(name + " " + start + ".." + block.getEnd());
        }
    }
}
