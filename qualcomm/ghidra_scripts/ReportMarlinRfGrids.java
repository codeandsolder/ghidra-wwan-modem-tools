// Find numerically verified Marlin synthesizer frequency grids in a reconstructed runtime image.
// @category UNISOC
import ghidra.app.script.GhidraScript;
import ghidra.program.model.symbol.SourceType;
import java.io.IOException;
import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;
import vnaolte.ghidra.unisoc.MarlinRfSynthesizer;

public class ReportMarlinRfGrids extends GhidraScript {
    private static final long MAX_BLOCK_BYTES = 64L * 1024 * 1024;

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (currentProgram == null || args.length < 1 || args.length > 2 ||
                (args.length == 2 && !"--apply".equals(args[1])) ||
                !"ARM".equals(currentProgram.getLanguage().getProcessor().toString()) ||
                currentProgram.getLanguage().isBigEndian() || currentProgram.getDefaultPointerSize() != 4) {
            throw new IllegalArgumentException("Expected little-endian ARM32; usage: output.tsv [--apply]");
        }
        boolean apply = args.length == 2;
        int candidates = 0;
        try (var writer = new PrintWriter(Files.newBufferedWriter(Path.of(args[0])))) {
            writer.println("address\tentries\tfirst_hz\tlast_hz\tstep_hz\tmax_error_hz\tstatus");
            for (var block : currentProgram.getMemory().getBlocks()) {
                monitor.checkCancelled();
                if (!block.isInitialized() || !block.isLoaded()) {
                    continue;
                }
                long alignment = (4 - (block.getStart().getOffset() & 3)) & 3;
                long length = block.getSize() - alignment;
                if (length < 32) {
                    continue;
                }
                if (length > MAX_BLOCK_BYTES) {
                    throw new IOException("Marlin RF scan block too large: " + block.getName());
                }
                var start = block.getStart().add(alignment);
                byte[] bytes = new byte[(int) length];
                if (currentProgram.getMemory().getBytes(start, bytes) != bytes.length) {
                    throw new IOException("Incomplete Marlin RF scan read: " + block.getName());
                }
                for (var grid : MarlinRfSynthesizer.findPackedGrids(bytes, 250_000, 1_000_000, 8,
                        2_300_000_000L, 2_600_000_000L)) {
                    monitor.checkCancelled();
                    var address = start.add(grid.offset());
                    if (apply) {
                        createLabel(address, "marlin_rf_grid_" + grid.firstHz() + "Hz_" + address,
                                false, SourceType.ANALYSIS);
                    }
                    writer.printf(Locale.ROOT, "%s\t%d\t%d\t%d\t%d\t%.6f\t%s%n", address,
                            grid.entries(), grid.firstHz(), grid.lastHz(), grid.stepHz(), grid.maxErrorHz(),
                            apply ? "labeled" : "candidate");
                    candidates++;
                }
            }
            if (writer.checkError()) {
                throw new IOException("Could not write Marlin RF grid report");
            }
        }
        println("MARLIN_RF_GRIDS=" + candidates);
    }
}
