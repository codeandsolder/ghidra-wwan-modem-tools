// Export explicitly aligned Marlin event traces to TSV.
//@category Firmware.UNISOC
import ghidra.app.script.GhidraScript;
import java.io.BufferedWriter;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import vnaolte.ghidra.unisoc.MarlinEventTrace;

public class ExportMarlinEventTrace extends GhidraScript {
    @Override public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 3 || (!"blocks".equals(args[0]) && !"uart".equals(args[0]))) {
            throw new IllegalArgumentException("Expected blocks|uart input.bin output.tsv");
        }
        Path input = Path.of(args[1]);
        Path output = Path.of(args[2]);
        if (Files.exists(output) && Files.isSameFile(input, output)) {
            throw new IllegalArgumentException("Input and output must be distinct files");
        }
        try (var source = Files.newInputStream(input); var target = Files.newBufferedWriter(output)) {
            target.write("sequence\tsequence_distance\trecord\ttag\tvalue\n");
            if ("blocks".equals(args[0])) {
                blocks(source, target);
            } else {
                uart(source, target);
            }
        }
    }

    private void blocks(InputStream source, BufferedWriter target) throws Exception {
        Long previous = null;
        while (true) {
            monitor.checkCancelled();
            var next = MarlinEventTrace.readBlock(source);
            if (next.isEmpty()) {
                return;
            }
            var block = next.orElseThrow();
            String distance = previous == null ? "" : Long.toString(
                    MarlinEventTrace.sequenceDistance(previous, block.sequence()));
            for (int i = 0; i < block.events().size(); i++) {
                var event = block.events().get(i);
                target.write(String.format("%d\t%s\t%d\t%04x\t%04x%n", block.sequence(), distance,
                        i, event.tag(), event.value()));
            }
            previous = block.sequence();
        }
    }

    private void uart(InputStream source, BufferedWriter target) throws Exception {
        long record = 0;
        while (true) {
            monitor.checkCancelled();
            var next = MarlinEventTrace.readUartEvent(source);
            if (next.isEmpty()) {
                return;
            }
            var event = next.orElseThrow();
            target.write(String.format("\t\t%d\t%04x\t%04x%n", record, event.tag(), event.value()));
            record++;
        }
    }
}
