// Recover candidate SC9820E WCDMA CQI threshold grids from initialized ARM memory.
// @category VNAOLTE
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.DWordDataType;
import java.io.IOException;
import java.io.BufferedWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;
import vnaolte.ghidra.unisoc.XdspCqiThresholds;

public class RecoverUnisocCqiThresholds extends GhidraScript {
    private static final int CHUNK_BYTES = 4 * 1024 * 1024;
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1 || args.length > 2 || (args.length == 2 && !"--annotate".equals(args[1]))) {
            throw new IllegalArgumentException("report.tsv [--annotate]");
        }
        if (!"ARM".equals(currentProgram.getLanguage().getProcessor().toString())
                || currentProgram.getLanguage().isBigEndian()
                || currentProgram.getAddressFactory().getDefaultAddressSpace().getAddressableUnitSize() != 1) {
            throw new IOException("Expected byte-addressed little-endian ARM program");
        }
        int grids = 0;
        try (var writer = Files.newBufferedWriter(Path.of(args[0]))) {
            writer.write("table_address\tentry_address\tnominal_db\tpacked\tnumerator\tdenominator\tactual_db\n");
            for (var block : currentProgram.getMemory().getBlocks()) {
                monitor.checkCancelled();
                if (!block.isInitialized() || !block.isLoaded() || !block.isRead()) {
                    continue;
                }
                Address start = block.getStart();
                int leading = (int) ((4 - (start.getOffset() & 3)) & 3);
                long size = block.getSize() - leading;
                if (size >= XdspCqiThresholds.TABLE_BYTES) {
                    grids += scanBlock(start.add(leading), size, writer, args.length == 2);
                }
            }
        }
        println("XDSP CQI threshold grid candidates=" + grids);
    }

    private int scanBlock(Address start, long size, BufferedWriter writer, boolean apply) throws Exception {
        int grids = 0;
        // Overlap by all but one word so grids crossing chunk boundaries are
        // found exactly once without allocating the whole memory block.
        for (long offset = 0; offset <= size - XdspCqiThresholds.TABLE_BYTES; offset += CHUNK_BYTES) {
            monitor.checkCancelled();
            Address chunk = start.add(offset);
            int length = (int) Math.min(size - offset, CHUNK_BYTES + XdspCqiThresholds.TABLE_BYTES - Integer.BYTES);
            byte[] bytes = new byte[length];
            if (currentProgram.getMemory().getBytes(chunk, bytes) != bytes.length) {
                throw new IOException("Unable to read complete chunk at " + chunk);
            }
            for (int candidate : XdspCqiThresholds.find(bytes)) {
                monitor.checkCancelled();
                Address addr = chunk.add(candidate);
                var ratios = XdspCqiThresholds.read(bytes, candidate);
                for (int i = 0; i < ratios.size(); i++) {
                    var ratio = ratios.get(i);
                    writer.write(String.format(Locale.ROOT, "%s\t%s\t%d\t0x%05x\t%d\t%d\t%.9f%n",
                            addr, addr.add(4L * i), ratio.nominalDb(), ratio.packed(),
                            ratio.numerator(), ratio.denominator(), ratio.actualDb()));
                }
                if (apply) {
                    annotate(addr);
                }
                grids++;
            }
        }
        return grids;
    }

    private void annotate(Address addr) throws Exception {
        Address end = addr.add(XdspCqiThresholds.TABLE_BYTES - 1L);
        var listing = currentProgram.getListing();
        if (listing.getInstructionContaining(addr) == null
                && !listing.getInstructions(new ghidra.program.model.address.AddressSet(addr, end), true).hasNext()
                && listing.getDefinedDataContaining(addr) == null
                && !listing.getDefinedData(new ghidra.program.model.address.AddressSet(addr, end), true).hasNext()) {
            createData(addr, new ArrayDataType(DWordDataType.dataType, XdspCqiThresholds.ENTRIES, 4));
        }
        createLabel(addr, "xdsp_cqi_threshold_ratio_grid", false);
        String description = "Candidate SC9820E WCDMA CQI grid: 56 packed 10-bit numerator/denominator ratios,"
                + " -29..+26 dB, observed R5 command 26/action 3 selects 42 entries plus boundaries.";
        String old = getPlateComment(addr);
        if (old == null || !old.contains(description)) {
            setPlateComment(addr, old == null ? description : old + "\n" + description);
        }
    }
}
