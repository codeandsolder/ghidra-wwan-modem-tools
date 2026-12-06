// Recover XDSP command/action target candidates from cross-image initializer stores.
// @category VNAOLTE
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import java.io.IOException;
import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import vnaolte.ghidra.unisoc.XdspCommandTable;
import vnaolte.ghidra.unisoc.XdspProgramImage;

public class RecoverUnisocXdspCommands extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 5 && (args.length != 6 || !"--apply".equals(args[5]))) {
            throw new IllegalArgumentException(
                    "source.raw target.raw r5-pointers.bin host-base-hex report.tsv [--apply]");
        }
        XdspProgramImage source = XdspProgramImage.parse(Files.readAllBytes(Path.of(args[0])));
        XdspProgramImage target = XdspProgramImage.parse(Files.readAllBytes(Path.of(args[1])));
        XdspCommandTable.Result result = XdspCommandTable.recover(source, target,
                Files.readAllBytes(Path.of(args[2])), Long.parseUnsignedLong(args[3], 16));
        byte[] normalized = target.normalizedBytes();
        boolean sameImage = Arrays.equals(source.normalizedBytes(), normalized);
        boolean apply = args.length == 6;
        if (apply) {
            boolean nativeXdsp = "UNISOC_XDSP:LE:32:experimental".equals(
                    currentProgram.getLanguageID().getIdAsString());
            if ((!nativeXdsp && !"DATA".equals(currentProgram.getLanguage().getProcessor().toString()))
                    || (nativeXdsp && currentProgram.getImageBase().getOffset() != 0)
                    || currentProgram.getLanguage().isBigEndian()
                    || currentProgram.getAddressFactory().getDefaultAddressSpace().getAddressableUnitSize() != 1) {
                throw new IOException("Expected byte-addressed little-endian DATA or zero-based native XDSP program");
            }
            byte[] existing = new byte[normalized.length];
            if (currentProgram.getMemory().getBytes(currentProgram.getImageBase(), existing) != existing.length
                    || !Arrays.equals(existing, normalized)) {
                throw new IOException("Loaded program does not match normalized target image");
            }
        }
        try (PrintWriter report = new PrintWriter(Files.newBufferedWriter(Path.of(args[4])))) {
            report.println("command\taction\tdata_word\tinitializer_word\toperand_word\ttarget_word\tboundary");
            for (XdspCommandTable.Handler handler : result.handlers()) {
                monitor.checkCancelled();
                report.printf("%d\t%d\t%04x\t%04x\t%04x\t%04x\t%s%n",
                        handler.command(), handler.action(), handler.dataWord(), handler.initializerWord(),
                        handler.operandWord(), handler.targetWord(), handler.boundary());
                if (apply && handler.boundary() != XdspCommandTable.Boundary.UNKNOWN
                        && handler.boundary() != XdspCommandTable.Boundary.OUT_OF_IMAGE) {
                    annotate(handler, sameImage);
                }
            }
            if (report.checkError()) {
                throw new IOException("Failed to write XDSP command report");
            }
        }
        println("XDSP command targets=" + result.handlers().size()
                + " missing commands=" + result.missingCommands());
    }

    private void annotate(XdspCommandTable.Handler handler, boolean sameImage) throws Exception {
        Address base = currentProgram.getImageBase();
        Address destination = base.add(2L * handler.targetWord());
        String label = handler.command() < 0
                ? String.format("xdsp_unmapped_data_%04x_target", handler.dataWord())
                : String.format("xdsp_cmd_%02d_action_%d", handler.command(), handler.action());
        createLabel(destination, label, false);
        if (sameImage) {
            Address operand = base.add(2L * handler.operandWord());
            currentProgram.getReferenceManager().addMemoryReference(operand, destination, RefType.DATA,
                    SourceType.ANALYSIS, -1);
        }
    }
}
