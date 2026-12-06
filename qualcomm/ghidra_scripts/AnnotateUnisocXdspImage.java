// Normalize and annotate SC9820E XDSP RAM snapshots without claiming an instruction decoder.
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
import vnaolte.ghidra.unisoc.XdspProgramImage;

public class AnnotateUnisocXdspImage extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 3 && (args.length != 4 || !"--apply".equals(args[3]))) {
            throw new IllegalArgumentException("snapshot.bin normalized.bin references.tsv [--apply]");
        }
        XdspProgramImage image = XdspProgramImage.parse(Files.readAllBytes(Path.of(args[0])));
        byte[] normalized = image.normalizedBytes();
        boolean apply = args.length == 4;
        if (apply) {
            if (!"DATA".equals(currentProgram.getLanguage().getProcessor().toString())
                    || currentProgram.getLanguage().isBigEndian()
                    || currentProgram.getAddressFactory().getDefaultAddressSpace().getAddressableUnitSize() != 1) {
                throw new IOException("Expected byte-addressed little-endian DATA program");
            }
            byte[] existing = new byte[normalized.length];
            Address base = currentProgram.getImageBase();
            if (currentProgram.getMemory().getBytes(base, existing) != existing.length
                    || !Arrays.equals(existing, normalized)) {
                throw new IOException("Loaded program does not match normalized snapshot");
            }
        }
        Files.write(Path.of(args[1]), normalized);
        try (PrintWriter report = new PrintWriter(Files.newBufferedWriter(Path.of(args[2])))) {
            report.println("site_word\topcode\ttarget_word\tevidence\toperand_word");
            for (XdspProgramImage.Transfer transfer : image.transfers()) {
                monitor.checkCancelled();
                report.printf("%04x\t%04x\t%04x\t%s\t%04x%n", transfer.siteWord(), transfer.opcode(),
                        transfer.targetWord(), transfer.evidence(), transfer.targetWord());
                if (apply) {
                    annotate(transfer);
                }
            }
            for (XdspProgramImage.RepeatBlock block : image.repeatBlocks()) {
                monitor.checkCancelled();
                report.printf("%04x\t%04x\t%04x\t%s\t%04x%n",
                        block.siteWord(), block.opcode(), block.endWord(), block.evidence(), block.operandWord());
                if (apply) {
                    annotateRepeat(block);
                }
            }
            if (report.checkError()) {
                throw new IOException("Failed to write reference report");
            }
        }
        println("XDSP " + image.layout() + " words=" + normalized.length / 2
                + " transfers=" + image.transfers().size() + " repeat_blocks=" + image.repeatBlocks().size());
    }

    private void annotateRepeat(XdspProgramImage.RepeatBlock block) throws Exception {
        Address base = currentProgram.getImageBase();
        Address site = base.add(2L * block.siteWord());
        Address target = base.add(2L * block.endWord());
        createLabel(target, String.format("xdsp_repeat_end_word_%04x", block.endWord()), false);
        currentProgram.getReferenceManager().addMemoryReference(site, target, RefType.DATA,
                SourceType.ANALYSIS, -1);
        String count = block.registerCount() ? "R" + block.countField()
                : String.format("immediate %02x, flag %s", block.countField(), block.flag());
        setPreComment(site, String.format("XDSP repeat candidate: count %s, end word %04x",
                count, block.endWord()));
    }

    private void annotate(XdspProgramImage.Transfer transfer) throws Exception {
        Address base = currentProgram.getImageBase();
        Address site = base.add(2L * transfer.siteWord());
        Address target = base.add(2L * transfer.targetWord());
        if (transfer.vector()) {
            createLabel(site, String.format("xdsp_vector_%02x", transfer.siteWord() / 2), false);
        }
        createLabel(target, String.format("xdsp_%s_word_%04x",
                transfer.vector() ? "entry" : "target", transfer.targetWord()), false);
        // A data reference deliberately avoids asserting executable instruction boundaries.
        currentProgram.getReferenceManager().addMemoryReference(site, target, RefType.DATA,
                SourceType.ANALYSIS, -1);
        setPreComment(site, String.format("XDSP %s: %04x -> word %04x (byte offset %04x)",
                transfer.evidence(), transfer.opcode(),
                transfer.targetWord(), 2 * transfer.targetWord()));
    }
}
