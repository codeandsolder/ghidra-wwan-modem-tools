// Recover relative-flow candidates with inferred instruction word boundaries.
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
import vnaolte.ghidra.unisoc.XdspInstructionLayout;
import vnaolte.ghidra.unisoc.XdspProgramImage;

public class RecoverUnisocXdspRelativeFlow extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 2 && (args.length != 3 || !"--apply".equals(args[2]))) {
            throw new IllegalArgumentException("snapshot.raw report.tsv [--apply]");
        }
        XdspProgramImage image = XdspProgramImage.parse(Files.readAllBytes(Path.of(args[0])));
        XdspInstructionLayout layout = XdspInstructionLayout.infer(image);
        byte[] normalized = image.normalizedBytes();
        boolean apply = args.length == 3;
        if (apply) {
            if (!"DATA".equals(currentProgram.getLanguage().getProcessor().toString())
                    || currentProgram.getLanguage().isBigEndian()
                    || currentProgram.getAddressFactory().getDefaultAddressSpace().getAddressableUnitSize() != 1) {
                throw new IOException("Expected byte-addressed little-endian DATA program");
            }
            byte[] existing = new byte[normalized.length];
            if (currentProgram.getMemory().getBytes(currentProgram.getImageBase(), existing) != existing.length
                    || !Arrays.equals(existing, normalized)) {
                throw new IOException("Loaded program does not match normalized snapshot");
            }
        }
        int conflicts = 0;
        try (PrintWriter report = new PrintWriter(Files.newBufferedWriter(Path.of(args[1])))) {
            report.println("site_word\topcode\tdisplacement\tcondition\ttarget_word\tevidence");
            for (var relative : layout.relativeTransfers()) {
                monitor.checkCancelled();
                report.printf("%04x\t%04x\t%d\t%d\t%d\t%s%n",
                        relative.siteWord(), relative.opcode(), relative.displacement(),
                        relative.condition(), relative.targetWord(), relative.evidence());
                if (relative.evidence() == XdspInstructionLayout.TargetEvidence.IN_IMAGE) {
                    if (apply) {
                        annotate(relative);
                    }
                } else {
                    conflicts++;
                }
            }
            if (report.checkError()) {
                throw new IOException("Failed to write XDSP relative-flow report");
            }
        }
        println("XDSP relative transfers=" + layout.relativeTransfers().size()
                + " operand words=" + layout.operandCount() + " conflicts=" + conflicts);
    }

    private void annotate(XdspInstructionLayout.RelativeTransfer relative) throws Exception {
        Address base = currentProgram.getImageBase();
        Address site = base.add(2L * relative.siteWord());
        Address target = base.add(2L * relative.targetWord());
        createLabel(target, String.format("xdsp_relative_target_word_%04x", relative.targetWord()), false);
        currentProgram.getReferenceManager().addMemoryReference(site, target, RefType.DATA,
                SourceType.ANALYSIS, -1);
        setPreComment(site, String.format("XDSP relative candidate: condition %d, displacement %+d words",
                relative.condition(), relative.displacement()));
    }
}
