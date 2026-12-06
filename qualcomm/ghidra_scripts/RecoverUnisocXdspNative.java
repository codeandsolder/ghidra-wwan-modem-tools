// Validate and optionally create an experimental native XDSP listing.
// @category VNAOLTE
import ghidra.app.script.GhidraScript;
import ghidra.app.util.PseudoDisassembler;
import ghidra.app.util.PseudoInstruction;
import ghidra.program.disassemble.Disassembler;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import java.io.IOException;
import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.TreeMap;
import java.util.stream.Collectors;
import vnaolte.ghidra.unisoc.XdspInstructionLayout;
import vnaolte.ghidra.unisoc.XdspProgramImage;

public class RecoverUnisocXdspNative extends GhidraScript {
    public static final String LANGUAGE = "UNISOC_XDSP:LE:32:experimental";

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 2 && (args.length != 3 || !"--apply".equals(args[2]))) {
            throw new IllegalArgumentException("snapshot.raw report.tsv [--apply]");
        }
        XdspProgramImage image = XdspProgramImage.parse(Files.readAllBytes(Path.of(args[0])));
        byte[] bytes = image.normalizedBytes();
        verifyProgram(bytes);
        XdspInstructionLayout layout = XdspInstructionLayout.infer(image);
        Map<Integer, Integer> flows = new HashMap<>();
        for (var transfer : image.transfers()) {
            flows.put(transfer.siteWord(), transfer.targetWord());
        }
        for (var relative : layout.relativeTransfers()) {
            if (relative.evidence() != XdspInstructionLayout.TargetEvidence.IN_IMAGE) {
                throw new IOException("Relative target conflicts with image layout at " + relative.siteWord());
            }
            flows.put(relative.siteWord(), relative.targetWord());
        }
        for (var repeat : image.repeatBlocks()) {
            if (layout.isOperand(repeat.endWord())) {
                throw new IOException("Repeat endpoint overlaps operand at " + repeat.siteWord());
            }
        }
        AddressSet starts = validateListing(bytes, layout, flows, Path.of(args[1]));
        if (args.length == 3) {
            applyListing(starts, image);
        }
    }

    private void verifyProgram(byte[] bytes) throws IOException, ghidra.program.model.mem.MemoryAccessException {
        if (!LANGUAGE.equals(currentProgram.getLanguageID().getIdAsString())
                || currentProgram.getImageBase().getOffset() != 0
                || currentProgram.getMemory().getSize() != bytes.length) {
            throw new IOException("Expected exact zero-based experimental native XDSP program");
        }
        byte[] actual = new byte[bytes.length];
        if (currentProgram.getMemory().getBytes(currentProgram.getImageBase(), actual) != actual.length
                || !Arrays.equals(actual, bytes)) {
            throw new IOException("Loaded program does not match normalized snapshot");
        }
    }

    private AddressSet validateListing(byte[] bytes, XdspInstructionLayout layout,
            Map<Integer, Integer> flows, Path reportPath) throws Exception {
        PseudoDisassembler pseudo = new PseudoDisassembler(currentProgram);
        Address base = currentProgram.getImageBase();
        AddressSet starts = new AddressSet();
        Map<String, Integer> counts = new TreeMap<>();
        try (PrintWriter report = new PrintWriter(Files.newBufferedWriter(reportPath))) {
            report.println("site_word\tlength_words\tmnemonic\tflow_type\tflow_byte_addresses\ttext");
            int offset = 0;
            while (offset < bytes.length) {
                monitor.checkCancelled();
                Address address = base.add(offset);
                PseudoInstruction instruction = pseudo.disassemble(address);
                if (instruction == null) {
                    throw new IOException("Unable to decode native instruction at " + address);
                }
                int opcode = Byte.toUnsignedInt(bytes[offset]) | Byte.toUnsignedInt(bytes[offset + 1]) << 8;
                int words = XdspProgramImage.instructionWords(opcode);
                int length = 2 * words;
                if (instruction.getLength() != length || offset + length > bytes.length) {
                    throw new IOException("Native instruction length differs from inferred layout at " + address);
                }
                Integer expected = flows.get(offset / 2);
                Address[] nativeFlows = instruction.getFlows();
                if (expected != null && (layout.isOperand(expected)
                        || !Arrays.asList(nativeFlows).contains(base.add(2L * expected)))) {
                    throw new IOException("Native target differs from inferred layout at " + address);
                }
                if (expected == null && nativeFlows.length != 0) {
                    throw new IOException("Unexpected direct flow at " + address);
                }
                String mnemonic = instruction.getMnemonicString();
                String destinations = Arrays.stream(nativeFlows)
                        .map(target -> Long.toHexString(target.subtract(base))).collect(Collectors.joining(","));
                report.printf("%04x\t%d\t%s\t%s\t%s\t%s%n",
                        offset / 2, words, mnemonic, instruction.getFlowType(), destinations, instruction);
                starts.add(address);
                counts.merge(mnemonic, 1, Integer::sum);
                offset += length;
            }
            if (report.checkError()) {
                throw new IOException("Failed to write native XDSP listing report");
            }
        }
        println("Native decoded " + starts.getNumAddresses() + " instructions; " + counts);
        return starts;
    }

    private void applyListing(AddressSet starts, XdspProgramImage image) throws Exception {
        var disassembler = Disassembler.getDisassembler(currentProgram, false, false, true, monitor, null);
        disassembler.setRepeatPatternLimit(-1);
        disassembler.disassemble(starts, currentProgram.getMemory().getLoadedAndInitializedAddressSet(), false);
        if (currentProgram.getListing().getNumInstructions() != starts.getNumAddresses()) {
            throw new IOException("Native listing does not match verified instruction count");
        }
        Address base = currentProgram.getImageBase();
        for (var transfer : image.transfers()) {
            if (transfer.vector()) {
                createLabel(base.add(2L * transfer.siteWord()),
                        String.format("xdsp_vector_%02x", transfer.siteWord() / 2), false);
            }
        }
        for (var repeat : image.repeatBlocks()) {
            Address site = base.add(2L * repeat.siteWord());
            Address target = base.add(2L * repeat.endWord());
            createLabel(target, String.format("xdsp_repeat_end_word_%04x", repeat.endWord()), false);
            currentProgram.getReferenceManager().addMemoryReference(site, target, RefType.DATA,
                    SourceType.ANALYSIS, -1);
        }
        println("Saved " + starts.getNumAddresses() + " verified native instruction candidates");
    }
}
