// Disassemble and report the experimentally identified Qualcomm GNSS sequencer fields.
// @category VNAOLTE
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.CommentType;
import java.io.IOException;
import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;

public class AnalyzeQualcommGnssSequencer extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 3 ||
                !"QCOM_GNSS_SEQ:LE:32:experimental".equals(currentProgram.getLanguageID().toString())) {
            throw new IllegalArgumentException("Expected QCOM_GNSS_SEQ; usage: output.tsv base-hex word-count");
        }
        Address base = toAddr(Long.parseUnsignedLong(args[1].replaceFirst("^0[xX]", ""), 16));
        int count = Integer.parseInt(args[2]);
        if (count < 1 || count > 65536 || (base.getOffset() & 3) != 0 ||
                !currentProgram.getMemory().getLoadedAndInitializedAddressSet()
                    .contains(base, base.add(4L * count - 1))) {
            throw new IOException("Invalid or unmapped program range");
        }
        int decoded = 0;
        int indexed = 0;
        try (var writer = new PrintWriter(Files.newBufferedWriter(Path.of(args[0])))) {
            writer.println("word_index\taddress\traw\tclass\tmnemonic\tselector\ttarget_index\ttarget_address\tstatus");
            for (int i = 0; i < count; i++) {
                monitor.checkCancelled();
                Address address = base.add(4L * i);
                int raw = currentProgram.getMemory().getInt(address);
                var instruction = getInstructionAt(address);
                if (instruction == null) {
                    // Unknown instruction semantics intentionally do not create an inferred CFG.
                    var one = new ghidra.program.model.address.AddressSet(address, address.add(3));
                    new ghidra.app.cmd.disassemble.DisassembleCommand(address, one, false)
                        .applyTo(currentProgram, monitor);
                    instruction = getInstructionAt(address);
                }
                String mnemonic = instruction == null ? "" : instruction.getMnemonicString();
                if (instruction != null && instruction.getLength() == 4) {
                    decoded++;
                }
                int op = raw >>> 29;
                String selector = "";
                String targetIndex = "";
                String targetAddress = "";
                String status = "unknown_semantics";
                if (raw == 0) {
                    status = "zero_word";
                } else if (raw == 0xa0000000) {
                    status = "unresolved_flow_zero";
                } else if (op == 5 && (raw & 0x1fff0000) == 0) {
                    int target = raw >>> 7 & 0x1ff;
                    int sel = raw & 0x7f;
                    if (instruction == null || !"FLOW_INDEX".equals(mnemonic) ||
                            instruction.getScalar(0) == null || instruction.getScalar(1) == null ||
                            instruction.getScalar(0).getUnsignedValue() != target ||
                            instruction.getScalar(1).getUnsignedValue() != sel) {
                        throw new IOException("Native sequencer operand mismatch at " + address);
                    }
                    selector = "%02x".formatted(sel);
                    targetIndex = Integer.toString(target);
                    if (target < count && sel != 0) {
                        Address destination = base.add(4L * target);
                        targetAddress = destination.toString();
                        status = "relocation_supported_target";
                        indexed++;
                        String note = "Absolute word index " + target + " (" + destination +
                            "), selector 0x" + selector + "; control-flow semantics unresolved.";
                        String previous = currentProgram.getListing().getComment(CommentType.EOL, address);
                        if (previous == null || !previous.contains(note)) {
                            currentProgram.getListing().setComment(address, CommentType.EOL,
                                previous == null || previous.isEmpty() ? note : previous + "\n" + note);
                        }
                    } else {
                        status = sel == 0 ? "unresolved_selector_zero" : "target_outside_range";
                    }
                }
                writer.printf("%d\t%s\t%08x\t%d\t%s\t%s\t%s\t%s\t%s%n",
                    i, address, raw, op, mnemonic, selector, targetIndex, targetAddress, status);
            }
            if (writer.checkError()) {
                throw new IOException("Could not write sequencer report");
            }
        }
        println("QCOM_GNSS_SEQ words=" + count + " decoded=" + decoded + " indexed=" + indexed);
    }
}
