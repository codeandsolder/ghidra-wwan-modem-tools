// Report decoded Hexagon absolute peripheral accesses without modifying the program.
// @category VNAOLTE
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.scalar.Scalar;
import java.io.IOException;
import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

public class ReportQualcommHexagonMmio extends GhidraScript {
    private record Range(long start, long end) {
        boolean contains(long value) { return start <= value && value < end; }
    }
    private record Hit(long target, String kind, int width) {}
    private record Evidence(Address pcodeAddress, Hit hit) {}

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (currentProgram == null || args.length < 2
                || !"Hexagon".equalsIgnoreCase(currentProgram.getLanguage().getProcessor().toString())
                || currentProgram.getLanguage().isBigEndian() || currentProgram.getDefaultPointerSize() != 4) {
            throw new IllegalArgumentException("Expected 32-bit LE Hexagon; usage: output.tsv hex-address|start:end ... (half-open ranges)");
        }
        List<Range> ranges = new ArrayList<>();
        for (int i = 1; i < args.length; i++) {
            String[] parts = args[i].split(":", -1);
            long start = parseHex(parts[0]);
            long end = parts.length == 1 ? start + 1 : parseHex(parts[1]);
            if (parts.length > 2 || start < 0 || end <= start || end > 0x100000000L) {
                throw new IllegalArgumentException("Invalid range: " + args[i]);
            }
            ranges.add(new Range(start, end));
        }
        AddressSpace space = currentProgram.getAddressFactory().getDefaultAddressSpace();
        var listing = currentProgram.getListing();
        var instructions = listing.getInstructions(currentProgram.getMemory().getExecuteSet(), true);
        long rows = 0;
        try (var writer = new PrintWriter(Files.newBufferedWriter(Path.of(args[0])))) {
            writer.println("operand_instruction\tpcode_instruction\ttarget\tkind\twidth\tfunction_entry\tassembly");
            while (instructions.hasNext()) {
                monitor.checkCancelled();
                Instruction instruction = instructions.next();
                if (instruction.getMnemonicString().equalsIgnoreCase("immext")) {
                    continue;
                }
                Set<Long> targets = new LinkedHashSet<>();
                for (int i = 0; i < instruction.getNumOperands(); i++) {
                    for (Object operand : instruction.getOpObjects(i)) {
                        long value;
                        if (operand instanceof Address a && a.getAddressSpace().equals(space)) {
                            value = a.getOffset();
                        } else if (operand instanceof Scalar s) {
                            value = s.getUnsignedValue();
                        } else {
                            continue;
                        }
                        if (ranges.stream().anyMatch(range -> range.contains(value))) {
                            targets.add(value);
                        }
                    }
                }
                if (targets.isEmpty()) {
                    continue;
                }
                Set<Evidence> evidence = new LinkedHashSet<>();
                Instruction cursor = instruction;
                // Predicated and parallel operations may be emitted at the packet tail.
                for (int word = 0; cursor != null && word < 4; word++) {
                    for (PcodeOp op : cursor.getPcode()) {
                        for (Hit hit : classify(op, targets, space)) {
                            evidence.add(new Evidence(cursor.getAddress(), hit));
                        }
                    }
                    byte[] bytes = cursor.getBytes();
                    if (bytes.length != 4 || ((bytes[1] >>> 6) & 3) == 0
                            || ((bytes[1] >>> 6) & 3) == 3) {
                        break;
                    }
                    cursor = listing.getInstructionAt(cursor.getAddress().add(4));
                }
                var function = currentProgram.getFunctionManager().getFunctionContaining(instruction.getAddress());
                for (Evidence item : evidence) {
                    Hit hit = item.hit();
                    writer.printf("%s\t%s\t%08x\t%s\t%d\t%s\t%s%n",
                        instruction.getAddress(), item.pcodeAddress(), hit.target(), hit.kind(), hit.width(),
                        function == null ? "" : function.getEntryPoint(), instruction);
                    rows++;
                }
            }
            if (writer.checkError()) {
                throw new IOException("Could not write MMIO report");
            }
        }
        println("HEXAGON_MMIO_EVIDENCE_ROWS=" + rows);
    }

    private static Set<Hit> classify(PcodeOp op, Set<Long> targets, AddressSpace space) {
        Set<Hit> hits = new LinkedHashSet<>();
        switch (op.getOpcode()) {
            case PcodeOp.BRANCH, PcodeOp.CBRANCH, PcodeOp.BRANCHIND, PcodeOp.CALL,
                 PcodeOp.CALLIND, PcodeOp.RETURN, PcodeOp.CALLOTHER -> { return hits; }
            default -> { }
        }
        for (Varnode input : op.getInputs()) {
            if (input.getAddress().getAddressSpace().equals(space) && targets.contains(input.getOffset())) {
                hits.add(new Hit(input.getOffset(), "read", input.getSize()));
            }
        }
        Varnode output = op.getOutput();
        if (output != null && output.getAddress().getAddressSpace().equals(space)
                && targets.contains(output.getOffset())) {
            hits.add(new Hit(output.getOffset(), "write", output.getSize()));
        }
        int opcode = op.getOpcode();
        if ((opcode == PcodeOp.LOAD || opcode == PcodeOp.STORE)
                && op.getInput(0).isConstant() && op.getInput(0).getOffset() == space.getSpaceID()
                && op.getInput(1).isConstant() && targets.contains(op.getInput(1).getOffset())) {
            int width = opcode == PcodeOp.LOAD ? output.getSize() : op.getInput(2).getSize();
            hits.add(new Hit(op.getInput(1).getOffset(), opcode == PcodeOp.LOAD ? "read" : "write", width));
        }
        if (opcode == PcodeOp.COPY || opcode == PcodeOp.INT_ADD || opcode == PcodeOp.INT_SUB) {
            for (Varnode input : op.getInputs()) {
                if (input.isConstant() && targets.contains(input.getOffset())) {
                    hits.add(new Hit(input.getOffset(), opcode == PcodeOp.COPY
                        ? "address-materialization" : "address-arithmetic-candidate", 0));
                }
            }
        }
        return hits;
    }

    private static long parseHex(String s) {
        return Long.parseUnsignedLong(s.replaceFirst("^(0x|0X)", ""), 16);
    }
}
