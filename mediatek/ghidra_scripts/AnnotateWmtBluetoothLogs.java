// Identify WMT Bluetooth PICUS log wrappers by their embedded diagnostic IDs.
//@category MediaTek

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.SourceType;

public class AnnotateWmtBluetoothLogs extends GhidraScript {
    private static final int MAX_BACKTRACK = 16;
    private static final int MIN_DISTINCT_IDS = 12;
    private record LogCall(Address address, int id) {}

    @Override protected void run() throws Exception {
        String dictionary = currentProgram.getOptions("MediaTek WMT Bluetooth")
            .getString("PICUS dictionary", "");
        if (dictionary.isEmpty()) {
            throw new IllegalArgumentException("Import the WMT Bluetooth image with its PICUS dictionary first");
        }
        Map<Integer, List<String>> names = new HashMap<>();
        for (String line : dictionary.lines().toList()) {
            String[] fields = line.split("\t", 5);
            if (fields.length != 5) {
                throw new IllegalArgumentException("Malformed PICUS dictionary property");
            }
            names.computeIfAbsent(Integer.parseInt(fields[0]), ignored -> new ArrayList<>())
                .add(String.join(" / ", fields[1], fields[2], fields[3], fields[4]));
        }
        var instructions = currentProgram.getListing().getInstructions(true);
        Map<Address, List<LogCall>> targets = new HashMap<>();
        while (instructions.hasNext()) {
            monitor.checkCancelled();
            var instruction = instructions.next();
            if (!instruction.getFlowType().isCall() || instruction.getFlows().length != 1) {
                continue;
            }
            Integer id = immediateThirdArgument(instruction);
            if (id != null) {
                targets.computeIfAbsent(instruction.getFlows()[0], ignored -> new ArrayList<>())
                    .add(new LogCall(instruction.getAddress(), id));
            }
        }
        int annotations = 0;
        int wrappers = 0;
        for (var entry : targets.entrySet()) {
            monitor.checkCancelled();
            var matching = entry.getValue().stream().filter(c -> names.containsKey(c.id())).toList();
            Set<Integer> distinct = new HashSet<>();
            for (var call : matching) {
                if (call.id() > 0xff) {
                    distinct.add(call.id());
                }
            }
            if (distinct.size() < MIN_DISTINCT_IDS
                    || matching.size() * 10L < entry.getValue().size() * 9L) {
                continue;
            }
            wrappers++;
            var address = entry.getKey();
            var function = getFunctionAt(address);
            if (function != null && function.getSymbol().getSource() == SourceType.DEFAULT) {
                function.setName("picus_log_" + Long.toHexString(address.getOffset()), SourceType.ANALYSIS);
            }
            for (var call : matching) {
                String comment = "PICUS 0x" + Integer.toHexString(call.id()) + ": "
                    + String.join("; ", names.get(call.id()));
                var listing = currentProgram.getListing();
                String previous = listing.getComment(CommentType.EOL, call.address());
                if (previous == null || !previous.contains(comment)) {
                    listing.setComment(call.address(), CommentType.EOL,
                        previous == null ? comment : previous + "\n" + comment);
                }
                annotations++;
            }
            println("PICUS wrapper " + address + ": " + matching.size() + " calls, "
                + distinct.size() + " distinct non-system IDs");
        }
        println("PICUS_LOG_ANNOTATIONS " + annotations + " wrappers=" + wrappers);
    }

    private Integer immediateThirdArgument(Instruction call) {
        var function = getFunctionContaining(call.getAddress());
        if (function == null) {
            return null;
        }
        var current = call;
        for (int i = 0; i < MAX_BACKTRACK; i++) {
            var previous = current.getPrevious();
            if (previous == null || !function.getBody().contains(previous.getAddress())
                    || !previous.getMaxAddress().add(1).equals(current.getAddress())
                    || previous.getFlowType().isJump() || previous.getFlowType().isCall()
                    || previous.getFlowType().isTerminal()) {
                return null;
            }
            // Do not assume a definition reaches a block with additional incoming control flow.
            for (var ref : getReferencesTo(current.getAddress())) {
                if (ref.getReferenceType().isFlow()
                        && !ref.getFromAddress().equals(previous.getAddress())) {
                    return null;
                }
            }
            var destination = previous.getRegister(0);
            if (destination != null && "a2".equals(destination.getName())) {
                String mnemonic = previous.getMnemonicString();
                if (("movi".equalsIgnoreCase(mnemonic) || "movi55".equalsIgnoreCase(mnemonic))
                        && previous.getScalar(1) != null) {
                    return (int) previous.getScalar(1).getUnsignedValue();
                }
                return null;
            }
            for (Object result : previous.getResultObjects()) {
                if (result instanceof Register reg && "a2".equals(reg.getName())) {
                    return null;
                }
            }
            current = previous;
        }
        return null;
    }
}
