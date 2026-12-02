// Recover decoded Hexagon non-call flow ownership without merging existing functions.
// @category VNAOLTE

import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CancellationException;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.SourceType;
import vnaolte.ghidra.qcom.FunctionOwnership;

public class RecoverQualcommHexagonFlows extends GhidraScript {
    private record Node(Address address, int length) {}

    private record Ownership(int[] fixed, int[] inferred) {}

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (currentProgram == null || args.length < 1 || args.length > 2
                || args.length == 2 && !"--apply".equals(args[1])) {
            throw new IllegalArgumentException(
                "Usage: RecoverQualcommHexagonFlows.java output.tsv [--apply]");
        }
        if (!"Hexagon".equalsIgnoreCase(currentProgram.getLanguage().getProcessor().toString())) {
            throw new IllegalArgumentException("Expected Hexagon program");
        }
        boolean apply = args.length == 2;
        var executable = currentProgram.getMemory().getExecuteSet().intersect(
            currentProgram.getMemory().getLoadedAndInitializedAddressSet());
        if (apply) {
            recoverFlowTargets(executable);
            seedCallEntries(executable);
        }

        var listing = currentProgram.getListing();
        var functions = currentProgram.getFunctionManager();
        List<Node> nodes = new ArrayList<>();
        Map<Address, Integer> index = new HashMap<>();
        var instructions = listing.getInstructions(executable, true);
        while (instructions.hasNext()) {
            monitor.checkCancelled();
            Instruction instruction = instructions.next();
            index.put(instruction.getAddress(), nodes.size());
            nodes.add(new Node(instruction.getAddress(), instruction.getLength()));
        }

        int[] fixed = new int[nodes.size()];
        List<Function> owners = new ArrayList<>();
        owners.add(null); // zero means no fixed owner
        for (Function function : functions.getFunctions(true)) {
            monitor.checkCancelled();
            int owner = owners.size();
            owners.add(function);
            var body = listing.getInstructions(function.getBody(), true);
            while (body.hasNext()) {
                Integer node = index.get(body.next().getAddress());
                if (node != null) {
                    fixed[node] = owner;
                }
            }
        }

        int[][] edges = new int[nodes.size()][];
        for (int i = 0; i < nodes.size(); i++) {
            monitor.checkCancelled();
            Instruction instruction = listing.getInstructionAt(nodes.get(i).address());
            edges[i] = successors(instruction, index);
        }
        int[] inferred = FunctionOwnership.propagate(fixed, edges, () -> {
            if (monitor.isCancelled()) {
                throw new CancellationException("Hexagon flow ownership cancelled");
            }
        });
        writeAndApply(Path.of(args[0]), apply, nodes, owners, new Ownership(fixed, inferred));
    }

    private void recoverFlowTargets(AddressSetView executable) throws Exception {
        var listing = currentProgram.getListing();
        var undefined = listing.getUndefinedRanges(executable, false, monitor);
        AddressSet starts = new AddressSet();
        var instructions = listing.getInstructions(executable, true);
        while (instructions.hasNext()) {
            monitor.checkCancelled();
            Instruction instruction = instructions.next();
            Address fall = instruction.getFallThrough();
            if (fall != null && undefined.contains(fall)) {
                starts.add(fall);
            }
            for (Address target : instruction.getFlows()) {
                if (undefined.contains(target)) {
                    starts.add(target);
                }
            }
        }
        if (!starts.isEmpty()) {
            var command = new DisassembleCommand(starts, executable, true);
            command.enableCodeAnalysis(false);
            command.applyTo(currentProgram, monitor);
            println("HEXAGON_FLOW_SEEDS=" + starts.getNumAddresses()
                + " DECODED_BYTES=" + command.getDisassembledAddressSet().getNumAddresses());
        }
    }

    private void seedCallEntries(AddressSetView executable) throws Exception {
        var listing = currentProgram.getListing();
        var functions = currentProgram.getFunctionManager();
        AddressSet entries = new AddressSet();
        var instructions = listing.getInstructions(executable, true);
        while (instructions.hasNext()) {
            monitor.checkCancelled();
            Instruction instruction = instructions.next();
            if (!instruction.getFlowType().isCall() || instruction.getFlowType().isComputed()) {
                continue;
            }
            for (Address target : instruction.getFlows()) {
                if (executable.contains(target)) {
                    entries.add(target);
                }
            }
        }
        long created = 0;
        for (Address target : entries.getAddresses(true)) {
            monitor.checkCancelled();
            Instruction instruction = listing.getInstructionAt(target);
            if (instruction == null || functions.getFunctionContaining(target) != null) {
                continue;
            }
            var body = new AddressSet(target, instruction.getMaxAddress());
            if (!functions.getFunctionsOverlapping(body).hasNext()) {
                functions.createFunction(null, target, body, SourceType.ANALYSIS);
                created++;
            }
        }
        println("HEXAGON_DIRECT_CALL_TARGETS=" + entries.getNumAddresses()
            + " NEW_FUNCTION_ENTRIES=" + created);
    }

    private static int[] successors(Instruction instruction, Map<Address, Integer> index) {
        Integer fall = index.get(instruction.getFallThrough());
        // Calls are interprocedural. Only follow their fallthrough, not their target.
        Address[] flows = instruction.getFlowType().isJump() && !instruction.getFlowType().isCall()
            ? instruction.getFlows() : new Address[0];
        int[] result = new int[flows.length + (fall == null ? 0 : 1)];
        int size = 0;
        if (fall != null) {
            result[size] = fall;
            size++;
        }
        for (Address target : flows) {
            Integer node = index.get(target);
            if (node != null) {
                result[size] = node;
                size++;
            }
        }
        return java.util.Arrays.copyOf(result, size);
    }

    private void writeAndApply(Path path, boolean apply, List<Node> nodes,
            List<Function> owners, Ownership ownership) throws Exception {
        Map<Integer, AddressSet> additions = new HashMap<>();
        long unique = 0;
        long ambiguous = 0;
        long unreached = 0;
        try (var output = new PrintWriter(Files.newBufferedWriter(path, StandardCharsets.UTF_8))) {
            output.println("instruction\tlength\towner_candidate\tstatus");
            for (int i = 0; i < nodes.size(); i++) {
                monitor.checkCancelled();
                if (ownership.fixed()[i] != FunctionOwnership.UNREACHED) {
                    continue;
                }
                Node node = nodes.get(i);
                int owner = ownership.inferred()[i];
                if (owner > 0) {
                    Function function = owners.get(owner);
                    output.printf("%s\t%d\t%s\tunique%n", node.address(), node.length(),
                        function.getEntryPoint());
                    unique++;
                    if (apply && !function.isThunk()) {
                        additions.computeIfAbsent(owner, ignored -> new AddressSet()).addRange(
                            node.address(), node.address().add(node.length() - 1L));
                    }
                } else {
                    output.printf("%s\t%d\t\t%s%n", node.address(), node.length(),
                        owner == FunctionOwnership.AMBIGUOUS ? "ambiguous" : "unreached");
                    if (owner == FunctionOwnership.AMBIGUOUS) {
                        ambiguous++;
                    } else {
                        unreached++;
                    }
                }
            }
            if (output.checkError()) {
                throw new java.io.IOException("Could not write Hexagon ownership report");
            }
        }
        long expanded = 0;
        long bytes = 0;
        var functions = currentProgram.getFunctionManager();
        for (var entry : additions.entrySet()) {
            monitor.checkCancelled();
            Function function = owners.get(entry.getKey());
            AddressSet extra = entry.getValue();
            if (functions.getFunctionsOverlapping(extra).hasNext()) {
                continue;
            }
            function.setBody(function.getBody().union(extra));
            expanded++;
            bytes += extra.getNumAddresses();
        }
        println("HEXAGON_UNIQUE_ORPHAN_INSTRUCTIONS=" + unique + " AMBIGUOUS=" + ambiguous
            + " UNREACHED=" + unreached + " EXPANDED_FUNCTIONS=" + expanded
            + " ADDED_BODY_BYTES=" + bytes);
    }
}
