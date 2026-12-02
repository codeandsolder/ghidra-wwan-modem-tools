// Recover decompiler-proven Hexagon switch edges without rewriting function bodies.
// @category VNAOLTE

import java.io.IOException;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.plugin.core.analysis.SwitchAnalysisDecompileConfigurer;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.JumpTable;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;

public class RecoverQualcommHexagonSwitches extends GhidraScript {
    // Ghidra's JumpTable default guard sentinel (not an indirect destination).
    private static final int DEFAULT_CASE = 0xbad1abe1;
    private static final int TIMEOUT_SECONDS = 10;

    private record Edge(Address function, Address branch, Address destination, int label,
        String loadTables) {}
    private record Candidate(Function function, Set<Address> branches) {}

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (currentProgram == null || args.length < 1) {
            throw new IllegalArgumentException(
                "Usage: RecoverQualcommHexagonSwitches.java output.tsv [--apply] [--function hex_address]");
        }
        boolean apply = false;
        Address selected = null;
        int i = 1;
        while (i < args.length) {
            if ("--apply".equals(args[i]) && !apply) {
                apply = true;
            } else if ("--function".equals(args[i]) && selected == null && i + 1 < args.length) {
                selected = currentProgram.getAddressFactory().getAddress(args[i + 1]);
                if (selected == null) {
                    throw new IllegalArgumentException("Invalid function address");
                }
                i++;
            } else {
                throw new IllegalArgumentException("Unexpected option: " + args[i]);
            }
            i++;
        }
        if (!"Hexagon".equalsIgnoreCase(currentProgram.getLanguage().getProcessor().toString())
                || currentProgram.getLanguage().isBigEndian()) {
            throw new IllegalArgumentException("Expected little-endian Hexagon program");
        }
        var executable = currentProgram.getMemory().getExecuteSet().intersect(
            currentProgram.getMemory().getLoadedAndInitializedAddressSet());
        var candidates = collectCandidates(executable, selected);
        List<Edge> edges = new ArrayList<>();
        long failed = 0;
        long processed = 0;
        var decompiler = new DecompInterface();
        try {
            new SwitchAnalysisDecompileConfigurer(currentProgram).configure(decompiler);
            if (!decompiler.openProgram(currentProgram)) {
                throw new IOException("Cannot initialize decompiler");
            }
            for (Candidate candidate : candidates.values()) {
                monitor.checkCancelled();
                processed++;
                if (processed % 100 == 0) {
                    println("HEXAGON_SWITCH_PROGRESS=" + processed + "/" + candidates.size()
                        + " CASE_ROWS=" + edges.size());
                }
                var result = decompiler.decompileFunction(candidate.function(), TIMEOUT_SECONDS, monitor);
                if (!result.decompileCompleted() || result.getHighFunction() == null) {
                    failed++;
                    continue;
                }
                for (JumpTable table : result.getHighFunction().getJumpTables()) {
                    if (!table.isEmpty() && candidate.branches().contains(table.getSwitchAddress())) {
                        recoverTable(candidate.function(), table, executable, edges);
                    }
                }
            }
        } finally {
            decompiler.dispose();
        }
        writeAndApply(Path.of(args[0]), edges, apply);
        println("HEXAGON_SWITCH_FUNCTIONS=" + candidates.size() + " DECOMPILE_FAILED=" + failed);
    }

    private Map<Address, Candidate> collectCandidates(AddressSetView executable, Address selected) throws Exception {
        Map<Address, Candidate> candidates = new LinkedHashMap<>();
        long orphan = 0;
        AddressSetView scope = executable;
        if (selected != null) {
            Function function = currentProgram.getFunctionManager().getFunctionAt(selected);
            if (function == null) {
                throw new IllegalArgumentException("No function at " + selected);
            }
            scope = executable.intersect(function.getBody());
        }
        var instructions = currentProgram.getListing().getInstructions(scope, true);
        while (instructions.hasNext()) {
            monitor.checkCancelled();
            Instruction instruction = instructions.next();
            var flow = instruction.getFlowType();
            if (!flow.isJump() || !flow.isComputed() || instruction.getFlows().length != 0) {
                continue;
            }
            Function function = currentProgram.getFunctionManager().getFunctionContaining(
                instruction.getAddress());
            if (function == null) {
                orphan++;
                continue;
            }
            if (!function.isThunk()) {
                candidates.computeIfAbsent(function.getEntryPoint(),
                    ignored -> new Candidate(function, new HashSet<>())).branches()
                    .add(instruction.getAddress());
            }
        }
        println("HEXAGON_ORPHAN_COMPUTED_JUMPS=" + orphan + " SWITCH_CANDIDATE_FUNCTIONS="
            + candidates.size());
        return candidates;
    }

    private void recoverTable(Function function, JumpTable table, AddressSetView executable,
            List<Edge> edges) throws Exception {
        Address[] cases = table.getCases();
        Integer[] labels = table.getLabelValues();
        List<Edge> accepted = new ArrayList<>();
        String loads = java.util.Arrays.stream(table.getLoadTables())
            .map(load -> load.getAddress() + ":" + load.getSize() + ":" + load.getNum())
            .collect(java.util.stream.Collectors.joining(";"));
        if (labels.length < cases.length - 1 || labels.length > cases.length) {
            return;
        }
        for (int i = 0; i < cases.length && i < labels.length; i++) {
            if (labels[i] == DEFAULT_CASE) {
                continue;
            }
            if (!validPacket(cases[i], executable)) {
                // Reject the whole table rather than silently drop invalid cases.
                return;
            }
            accepted.add(new Edge(function.getEntryPoint(), table.getSwitchAddress(),
                cases[i], labels[i], loads));
        }
        if (accepted.size() >= 2) {
            edges.addAll(accepted);
        }
    }

    private boolean validPacket(Address address, AddressSetView executable) throws Exception {
        if (!executable.contains(address) || address.getOffset() % 4 != 0) {
            return false;
        }
        var listing = currentProgram.getListing();
        var containing = listing.getInstructionContaining(address);
        if (containing != null && !containing.getAddress().equals(address)
                || listing.getDefinedDataContaining(address) != null) {
            return false;
        }
        MemoryBlock block = currentProgram.getMemory().getBlock(address);
        if (block == null || address.subtract(block.getStart()) < 4) {
            return block != null && address.equals(block.getStart());
        }
        // Hexagon packet parse field: 00 duplex terminates, 11 terminates.
        int parse = currentProgram.getMemory().getInt(address.subtract(4)) >>> 14 & 3;
        return parse == 0 || parse == 3;
    }

    private void writeAndApply(Path outputPath, List<Edge> edges, boolean apply) throws Exception {
        long created = 0;
        Set<Address> branches = new HashSet<>();
        try (var output = new PrintWriter(Files.newBufferedWriter(outputPath, StandardCharsets.UTF_8))) {
            output.println("function\tbranch\tdestination\tcase_value\tstatus\tload_tables");
            for (Edge edge : edges) {
                monitor.checkCancelled();
                branches.add(edge.branch());
                Instruction instruction = currentProgram.getListing().getInstructionAt(edge.branch());
                boolean existing = false;
                for (Address flow : instruction.getFlows()) {
                    existing |= flow.equals(edge.destination());
                }
                String status = existing ? "existing" : "candidate";
                if (apply && !existing) {
                    instruction.addMnemonicReference(edge.destination(), RefType.COMPUTED_JUMP,
                        SourceType.ANALYSIS);
                    created++;
                    status = "created";
                }
                output.printf("%s\t%s\t%s\t%d\t%s\t%s%n", edge.function(), edge.branch(),
                    edge.destination(), edge.label(), status, edge.loadTables());
            }
            if (output.checkError()) {
                throw new IOException("Cannot write switch recovery report");
            }
        }
        println("HEXAGON_RECOVERED_SWITCHES=" + branches.size() + " CASE_ROWS=" + edges.size()
            + " NEW_SWITCH_EDGES=" + created);
    }
}
