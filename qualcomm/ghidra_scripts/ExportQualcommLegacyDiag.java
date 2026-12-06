// Export embedded Qualcomm legacy DIAG descriptors and literal-load candidates.
// @category Firmware.Qualcomm

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;
import java.io.IOException;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import vnaolte.ghidra.qcom.LegacyDiagnosticDescriptors;

public class ExportQualcommLegacyDiag extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (currentProgram == null || args.length < 1 || args.length > 2
                || args.length == 2 && !"--annotate".equals(args[1])) {
            throw new IllegalArgumentException(
                "Usage: ExportQualcommLegacyDiag.java output.tsv [--annotate]");
        }
        if (currentProgram.getLanguage().isBigEndian()
                || currentProgram.getAddressFactory().getDefaultAddressSpace().getSize() != 32
                || !"ARM".equalsIgnoreCase(currentProgram.getLanguage().getProcessor().toString())) {
            throw new IllegalArgumentException("Expected 32-bit little-endian ARM program");
        }
        boolean annotate = args.length == 2;
        List<LegacyDiagnosticDescriptors.Region> regions = new ArrayList<>();
        for (MemoryBlock block : currentProgram.getMemory().getBlocks()) {
            monitor.checkCancelled();
            if (!block.isLoaded() || !block.isInitialized() || block.isOverlay()
                    || !block.getStart().getAddressSpace().equals(
                        currentProgram.getAddressFactory().getDefaultAddressSpace())) {
                continue;
            }
            // RWX scatter-loaded firmware commonly has strings and code in the same segment.
            for (var source : block.getSourceInfos()) {
                if (source.getFileBytes().isEmpty()) {
                    continue;
                }
                Address start = source.getMinAddress();
                byte[] bytes = new byte[Math.toIntExact(source.getLength())];
                if (currentProgram.getMemory().getBytes(start, bytes) != bytes.length) {
                    throw new IOException("Incomplete read at " + start);
                }
                regions.add(new LegacyDiagnosticDescriptors.Region(
                    start.getOffset(), bytes, block.isExecute()));
            }
        }
        var result = LegacyDiagnosticDescriptors.scan(regions, monitor::isCancelled);
        Map<Long, List<LegacyDiagnosticDescriptors.LiteralCandidate>> literalRefs = new HashMap<>();
        for (var literal : result.literals()) {
            literalRefs.computeIfAbsent(literal.descriptor(), ignored -> new ArrayList<>()).add(literal);
        }
        int adjacent = 0;
        int annotated = 0;
        int decoded = 0;
        int existing = 0;
        try (PrintWriter output = new PrintWriter(Files.newBufferedWriter(
                Path.of(args[0]), StandardCharsets.UTF_8))) {
            output.println("descriptor\tsource_word\tmetadata\tline\tformat_pointer\tsource_pointer"
                + "\tsource\tformat\tadjacent_record\tliteral\treference\treference_kind"
                + "\tfunction_entry\tfunction_name");
            for (var descriptor : result.descriptors()) {
                monitor.checkCancelled();
                Address address = toAddr(descriptor.address());
                var literals = literalRefs.getOrDefault(descriptor.address(), List.of());
                Set<Address> refs = new TreeSet<>();
                for (Reference reference : getReferencesTo(address)) {
                    Address from = reference.getFromAddress();
                    if (getInstructionAt(from) != null) {
                        refs.add(from);
                    }
                }
                boolean confirmed = !refs.isEmpty();
                if (descriptor.adjacentRecord()) {
                    adjacent++;
                }
                for (Address from : refs) {
                    row(output, descriptor, null, from, "ghidra-reference");
                    existing++;
                }
                for (var literal : literals) {
                    Address from = toAddr(literal.instruction());
                    Address pool = toAddr(literal.literal());
                    boolean corroborated = decodedLiteral(from, pool, literal.encoding());
                    if (corroborated) {
                        decoded++;
                        confirmed = true;
                    }
                    row(output, descriptor, pool, from,
                        (corroborated ? "decoded-" : "candidate-") + literal.encoding());
                }
                if (refs.isEmpty() && literals.isEmpty()) {
                    row(output, descriptor, null, null, "");
                }
                if (annotate && (descriptor.adjacentRecord() || confirmed)
                        && currentProgram.getListing().getInstructionContaining(address) == null) {
                    String evidence = "Qualcomm DIAG " + descriptor.source() + ":" + descriptor.line()
                        + " " + escape(descriptor.format());
                    String previous = currentProgram.getListing().getComment(CommentType.EOL, address);
                    if (previous == null || !previous.contains(evidence)) {
                        currentProgram.getListing().setComment(address, CommentType.EOL,
                            previous == null ? evidence : previous + "\n" + evidence);
                        annotated++;
                    }
                }
            }
            if (output.checkError()) {
                throw new IOException("Could not write DIAG report");
            }
        }
        println("LEGACY_DIAG descriptors=" + result.descriptors().size()
            + " adjacent=" + adjacent + " literal_candidates=" + result.literals().size()
            + " decoded_literals=" + decoded + " direct_refs=" + existing
            + " annotated=" + annotated);
    }

    private boolean decodedLiteral(Address from, Address pool, String encoding) {
        Instruction instruction = getInstructionAt(from);
        if (instruction == null) {
            return false;
        }
        var mode = currentProgram.getProgramContext().getValue(
            currentProgram.getRegister("TMode"), from, false);
        boolean thumbMode = mode != null && mode.signum() != 0;
        if (mode == null || thumbMode != encoding.startsWith("thumb")
                || instruction.getLength() != ("thumb16-ldr".equals(encoding) ? 2 : 4)) {
            return false;
        }
        return java.util.Arrays.stream(getReferencesFrom(from))
            .anyMatch(ref -> ref.getToAddress().equals(pool));
    }

    private void row(PrintWriter output, LegacyDiagnosticDescriptors.Descriptor descriptor,
            Address pool, Address reference, String kind) {
        Function function = reference == null ? null : getFunctionContaining(reference);
        output.printf("%08x\t%08x\t%08x\t%d\t%08x\t%08x\t%s\t%s\t%b\t%s\t%s\t%s\t%s\t%s%n",
            descriptor.address(), descriptor.sourceWord(), descriptor.metadata(), descriptor.line(),
            descriptor.formatPointer(), descriptor.sourcePointer(), escape(descriptor.source()),
            escape(descriptor.format()), descriptor.adjacentRecord(),
            pool == null ? "" : pool.toString(), reference == null ? "" : reference.toString(),
            kind, function == null ? "" : function.getEntryPoint().toString(),
            function == null ? "" : escape(function.getName()));
    }

    private static String escape(String text) {
        return text.replace("\\", "\\\\").replace("\t", "\\t")
            .replace("\r", "\\r").replace("\n", "\\n");
    }
}
