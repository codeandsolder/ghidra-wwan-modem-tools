// Import source and line evidence from a Qualcomm WLAN descriptor table.
// @category VNAOLTE

import java.io.IOException;
import java.io.InputStreamReader;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.DigestInputStream;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import vnaolte.ghidra.qcom.WlanDebugDictionary;
import vnaolte.ghidra.qcom.WlanDescriptorTable;

public class ImportQualcommWlanDebug extends GhidraScript {
    private long codeReferences;
    private long immediateCandidates;

    private record ReferenceEvidence(Address from, String kind) {}

    private record TableEvidence(String kind, String version, String digest) {}

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (currentProgram == null || args.length < 2 || args.length > 3
                || args.length == 3 && !"--report-only".equals(args[2])) {
            throw new IllegalArgumentException(
                "Usage: ImportQualcommWlanDebug.java Data.msc|--embedded output.tsv [--report-only]");
        }
        if (currentProgram.getLanguage().isBigEndian()
                || currentProgram.getAddressFactory().getDefaultAddressSpace().getSize() != 32) {
            throw new IllegalArgumentException("Expected 32-bit little-endian WLAN program");
        }
        boolean annotate = args.length == 2;
        ProgramMemory memory = new ProgramMemory();
        List<WlanDescriptorTable.Table> tables;
        TableEvidence evidence;
        if ("--embedded".equals(args[0])) {
            tables = WlanDescriptorTable.locateEmbedded(memory, memory.fileBackedReadOnlyRanges());
            evidence = new TableEvidence("structural-file-backed", "", "");
        } else {
            MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
            WlanDebugDictionary dictionary;
            try (var input = new DigestInputStream(Files.newInputStream(Path.of(args[0])), sha256);
                    var reader = new InputStreamReader(input, StandardCharsets.UTF_8.newDecoder())) {
                dictionary = WlanDebugDictionary.read(reader);
            }
            String digest = HexFormat.of().formatHex(sha256.digest());
            tables = WlanDescriptorTable.locate(dictionary, memory);
            evidence = new TableEvidence("dictionary-validated",
                Long.toString(dictionary.version()), digest);
        }
        if (tables.isEmpty()) {
            throw new IOException("No complete WLAN descriptor table matches the selected evidence");
        }
        Map<Long, Set<Address>> immediateMatches = findImmediateCandidates(tables);
        long descriptors = 0;
        try (PrintWriter output = new PrintWriter(Files.newBufferedWriter(
                Path.of(args[1]), StandardCharsets.UTF_8))) {
            output.println("table\tdescriptor\tdictionary_version\tdictionary_sha256\tordinal\t"
                + "source\tline\tformat_pointer\tsource_pointer\targument_count\t"
                + "argument_types\tformat\treference\tfunction_entry\tfunction_name\treference_kind\ttable_evidence");
            for (WlanDescriptorTable.Table table : tables) {
                for (WlanDescriptorTable.Descriptor descriptor : table.descriptors()) {
                    monitor.checkCancelled();
                    record(table.base(), descriptor, evidence, annotate, output,
                        immediateMatches.getOrDefault(descriptor.address(), Set.of()));
                    descriptors++;
                }
            }
            if (output.checkError()) {
                throw new IOException("Could not write WLAN debug report");
            }
        }
        println("WLAN_TABLE_EVIDENCE=" + evidence.kind() + " WLAN_DEBUG_VERSION=" + evidence.version()
            + " DICTIONARY_SHA256=" + evidence.digest()
            + " TABLES=" + tables.size() + " DESCRIPTORS=" + descriptors
            + " CODE_XREFS=" + codeReferences + " IMMEDIATE_CANDIDATES=" + immediateCandidates);
    }

    /**
     * Recover exact immediate materializations that Ghidra did not turn into
     * reference objects. Require an actual decoded operand and a matching
     * constant input to a COPY p-code operation, not a raw byte match or an
     * instruction extender prefix. This is candidate evidence, not proof of
     * a diagnostic call or pointer use.
     */
    private Map<Long, Set<Address>> findImmediateCandidates(
            List<WlanDescriptorTable.Table> tables) throws Exception {
        Set<Long> targets = new HashSet<>();
        for (WlanDescriptorTable.Table table : tables) {
            for (WlanDescriptorTable.Descriptor descriptor : table.descriptors()) {
                targets.add(descriptor.address());
            }
        }
        Map<Long, Set<Address>> matches = new HashMap<>();
        var executable = currentProgram.getMemory().getExecuteSet().intersect(
            currentProgram.getMemory().getLoadedAndInitializedAddressSet());
        var instructions = currentProgram.getListing().getInstructions(executable, true);
        while (instructions.hasNext()) {
            monitor.checkCancelled();
            Instruction instruction = instructions.next();
            if (!instruction.getAddress().getAddressSpace().equals(
                    currentProgram.getAddressFactory().getDefaultAddressSpace())) {
                continue;
            }
            Set<Long> candidates = null;
            for (int operand = 0; operand < instruction.getNumOperands(); operand++) {
                for (Object object : instruction.getOpObjects(operand)) {
                    if (object instanceof Scalar scalar && scalar.bitLength() == 32
                            && targets.contains(scalar.getUnsignedValue())) {
                        if (candidates == null) {
                            candidates = new HashSet<>();
                        }
                        candidates.add(scalar.getUnsignedValue());
                    }
                }
            }
            if (candidates == null) {
                continue;
            }
            for (PcodeOp op : instruction.getPcode()) {
                if (op.getOpcode() != PcodeOp.COPY || op.getNumInputs() != 1
                        || !op.getInput(0).isConstant() || op.getInput(0).getSize() != 4) {
                    continue;
                }
                long value = op.getInput(0).getOffset() & 0xffffffffL;
                if (candidates.contains(value)) {
                    matches.computeIfAbsent(value, ignored -> new HashSet<>())
                        .add(instruction.getAddress());
                }
            }
        }
        return matches;
    }

    private final class ProgramMemory implements WlanDescriptorTable.Memory {
        @Override
        public List<WlanDescriptorTable.Range> ranges() {
            List<WlanDescriptorTable.Range> ranges = new ArrayList<>();
            for (MemoryBlock block : currentProgram.getMemory().getBlocks()) {
                if (block.isLoaded() && block.isInitialized() && !block.isOverlay()
                        && block.getStart().getAddressSpace().equals(
                            currentProgram.getAddressFactory().getDefaultAddressSpace())) {
                    ranges.add(new WlanDescriptorTable.Range(block.getStart().getOffset(),
                        block.getSize()));
                }
            }
            return List.copyOf(ranges);
        }

        List<WlanDescriptorTable.Range> fileBackedReadOnlyRanges() {
            List<WlanDescriptorTable.Range> ranges = new ArrayList<>();
            for (MemoryBlock block : currentProgram.getMemory().getBlocks()) {
                if (block.isLoaded() && block.isInitialized() && !block.isOverlay()
                        && block.isRead() && !block.isWrite() && !block.isExecute()
                        && block.getStart().getAddressSpace().equals(
                            currentProgram.getAddressFactory().getDefaultAddressSpace())) {
                    for (var source : block.getSourceInfos()) {
                        if (source.getFileBytes().isPresent()) {
                            ranges.add(new WlanDescriptorTable.Range(
                                source.getMinAddress().getOffset(), source.getLength()));
                        }
                    }
                }
            }
            return List.copyOf(ranges);
        }

        @Override
        public void read(long address, byte[] bytes, int length) throws IOException {
            if (monitor.isCancelled()) {
                throw new IOException("WLAN descriptor scan cancelled");
            }
            try {
                int count = currentProgram.getMemory().getBytes(toAddr(address), bytes, 0, length);
                if (count != length) {
                    throw new IOException("Incomplete read at " + Long.toHexString(address));
                }
            } catch (MemoryAccessException exception) {
                throw new IOException("Cannot read WLAN descriptor memory", exception);
            }
        }
    }

    private void record(long table, WlanDescriptorTable.Descriptor descriptor,
            TableEvidence evidence, boolean annotate, PrintWriter output,
            Set<Address> immediates) {
        Address address = toAddr(descriptor.address());
        Map<Address, ReferenceEvidence> refs = new LinkedHashMap<>();
        ReferenceIterator iterator = currentProgram.getReferenceManager().getReferencesTo(address);
        while (iterator.hasNext()) {
            Reference ref = iterator.next();
            if (currentProgram.getListing().getInstructionContaining(ref.getFromAddress()) != null) {
                refs.putIfAbsent(ref.getFromAddress(),
                    new ReferenceEvidence(ref.getFromAddress(), "ghidra-reference"));
            }
        }
        codeReferences += refs.size();
        for (Address from : immediates.stream().sorted().toList()) {
            if (!refs.containsKey(from)) {
                refs.put(from, new ReferenceEvidence(from, "immediate-candidate"));
                immediateCandidates++;
            }
        }
        if (refs.isEmpty()) {
            row(output, table, descriptor, evidence, null);
        } else {
            for (ReferenceEvidence ref : refs.values()) {
                row(output, table, descriptor, evidence, ref);
                if (annotate && "immediate-candidate".equals(ref.kind())) {
                    appendComment(ref.from(), "WLAN descriptor immediate candidate "
                        + address + " ordinal " + descriptor.ordinal() + ' ' + descriptor.source() + ':' + descriptor.sourceLine());
                }
            }
        }
        if (annotate) {
            String provenance = evidence.version().isEmpty() ? evidence.kind()
                : "Data.msc v" + evidence.version() + " SHA-256 " + evidence.digest();
            appendComment(address, "WLAN " + provenance
                + "\nOrdinal " + descriptor.ordinal() + ' ' + descriptor.source()
                + ':' + descriptor.sourceLine() + "\n" + descriptor.format());
        }
    }

    private void appendComment(Address address, String evidence) {
        String previous = currentProgram.getListing().getComment(CommentType.EOL, address);
        if (previous == null || previous.isBlank()) {
            currentProgram.getListing().setComment(address, CommentType.EOL, evidence);
        } else if (!previous.contains(evidence)) {
            currentProgram.getListing().setComment(address, CommentType.EOL,
                previous + "\n" + evidence);
        }
    }

    private void row(PrintWriter output, long table, WlanDescriptorTable.Descriptor descriptor,
            TableEvidence evidence, ReferenceEvidence reference) {
        Address from = reference == null ? null : reference.from();
        Function function = from == null ? null
            : currentProgram.getFunctionManager().getFunctionContaining(from);
        output.printf("%08x\t%08x\t%s\t%s\t%d\t%s\t%d\t%08x\t%08x\t%d\t%s\t%s\t%s\t%s\t%s\t%s\t%s%n",
            table, descriptor.address(), evidence.version(), evidence.digest(), descriptor.ordinal(), escape(descriptor.source()),
            descriptor.sourceLine(), descriptor.formatPointer(), descriptor.sourcePointer(),
            descriptor.argumentCount(), escape(descriptor.argumentTypes().orElse("")), escape(descriptor.format()),
            from == null ? "" : from.toString(),
            function == null ? "" : function.getEntryPoint().toString(),
            function == null ? "" : escape(function.getName()),
            reference == null ? "" : reference.kind(), evidence.kind());
    }

    private static String escape(String text) {
        return text.replace("\\", "\\\\").replace("\t", "\\t")
            .replace("\r", "\\r").replace("\n", "\\n");
    }
}
