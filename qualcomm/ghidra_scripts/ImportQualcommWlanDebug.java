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

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.CharDataType;
import ghidra.program.model.data.DataTypeConflictHandler;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.data.StringUTF8DataType;
import ghidra.program.model.data.UnsignedIntegerDataType;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import vnaolte.ghidra.qcom.HexagonDiagnosticPackets;
import vnaolte.ghidra.qcom.WlanDebugDictionary;
import vnaolte.ghidra.qcom.WlanDescriptorTable;

public class ImportQualcommWlanDebug extends GhidraScript {
    private long codeReferences;
    private long immediateCandidates;
    private long createdReferences;
    private final Map<Address, Set<String>> functionSources = new HashMap<>();

    private record ReferenceEvidence(Address from, String kind) {}

    private record TableEvidence(String kind, String version, String digest) {}

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (currentProgram == null || args.length < 2 || args.length > 3
                || args.length == 3 && !List.of("--report-only", "--recover-code").contains(args[2])) {
            throw new IllegalArgumentException(
                "Usage: ImportQualcommWlanDebug.java Data.msc|--embedded output.tsv [--report-only|--recover-code]");
        }
        if (currentProgram.getLanguage().isBigEndian()
                || currentProgram.getAddressFactory().getDefaultAddressSpace().getSize() != 32) {
            throw new IllegalArgumentException("Expected 32-bit little-endian WLAN program");
        }
        boolean annotate = args.length == 2 || "--recover-code".equals(args[2]);
        boolean recoverCode = args.length == 3 && "--recover-code".equals(args[2]);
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
        if (recoverCode) {
            recoverPackets(tables, memory);
        }
        if (annotate) {
            defineDescriptors(tables);
            defineStrings(tables, memory);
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
        if (annotate) {
            tagFunctions();
        }
        println("WLAN_TABLE_EVIDENCE=" + evidence.kind() + " WLAN_DEBUG_VERSION=" + evidence.version()
            + " DICTIONARY_SHA256=" + evidence.digest()
            + " TABLES=" + tables.size() + " DESCRIPTORS=" + descriptors
            + " CODE_XREFS=" + codeReferences + " IMMEDIATE_CANDIDATES=" + immediateCandidates
            + " CREATED_DATA_REFS=" + createdReferences);
    }

    private void recoverPackets(List<WlanDescriptorTable.Table> tables, ProgramMemory memory)
            throws Exception {
        if (!"Hexagon".equalsIgnoreCase(currentProgram.getLanguage().getProcessor().toString())) {
            throw new IllegalArgumentException("Packet recovery requires Hexagon");
        }
        Set<Long> prefixes = new HashSet<>();
        for (var table : tables) {
            for (var descriptor : table.descriptors()) {
                prefixes.add(descriptor.address() & 0xffffffc0L);
            }
        }
        var listing = currentProgram.getListing();
        var executable = currentProgram.getMemory().getExecuteSet().intersect(
            currentProgram.getMemory().getLoadedAndInitializedAddressSet());
        var undefined = listing.getUndefinedRanges(executable, false, monitor);
        AddressSet starts = new AddressSet();
        AddressSet packets = new AddressSet();
        byte[] bytes = new byte[64 * 1024];
        for (MemoryBlock block : currentProgram.getMemory().getBlocks()) {
            if (!block.isExecute() || !block.isInitialized() || !block.isLoaded()
                    || block.isOverlay() || block.getStart().getOffset() % 4 != 0
                    || !block.getStart().getAddressSpace().equals(
                        currentProgram.getAddressFactory().getDefaultAddressSpace())) {
                continue;
            }
            var scanner = new HexagonDiagnosticPackets.Scanner(prefixes);
            long length = block.getSize() & ~3L;
            long offset = 0;
            while (offset < length) {
                monitor.checkCancelled();
                int count = (int) Math.min(bytes.length, length - offset);
                memory.read(block.getStart().getOffset() + offset, bytes, count);
                scanner.accept(bytes, count, (first, end) -> {
                    Address start = block.getStart().add(first);
                    Address last = block.getStart().add(end - 1);
                    if (undefined.contains(start, last)) {
                        starts.add(start);
                        packets.addRange(start, last);
                    }
                });
                offset += count;
            }
        }
        if (!starts.isEmpty()) {
            var command = new DisassembleCommand(starts, packets, true);
            command.enableCodeAnalysis(false);
            command.applyTo(currentProgram, monitor);
            println("WLAN_PACKET_SEEDS=" + starts.getNumAddresses()
                + " RECOVERED_CODE_BYTES=" + command.getDisassembledAddressSet().getNumAddresses());
        }
    }

    private void defineDescriptors(List<WlanDescriptorTable.Table> tables) throws Exception {
        var manager = currentProgram.getDataTypeManager();
        var structure = new StructureDataType(new CategoryPath("/Qualcomm/WLAN"),
            "wlan_diagnostic_descriptor", 0);
        var pointer = new PointerDataType(CharDataType.dataType, 4);
        structure.add(pointer, 4, "format", null);
        structure.add(UnsignedIntegerDataType.dataType, 4, "argument_count", null);
        structure.add(pointer, 4, "source_file", null);
        structure.add(UnsignedIntegerDataType.dataType, 4, "source_line", null);
        var type = manager.resolve(structure, DataTypeConflictHandler.DEFAULT_HANDLER);
        var listing = currentProgram.getListing();
        long defined = 0;
        long occupied = 0;
        for (var table : tables) {
            for (var descriptor : table.descriptors()) {
                monitor.checkCancelled();
                Address address = toAddr(descriptor.address());
                var existing = listing.getDefinedDataAt(address);
                if (existing != null && existing.getDataType().isEquivalent(type)) {
                    continue;
                }
                var span = new AddressSet(address, address.add(15));
                if (!listing.getUndefinedRanges(span, false, monitor).contains(span)) {
                    occupied++;
                    continue;
                }
                listing.createData(address, type);
                defined++;
            }
        }
        println("WLAN_TYPED_DESCRIPTORS=" + defined + " OCCUPIED=" + occupied);
    }

    private void defineStrings(List<WlanDescriptorTable.Table> tables, ProgramMemory memory)
            throws Exception {
        Set<Long> pointers = new HashSet<>();
        for (var table : tables) {
            for (var descriptor : table.descriptors()) {
                pointers.add(descriptor.formatPointer());
                pointers.add(descriptor.sourcePointer());
            }
        }
        var listing = currentProgram.getListing();
        byte[] buffer = new byte[256];
        long defined = 0;
        long occupied = 0;
        for (long value : pointers.stream().sorted().toList()) {
            monitor.checkCancelled();
            Address address = toAddr(value);
            if (listing.getDefinedDataContaining(address) != null
                    || listing.getInstructionContaining(address) != null) {
                occupied++;
                continue;
            }
            MemoryBlock block = currentProgram.getMemory().getBlock(address);
            if (block == null || !block.isInitialized() || block.isExecute()) {
                continue;
            }
            long limit = Math.min(block.getEnd().subtract(address) + 1, Integer.MAX_VALUE);
            int length = cStringLength(value, limit, memory, buffer);
            if (length == 0) {
                continue;
            }
            var span = new AddressSet(address, address.add(length - 1L));
            if (!listing.getUndefinedRanges(span, false, monitor).contains(span)) {
                occupied++;
                continue;
            }
            listing.createData(address, StringUTF8DataType.dataType, length);
            defined++;
        }
        println("WLAN_TYPED_STRINGS=" + defined + " EXISTING_OR_OCCUPIED=" + occupied
            + " DISTINCT_POINTERS=" + pointers.size());
    }

    private static int cStringLength(long start, long limit, ProgramMemory memory,
            byte[] buffer) throws IOException {
        long offset = 0;
        while (offset < limit) {
            int length = (int) Math.min(buffer.length, limit - offset);
            memory.read(start + offset, buffer, length);
            for (int i = 0; i < length; i++) {
                if (buffer[i] == 0) {
                    return Math.toIntExact(offset + i + 1);
                }
            }
            offset += length;
        }
        return 0;
    }

    /**
     * Recover exact immediate materializations that Ghidra did not turn into
     * reference objects. Require an actual decoded operand and a matching
     * constant input to a COPY p-code operation, not a raw byte match or an
     * instruction extender prefix. Predicated Hexagon writes may be emitted
     * in the packet-ending instruction's p-code. This is candidate evidence, not proof of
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
        boolean hexagon = "Hexagon".equalsIgnoreCase(
            currentProgram.getLanguage().getProcessor().toString());
        while (instructions.hasNext()) {
            monitor.checkCancelled();
            Instruction instruction = instructions.next();
            if (!instruction.getAddress().getAddressSpace().equals(
                    currentProgram.getAddressFactory().getDefaultAddressSpace())
                    || hexagon && "immext".equalsIgnoreCase(instruction.getMnemonicString())) {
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
            Set<Long> materialized = copyConstants(instruction, candidates);
            if (hexagon && materialized.size() < candidates.size()) {
                Instruction end = packetEnd(instruction);
                if (end != null && !end.equals(instruction)) {
                    materialized.addAll(copyConstants(end, candidates));
                }
            }
            for (long value : materialized) {
                matches.computeIfAbsent(value, ignored -> new HashSet<>())
                    .add(instruction.getAddress());
            }
        }
        return matches;
    }

    private static Set<Long> copyConstants(Instruction instruction, Set<Long> candidates) {
        Set<Long> matches = new HashSet<>();
        for (PcodeOp op : instruction.getPcode()) {
            if (op.getOpcode() != PcodeOp.COPY || op.getNumInputs() != 1
                    || !op.getInput(0).isConstant() || op.getInput(0).getSize() != 4) {
                continue;
            }
            long value = op.getInput(0).getOffset() & 0xffffffffL;
            if (candidates.contains(value)) {
                matches.add(value);
            }
        }
        return matches;
    }

    /**
     * Hexagon SLEIGH defers predicated writes until packet termination.
     * Retain the original decoded operand address, but corroborate against
     * the terminal instruction's p-code when the local operation is absent.
     */
    private Instruction packetEnd(Instruction start) throws MemoryAccessException {
        Instruction instruction = start;
        for (int words = 0; words < 4; words++) {
            if (instruction == null || instruction.getLength() != 4) {
                return null;
            }
            byte[] bytes = instruction.getBytes();
            int parse = Byte.toUnsignedInt(bytes[1]) >>> 6;
            if (parse == 0 || parse == 3) {
                return instruction;
            }
            Address next = instruction.getMaxAddress().next();
            if (next == null) {
                return null;
            }
            instruction = currentProgram.getListing().getInstructionAt(next);
        }
        return null;
    }

    private void tagFunctions() throws Exception {
        long associations = 0;
        for (var entry : functionSources.entrySet()) {
            monitor.checkCancelled();
            Function function = currentProgram.getFunctionManager().getFunctionAt(entry.getKey());
            if (function == null) {
                continue;
            }
            function.addTag("WLAN diagnostic evidence");
            for (String source : entry.getValue().stream().sorted().toList()) {
                function.addTag("WLAN source candidate: " + source);
                associations++;
            }
        }
        println("WLAN_SOURCE_TAGGED_FUNCTIONS=" + functionSources.size()
            + " SOURCE_ASSOCIATIONS=" + associations);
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
            if (currentProgram.getListing().getInstructionContaining(ref.getFromAddress()) != null
                    && !immediates.contains(ref.getFromAddress())) {
                refs.putIfAbsent(ref.getFromAddress(),
                    new ReferenceEvidence(ref.getFromAddress(), "ghidra-reference"));
            }
        }
        codeReferences += refs.size();
        for (Address from : immediates.stream().sorted().toList()) {
            if (!refs.containsKey(from)) {
                refs.put(from, new ReferenceEvidence(from, "immediate-candidate"));
                immediateCandidates++;
                if (annotate) {
                    installDataReference(from, address);
                }
            }
        }
        if (refs.isEmpty()) {
            row(output, table, descriptor, evidence, null);
        } else {
            for (ReferenceEvidence ref : refs.values()) {
                row(output, table, descriptor, evidence, ref);
                if (annotate) {
                    Function function = currentProgram.getFunctionManager().getFunctionContaining(ref.from());
                    if (function != null) {
                        functionSources.computeIfAbsent(function.getEntryPoint(),
                            ignored -> new HashSet<>()).add(descriptor.source());
                    }
                }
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

    /**
     * Make independently corroborated immediate address evidence navigable in
     * Ghidra. Never replace a reference on an occupied operand; keep the TSV
     * evidence kind as immediate-candidate on subsequent imports.
     */
    private void installDataReference(Address from, Address target) {
        Instruction instruction = currentProgram.getListing().getInstructionAt(from);
        if (instruction == null) {
            return;
        }
        var manager = currentProgram.getReferenceManager();
        for (int operand = 0; operand < instruction.getNumOperands(); operand++) {
            if (manager.getReferencesFrom(from, operand).length != 0) {
                continue;
            }
            for (Object object : instruction.getOpObjects(operand)) {
                if (object instanceof Scalar scalar && scalar.bitLength() == 32
                        && scalar.getUnsignedValue() == target.getOffset()) {
                    manager.addMemoryReference(from, target, RefType.DATA,
                        SourceType.ANALYSIS, operand);
                    createdReferences++;
                    break;
                }
            }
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
