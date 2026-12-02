// Recover address-taken Hexagon function entry candidates.
// @category VNAOLTE

import java.io.IOException;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.Set;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.regex.Pattern;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.lang.Register;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import vnaolte.ghidra.qcom.HexagonFramePackets;

public class RecoverQualcommHexagonEntries extends GhidraScript {
    private static final Pattern FRAME = Pattern.compile("\\ballocframe\\b");
    private static final int WORD = 4;
    private static final int MAX_PACKET_WORDS = 4;

    private record Evidence(Address location, String kind) {}
    private record Entry(Address target, Address end, List<Evidence> evidence) {}
    private record Materialization(Address target, boolean relative) {}

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (currentProgram == null || args.length < 1) {
            throw new IllegalArgumentException(
                "Usage: RecoverQualcommHexagonEntries.java output.tsv [--apply] [--frame-entries] [--recover-packets] [--code-addresses]");
        }
        boolean apply = false;
        boolean frames = false;
        boolean recoverPackets = false;
        boolean codeAddresses = false;
        for (int i = 1; i < args.length; i++) {
            if ("--apply".equals(args[i]) && !apply) {
                apply = true;
            } else if ("--frame-entries".equals(args[i]) && !frames) {
                frames = true;
            } else if ("--recover-packets".equals(args[i]) && !recoverPackets) {
                recoverPackets = true;
            } else if ("--code-addresses".equals(args[i]) && !codeAddresses) {
                codeAddresses = true;
            } else {
                throw new IllegalArgumentException("Unexpected option: " + args[i]);
            }
        }
        if (!"Hexagon".equalsIgnoreCase(currentProgram.getLanguage().getProcessor().toString())
                || currentProgram.getLanguage().isBigEndian()
                || currentProgram.getDefaultPointerSize() != WORD) {
            throw new IllegalArgumentException("Expected 32-bit little-endian Hexagon");
        }
        var memory = currentProgram.getMemory();
        var executable = memory.getExecuteSet().intersect(memory.getLoadedAndInitializedAddressSet());
        if (recoverPackets && !apply) {
            throw new IllegalArgumentException("--recover-packets requires --apply");
        }
        var incoming = knownIncoming(executable);
        var pointers = collectPointers(executable, recoverPackets);
        if (codeAddresses) {
            collectCodePointers(executable, incoming, recoverPackets, pointers);
        }
        if (recoverPackets) {
            decodeFramePackets(executable, incoming, pointers, frames);
            incoming = knownIncoming(executable);
        }
        List<Entry> entries = new ArrayList<>();
        long rejectedIncoming = 0;
        var functions = currentProgram.getFunctionManager();
        for (var candidate : pointers.entrySet()) {
            monitor.checkCancelled();
            Address target = candidate.getKey();
            if (functions.getFunctionContaining(target) != null) {
                continue;
            }
            Address end = framePacketEnd(target, executable);
            if (end == null) {
                continue;
            }
            // Do not turn a known basic-block destination into an entry.
            if (incoming.contains(target)) {
                rejectedIncoming++;
                continue;
            }
            var body = new AddressSet(target, end);
            if (!functions.getFunctionsOverlapping(body).hasNext()) {
                entries.add(new Entry(target, end, candidate.getValue()));
            }
        }
        long addressTaken = entries.size();
        if (frames) {
            collectAdjacentFrameEntries(executable, incoming, pointers, entries);
        }
        writeAndApply(Path.of(args[0]), entries, apply);
        println("HEXAGON_ADDRESS_TAKEN_ENTRIES=" + addressTaken
            + " ADJACENT_FRAME_ENTRIES=" + (entries.size() - addressTaken));
        println("HEXAGON_ENTRY_POINTER_TARGETS=" + pointers.size()
            + " FRAME_CANDIDATES_WITH_INCOMING_FLOW=" + rejectedIncoming);
    }

    private void collectAdjacentFrameEntries(AddressSetView executable, AddressSetView incoming,
            Map<Address, List<Evidence>> pointers, List<Entry> entries) throws Exception {
        var listing = currentProgram.getListing();
        var functions = currentProgram.getFunctionManager();
        var instructions = listing.getInstructions(executable, true);
        Instruction previous = null;
        while (instructions.hasNext()) {
            monitor.checkCancelled();
            Instruction instruction = instructions.next();
            Address target = instruction.getAddress();
            if (previous != null && target.equals(previous.getMaxAddress().next())
                    && terminal(previous)
                    && !pointers.containsKey(target) && !incoming.contains(target)
                    && functions.getFunctionContaining(target) == null) {
                Address end = framePacketEnd(target, executable);
                if (end != null && !functions.getFunctionsOverlapping(
                        new AddressSet(target, end)).hasNext()) {
                    entries.add(new Entry(target, end, List.of(new Evidence(previous.getAddress(), "adjacent-terminal-frame"))));
                }
            }
            previous = instruction;
        }
    }

    private AddressSet knownIncoming(AddressSetView executable) throws Exception {
        AddressSet result = new AddressSet();
        var instructions = currentProgram.getListing().getInstructions(executable, true);
        while (instructions.hasNext()) {
            monitor.checkCancelled();
            Instruction instruction = instructions.next();
            Address fall = instruction.getFallThrough();
            if (fall != null && executable.contains(fall)) {
                result.add(fall);
            }
            for (Address target : instruction.getFlows()) {
                if (executable.contains(target)) {
                    result.add(target);
                }
            }
        }
        return result;
    }

    private Map<Address, List<Evidence>> collectPointers(AddressSetView executable, boolean recoverPackets) throws Exception {
        Map<Address, List<Evidence>> pointers = new TreeMap<>();
        var memory = currentProgram.getMemory();
        var listing = currentProgram.getListing();
        byte[] bytes = new byte[64 * 1024];
        for (MemoryBlock block : memory.getBlocks()) {
            if (block.isExecute() || !block.isInitialized() || !block.isLoaded() || block.isOverlay()
                    || !block.getStart().getAddressSpace().equals(
                        currentProgram.getAddressFactory().getDefaultAddressSpace())) {
                continue;
            }
            for (var source : block.getSourceInfos()) {
                if (source.getFileBytes().isEmpty()) {
                    continue;
                }
                Address start = source.getMinAddress();
                long first = (-start.getOffset()) & (WORD - 1L);
                long limit = source.getLength();
                long offset = first;
                while (offset + WORD <= limit) {
                    monitor.checkCancelled();
                    int count = (int) Math.min(bytes.length, (limit - offset) & ~3L);
                    if (memory.getBytes(start.add(offset), bytes, 0, count) != count) {
                        throw new IOException("Short read from file-backed range");
                    }
                    for (int i = 0; i < count; i += WORD) {
                        int word = Byte.toUnsignedInt(bytes[i])
                            | Byte.toUnsignedInt(bytes[i + 1]) << 8
                            | Byte.toUnsignedInt(bytes[i + 2]) << 16
                            | Byte.toUnsignedInt(bytes[i + 3]) << 24;
                        if ((word & 3) != 0) {
                            continue;
                        }
                        Address target = toAddr(Integer.toUnsignedLong(word));
                        if (executable.contains(target) && (listing.getInstructionAt(target) != null
                                || recoverPackets && rawFramePacketEnd(target, executable) != null)) {
                            pointers.computeIfAbsent(target, ignored -> new ArrayList<>())
                                .add(new Evidence(start.add(offset + i), "file-pointer-frame"));
                        }
                    }
                    offset += count;
                }
            }
        }
        return pointers;
    }

    /**
     * Decoded register materializations complement static data pointers.
     * Exact scalar operands and the corresponding packet p-code are both
     * required. Comparisons, extender prefixes and direct branches alone
     * do not establish address materialization.
     */
    private void collectCodePointers(AddressSetView executable, AddressSetView incoming,
            boolean recoverPackets, Map<Address, List<Evidence>> pointers) throws Exception {
        var listing = currentProgram.getListing();
        var functions = currentProgram.getFunctionManager();
        var instructions = listing.getInstructions(executable, true);
        long absolute = 0;
        long relative = 0;
        while (instructions.hasNext()) {
            monitor.checkCancelled();
            Instruction instruction = instructions.next();
            if ("immext".equalsIgnoreCase(instruction.getMnemonicString())) {
                continue;
            }
            List<Scalar> scalars = new ArrayList<>();
            boolean pc = false;
            for (int operand = 0; operand < instruction.getNumOperands(); operand++) {
                for (Object object : instruction.getOpObjects(operand)) {
                    if (object instanceof Scalar scalar) {
                        scalars.add(scalar);
                    } else if (object instanceof Register register && "PC".equals(register.getName())) {
                        pc = true;
                    }
                }
            }
            if (scalars.isEmpty()) {
                continue;
            }
            Address start = pc ? packetStart(instruction.getAddress()) : null;
            Set<Materialization> candidates = new HashSet<>();
            for (Scalar scalar : scalars) {
                if (scalar.bitLength() == 32) {
                    candidates.add(new Materialization(toAddr(scalar.getUnsignedValue()), false));
                }
                if (start != null) {
                    long target = (start.getOffset() + scalar.getUnsignedValue()) & 0xffffffffL;
                    candidates.add(new Materialization(toAddr(target), true));
                }
            }
            for (Materialization candidate : candidates) {
                Address target = candidate.target();
                if (!executable.contains(target) || incoming.contains(target)
                        || functions.getFunctionContaining(target) != null
                        || framePacketEnd(target, executable) == null
                            && (!recoverPackets || rawFramePacketEnd(target, executable) == null)) {
                    continue;
                }
                if (!corroborates(instruction, candidate, start)) {
                    Instruction end = decodedPacketEnd(instruction);
                    if (end == null || end.equals(instruction) || !corroborates(end, candidate, start)) {
                        continue;
                    }
                }
                pointers.computeIfAbsent(target, ignored -> new ArrayList<>())
                    .add(new Evidence(instruction.getAddress(), candidate.relative()
                        ? "code-pc-relative-frame" : "code-absolute-frame"));
                if (candidate.relative()) {
                    relative++;
                } else {
                    absolute++;
                }
            }
        }
        println("HEXAGON_CODE_ADDRESS_ABSOLUTE=" + absolute + " PC_RELATIVE=" + relative);
    }

    private Address packetStart(Address address) throws Exception {
        MemoryBlock block = currentProgram.getMemory().getBlock(address);
        Address cursor = address;
        for (int i = 0; i < MAX_PACKET_WORDS; i++) {
            if (cursor.equals(block.getStart())) {
                return cursor;
            }
            if (cursor.subtract(block.getStart()) < WORD) {
                return null;
            }
            Address previous = cursor.subtract(WORD);
            if (HexagonFramePackets.terminates(currentProgram.getMemory().getInt(previous))) {
                return cursor;
            }
            cursor = previous;
        }
        return null;
    }

    private Instruction decodedPacketEnd(Instruction instruction) throws Exception {
        Instruction cursor = instruction;
        for (int i = 0; i < MAX_PACKET_WORDS; i++) {
            if (cursor == null || cursor.getLength() != WORD) {
                return null;
            }
            if (HexagonFramePackets.terminates(currentProgram.getMemory().getInt(cursor.getAddress()))) {
                return cursor;
            }
            Address next = cursor.getMaxAddress().next();
            if (next == null) {
                return null;
            }
            cursor = currentProgram.getListing().getInstructionAt(next);
        }
        return null;
    }

    private static boolean corroborates(Instruction instruction, Materialization candidate,
            Address packetStart) {
        long target = candidate.target().getOffset();
        for (PcodeOp op : instruction.getPcode()) {
            if (op.getOutput() == null || !op.getOutput().isRegister() && !op.getOutput().isUnique()) {
                continue;
            }
            if (candidate.relative()) {
                if (op.getOpcode() == PcodeOp.INT_ADD && op.getNumInputs() == 2
                        && op.getInput(0).isConstant() && op.getInput(1).isConstant()
                        && op.getInput(0).getSize() == WORD && op.getInput(1).getSize() == WORD
                        && op.getInput(0).getOffset() == packetStart.getOffset()
                        && ((op.getInput(0).getOffset() + op.getInput(1).getOffset())
                            & 0xffffffffL) == target) {
                    return true;
                }
            } else if (op.getOpcode() == PcodeOp.COPY || op.getOpcode() == PcodeOp.PIECE) {
                for (var input : op.getInputs()) {
                    if (input.isConstant() && input.getSize() == WORD
                            && input.getOffset() == target) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    private Address framePacketEnd(Address start, AddressSetView executable) throws Exception {
        var memory = currentProgram.getMemory();
        MemoryBlock block = memory.getBlock(start);
        if (block == null || (start.getOffset() & 3) != 0) {
            return null;
        }
        if (!start.equals(block.getStart())
                && (start.subtract(block.getStart()) < WORD
                    || !HexagonFramePackets.terminates(memory.getInt(start.subtract(WORD))))) {
            return null;
        }
        boolean frame = false;
        Address current = start;
        for (int i = 0; i < MAX_PACKET_WORDS; i++) {
            if (current == null || !executable.contains(current)
                    || !block.contains(current) || block.getEnd().subtract(current) < WORD - 1L) {
                return null;
            }
            Instruction instruction = currentProgram.getListing().getInstructionAt(current);
            if (instruction == null || instruction.getLength() != WORD) {
                return null;
            }
            frame |= FRAME.matcher(instruction.toString()).find();
            if (HexagonFramePackets.terminates(memory.getInt(current))) {
                return frame ? instruction.getMaxAddress() : null;
            }
            current = instruction.getMaxAddress().next();
        }
        return null;
    }

    private Address rawFramePacketEnd(Address start, AddressSetView executable) throws Exception {
        var memory = currentProgram.getMemory();
        MemoryBlock block = memory.getBlock(start);
        if (block == null || (start.getOffset() & 3) != 0
                || !start.equals(block.getStart()) && (start.subtract(block.getStart()) < WORD
                    || !HexagonFramePackets.terminates(memory.getInt(start.subtract(WORD))))) {
            return null;
        }
        boolean frame = false;
        Address current = start;
        for (int i = 0; i < MAX_PACKET_WORDS; i++) {
            if (current == null || !block.contains(current)
                    || block.getEnd().subtract(current) < WORD - 1L
                    || !executable.contains(current, current.add(WORD - 1L))) {
                return null;
            }
            int word = memory.getInt(current);
            frame |= HexagonFramePackets.hasAllocation(word);
            if (HexagonFramePackets.terminates(word)) {
                return frame ? current.add(WORD - 1L) : null;
            }
            current = current.add(WORD - 1L).next();
        }
        return null;
    }

    private void decodeFramePackets(AddressSetView executable, AddressSetView incoming,
            Map<Address, List<Evidence>> pointers, boolean frames) throws Exception {
        var listing = currentProgram.getListing();
        var undefined = listing.getUndefinedRanges(executable, false, monitor);
        AddressSet starts = new AddressSet();
        AddressSet packets = new AddressSet();
        for (Address target : pointers.keySet()) {
            monitor.checkCancelled();
            addUndefinedFramePacket(target, executable, undefined, incoming, starts, packets);
        }
        if (frames) {
            var instructions = listing.getInstructions(executable, true);
            while (instructions.hasNext()) {
                monitor.checkCancelled();
                Instruction previous = instructions.next();
                if (terminal(previous)) {
                    Address target = previous.getMaxAddress().next();
                    if (target != null) {
                        addUndefinedFramePacket(target, executable, undefined, incoming,
                            starts, packets);
                    }
                }
            }
        }
        if (!starts.isEmpty()) {
            var command = new DisassembleCommand(starts, packets, true);
            command.enableCodeAnalysis(false);
            command.applyTo(currentProgram, monitor);
            println("HEXAGON_FRAME_PACKET_SEEDS=" + starts.getNumAddresses()
                + " DECODED_BYTES=" + command.getDisassembledAddressSet().getNumAddresses());
        }
    }

    private void addUndefinedFramePacket(Address target, AddressSetView executable,
            AddressSetView undefined, AddressSetView incoming, AddressSet starts,
            AddressSet packets) throws Exception {
        if (!undefined.contains(target) || incoming.contains(target)) {
            return;
        }
        Address end = rawFramePacketEnd(target, executable);
        if (end != null && undefined.contains(target, end)
                && !currentProgram.getFunctionManager().getFunctionsOverlapping(
                    new AddressSet(target, end)).hasNext()) {
            starts.add(target);
            packets.addRange(target, end);
        }
    }

    private static boolean terminal(Instruction instruction) {
        return instruction.getFallThrough() == null && !instruction.getFlowType().isCall()
            && (instruction.getFlowType().isTerminal()
                || instruction.getFlowType().isJump() && !instruction.getFlowType().isConditional());
    }

    private void writeAndApply(Path path, List<Entry> entries, boolean apply) throws Exception {
        var functions = currentProgram.getFunctionManager();
        long created = 0;
        try (var output = new PrintWriter(Files.newBufferedWriter(path, StandardCharsets.UTF_8))) {
            output.println("entry\tpacket_end\tevidence_location\tstatus\tevidence");
            for (Entry entry : entries) {
                monitor.checkCancelled();
                String status = "candidate";
                if (apply) {
                    var body = new AddressSet(entry.target(), entry.end());
                    if (functions.getFunctionsOverlapping(body).hasNext()) {
                        status = "overlap";
                    } else {
                        var function = functions.createFunction(null, entry.target(), body,
                            SourceType.ANALYSIS);
                        if (function == null) {
                            status = "not-created";
                        } else {
                            created++;
                            status = "created";
                        }
                    }
                }
                for (Evidence evidence : entry.evidence()) {
                    output.printf("%s\t%s\t%s\t%s\t%s%n", entry.target(), entry.end(),
                        evidence.location(), status, evidence.kind());
                }
            }
            if (output.checkError()) {
                throw new IOException("Cannot write entry recovery report");
            }
        }
        println("HEXAGON_ENTRY_CANDIDATES=" + entries.size() + " CREATED_FUNCTIONS=" + created);
    }
}
