// Recover function entries from independently identified ARM Thumb pointer tables.
// @category UNISOC

import java.io.IOException;
import java.io.PrintWriter;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Set;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;

public class RecoverArmThumbTables extends GhidraScript {
    private static final int WORD = 4;
    private static final long ADDRESS_LIMIT = 1L << 32;
    private static final int MAX_ENTRIES = 65536;
    private static final Pattern NAME = Pattern.compile("[A-Za-z_][A-Za-z0-9_]*");
    private record Table(String name, Address start, int count, Path snapshot) {}
    private record Slot(Table table, Address address, long raw, Address target) {}
    private enum Status { NULL, INVALID, FUNCTION, INTERIOR, MID_INSTRUCTION, DATA, FLOW, UNDECODED, INSTRUCTION, CREATED, FAILED }

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (currentProgram == null || args.length < 2 ||
                !"ARM".equalsIgnoreCase(currentProgram.getLanguage().getProcessor().toString()) ||
                currentProgram.getLanguage().isBigEndian() || currentProgram.getDefaultPointerSize() != WORD) {
            throw new IllegalArgumentException("Expected little-endian 32-bit ARM; usage: output.tsv [--apply] name:hex-address:count[:snapshot-file] ...");
        }
        Register thumb = currentProgram.getRegister("TMode");
        if (thumb == null) {
            throw new IllegalArgumentException("ARM language does not expose TMode");
        }
        boolean apply = "--apply".equals(args[1]);
        List<Table> tables = parseTables(args, apply ? 2 : 1);
        List<Slot> slots = readSlots(tables);
        var incoming = knownIncoming();
        List<Status> original = new ArrayList<>();
        for (Slot slot : slots) {
            original.add(classify(slot, incoming));
        }
        Map<Address, Status> results = new HashMap<>();
        try (var writer = new PrintWriter(Files.newBufferedWriter(Path.of(args[0]), StandardCharsets.UTF_8))) {
            writer.println("table\tindex\tslot\traw_pointer\ttarget\tbefore\tafter\tsource");
            for (int i = 0; i < slots.size(); i++) {
                Slot slot = slots.get(i);
                monitor.checkCancelled();
                Address target = slot.target();
                Status before = original.get(i);
                Status after = before;
                if (apply && target != null) {
                    if (results.containsKey(target)) {
                        after = results.get(target);
                    } else {
                        after = recover(target, classify(slot, incoming), thumb);
                        results.put(target, after);
                    }
                    if (before != Status.INVALID && before != Status.NULL) {
                        annotate(slot);
                    }
                }
                writer.printf("%s\t%d\t%s\t%08x\t%s\t%s\t%s\t%s%n", slot.table().name(),
                        slot.address().subtract(slot.table().start()) / WORD, slot.address(), slot.raw(),
                        target == null ? "" : target.toString(), before, after,
                        slot.table().snapshot() == null ? "program" : "snapshot");
            }
            if (writer.checkError()) {
                throw new IOException("Could not write ARM Thumb table report");
            }
        }
        if (apply) {
            for (Table table : tables) {
                createLabel(table.start(), table.name(), false, SourceType.ANALYSIS);
            }
        }
        println("ARM_THUMB_TABLE_SLOTS=" + slots.size() + " NEW_FUNCTIONS=" +
                results.values().stream().filter(status -> status == Status.CREATED).count());
    }

    private List<Table> parseTables(String[] args, int first) throws IOException {
        List<Table> tables = new ArrayList<>();
        int total = 0;
        Set<String> names = new HashSet<>();
        for (int i = first; i < args.length; i++) {
            String[] parts = args[i].split(":", 4);
            if ((parts.length != 3 && parts.length != 4) || !NAME.matcher(parts[0]).matches() || !names.add(parts[0])) {
                throw new IOException("Invalid table specification: " + args[i]);
            }
            long address = Long.parseUnsignedLong(parts[1].replaceFirst("^0[xX]", ""), 16);
            int count = Integer.parseInt(parts[2]);
            if (address < 0 || address >= ADDRESS_LIMIT || (address & 3) != 0 || count <= 0 ||
                    count > MAX_ENTRIES - total || (long) count * WORD > ADDRESS_LIMIT - address) {
                throw new IOException("Invalid table extent: " + args[i]);
            }
            total += count;
            Address start = toAddr(address);
            Address end = start.add((long) count * WORD - 1);
            Path snapshot = parts.length == 4 ? Path.of(parts[3]) : null;
            var memory = currentProgram.getMemory();
            if (snapshot == null ? !memory.getLoadedAndInitializedAddressSet().contains(start, end) :
                    !memory.contains(start, end)) {
                throw new IOException("Unmapped table bytes: " + args[i]);
            }
            if (snapshot != null && (!Files.isRegularFile(snapshot) ||
                    Files.size(snapshot) != (long) count * WORD)) {
                throw new IOException("Snapshot size must match table extent: " + args[i]);
            }
            tables.add(new Table(parts[0], start, count, snapshot));
        }
        if (tables.isEmpty()) {
            throw new IOException("No pointer tables supplied");
        }
        return List.copyOf(tables);
    }

    private List<Slot> readSlots(List<Table> tables) throws Exception {
        List<Slot> slots = new ArrayList<>();
        var memory = currentProgram.getMemory();
        for (Table table : tables) {
            ByteBuffer snapshot = null;
            if (table.snapshot() != null) {
                byte[] bytes = Files.readAllBytes(table.snapshot());
                if (bytes.length != table.count() * WORD) {
                    throw new IOException("Snapshot size changed: " + table.name());
                }
                snapshot = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
            }
            for (int i = 0; i < table.count(); i++) {
                monitor.checkCancelled();
                Address address = table.start().add((long) i * WORD);
                long raw = Integer.toUnsignedLong(snapshot == null ? memory.getInt(address) : snapshot.getInt(i * WORD));
                Address target = (raw & 1) == 0 ? null : toAddr(raw & ~1L);
                slots.add(new Slot(table, address, raw, target));
            }
        }
        return List.copyOf(slots);
    }

    private AddressSet knownIncoming() throws Exception {
        AddressSet result = new AddressSet();
        var instructions = currentProgram.getListing().getInstructions(true);
        while (instructions.hasNext()) {
            monitor.checkCancelled();
            Instruction instruction = instructions.next();
            Address fall = instruction.getFallThrough();
            if (fall != null) {
                result.add(fall);
            }
            if (!instruction.getFlowType().isCall()) {
                for (Address flow : instruction.getFlows()) {
                    result.add(flow);
                }
            }
        }
        return result;
    }

    private Status classify(Slot slot, AddressSet incoming) {
        if (slot.raw() == 0) {
            return Status.NULL;
        }
        Address target = slot.target();
        if (target == null) {
            return Status.INVALID;
        }
        var block = currentProgram.getMemory().getBlock(target);
        if (block == null || !block.isInitialized() || !block.isExecute() || !block.contains(target.add(1))) {
            return Status.INVALID;
        }
        if (getFunctionAt(target) != null) {
            return Status.FUNCTION;
        }
        if (getFunctionContaining(target) != null) {
            return Status.INTERIOR;
        }
        var listing = currentProgram.getListing();
        Instruction instruction = listing.getInstructionContaining(target);
        if (instruction != null && !instruction.getAddress().equals(target)) {
            return Status.MID_INSTRUCTION;
        }
        if (listing.getDefinedDataContaining(target) != null) {
            return Status.DATA;
        }
        if (incoming.contains(target) || hasNewIncoming(target)) {
            return Status.FLOW;
        }
        return instruction == null ? Status.UNDECODED : Status.INSTRUCTION;
    }

    private boolean hasNewIncoming(Address target) {
        // Disassembly during this run can reveal additional intra-function flows.
        var previous = currentProgram.getListing().getInstructionBefore(target);
        if (previous != null && target.equals(previous.getFallThrough())) {
            return true;
        }
        var references = currentProgram.getReferenceManager().getReferencesTo(target);
        while (references.hasNext()) {
            var type = references.next().getReferenceType();
            if (type.isFlow() && !type.isCall()) {
                return true;
            }
        }
        return false;
    }

    private Status recover(Address target, Status before, Register thumb) throws Exception {
        if (before != Status.UNDECODED && before != Status.INSTRUCTION) {
            return before;
        }
        if (getInstructionAt(target) == null) {
            currentProgram.getProgramContext().setValue(thumb, target, target, BigInteger.ONE);
            disassemble(target);
        }
        if (getInstructionAt(target) == null) {
            return Status.FAILED;
        }
        if (getFunctionContaining(target) != null) {
            return getFunctionAt(target) == null ? Status.INTERIOR : Status.FUNCTION;
        }
        var context = currentProgram.getProgramContext().getValue(thumb, target, false);
        if (!BigInteger.ONE.equals(context)) {
            return Status.FAILED;
        }
        return createFunction(target, null) == null ? Status.FAILED : Status.CREATED;
    }

    private void annotate(Slot slot) throws Exception {
        var listing = currentProgram.getListing();
        Address address = slot.address();
        if (listing.getInstructionContaining(address) != null) {
            return;
        }
        if (slot.table().snapshot() != null) {
            // Preserve the actual static image, including BSS zeroes. A replay
            // snapshot is evidence of a possible runtime value, not initial data.
            String comment = "Runtime snapshot " + slot.table().name() + ": 0x" +
                    Long.toHexString(slot.raw());
            String old = getEOLComment(address);
            if (old == null || !old.contains(comment)) {
                setEOLComment(address, old == null ? comment : old + "\n" + comment);
            }
        } else if (listing.getDefinedDataContaining(address) == null) {
            createData(address, DWordDataType.dataType);
        }
        // Thumb pointers encode the mode bit; retain the raw word and make the
        // data reference target the actual aligned instruction address.
        if (listing.getInstructionContaining(address) == null) {
            currentProgram.getReferenceManager().addMemoryReference(address, slot.target(),
                    RefType.DATA, SourceType.ANALYSIS, 0);
        }
    }
}
