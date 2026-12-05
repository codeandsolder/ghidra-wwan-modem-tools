// Recover guarded PC-relative Thumb-2 branch tables.
// @category VNAOLTE
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.WordDataType;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import java.io.IOException;
import java.io.PrintWriter;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import vnaolte.ghidra.unisoc.ThumbBranchTable;

public class RecoverThumbBranchTables extends GhidraScript {
    private static final int MAX_CASES = 4096;
    private static final int MAX_GUARD_DISTANCE = 12;
    private record Bound(Instruction compare, Instruction guard, int count) {}
    private record Table(Instruction branch, Bound bound, int width, List<Address> targets) {}

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1 || args.length > 2 || (args.length == 2 && !"--apply".equals(args[1])) ||
                !"ARM".equals(currentProgram.getLanguage().getProcessor().toString()) ||
                currentProgram.getLanguage().isBigEndian() || currentProgram.getDefaultPointerSize() != 4) {
            throw new IllegalArgumentException("Expected 32-bit little-endian ARM; usage: output.tsv [--apply]");
        }
        boolean apply = args.length == 2;
        List<Table> tables = new ArrayList<>();
        int scanned = 0;
        var listing = currentProgram.getListing();
        try (var writer = new PrintWriter(Files.newBufferedWriter(Path.of(args[0])))) {
            writer.println("switch\twidth\tcount\tcompare\tguard\tdefault\ttargets\tstatus");
            for (var it = listing.getInstructions(true); it.hasNext();) {
                monitor.checkCancelled();
                Instruction i = it.next();
                if (!Set.of("tbb", "tbh").contains(i.getMnemonicString()) || i.getFlows().length != 0) {
                    continue;
                }
                scanned++;
                try {
                    tables.add(recover(i));
                } catch (IOException e) {
                    writer.printf("%s\t\t\t\t\t\t\t%s%n", i.getAddress(), e.getMessage());
                }
            }
            int edges = 0;
            Set<Function> changed = new LinkedHashSet<>();
            for (Table table : tables) {
                monitor.checkCancelled();
                String status = "candidate";
                if (apply) {
                    try {
                        edges += apply(table, changed);
                        status = "applied";
                    } catch (IOException e) {
                        status = e.getMessage();
                    }
                }
                writer.printf("%s\t%d\t%d\t%s\t%s\t%s\t%s\t%s%n",
                        table.branch().getAddress(), table.width(), table.bound().count(),
                        table.bound().compare().getAddress(), table.bound().guard().getAddress(),
                        table.bound().guard().getFlows()[0],
                        String.join(",", table.targets().stream().map(Address::toString).toList()), status);
            }
            int expanded = 0;
            int conflicts = 0;
            for (Function function : changed) {
                monitor.checkCancelled();
                var body = CreateFunctionCmd.getFunctionBody(currentProgram, function.getEntryPoint(), monitor);
                var union = new AddressSet(function.getBody());
                union.add(body);
                var owners = currentProgram.getFunctionManager().getFunctionsOverlapping(union);
                boolean overlap = false;
                while (owners.hasNext()) {
                    if (!owners.next().equals(function)) {
                        overlap = true;
                        break;
                    }
                }
                if (overlap) {
                    conflicts++;
                } else if (!union.equals(function.getBody())) {
                    function.setBody(union);
                    expanded++;
                }
            }
            println("THUMB_SWITCH scanned=" + scanned + " bounded=" + tables.size() +
                    " edges=" + edges + " expanded_functions=" + expanded + " body_conflicts=" + conflicts);
            if (writer.checkError()) {
                throw new IOException("Could not write switch report");
            }
        }
    }

    private Table recover(Instruction branch) throws Exception {
        Register index = null;
        boolean pc = false;
        for (Object operand : branch.getOpObjects(0)) {
            if (operand instanceof Register register) {
                if ("pc".equals(register.getName())) {
                    pc = true;
                } else if (index == null) {
                    index = register;
                } else {
                    throw new IOException("unsupported index");
                }
            }
        }
        if (!pc || index == null) {
            throw new IOException("non-PC table base");
        }
        Bound bound = findBound(branch, index);
        int width = "tbb".equals(branch.getMnemonicString()) ? 1 : 2;
        Address start = branch.getAddress().add(4);
        byte[] raw = new byte[width * bound.count()];
        Address end = start.add(raw.length - 1L);
        if (!currentProgram.getMemory().getLoadedAndInitializedAddressSet().contains(start, end) ||
                !currentProgram.getMemory().getExecuteSet().contains(start, end) ||
                currentProgram.getMemory().getBytes(start, raw) != raw.length) {
            throw new IOException("unmapped table");
        }
        long[] values = ThumbBranchTable.decode(branch.getAddress().getOffset(), width, raw);
        List<Address> targets = new ArrayList<>();
        for (long value : values) {
            Address target = toAddr(value);
            if (!currentProgram.getMemory().getExecuteSet().contains(target, target.add(1))) {
                throw new IOException("non-executable case");
            }
            targets.add(target);
        }
        return new Table(branch, bound, width, List.copyOf(targets));
    }

    private Bound findBound(Instruction branch, Register index) throws Exception {
        Instruction guard = null;
        Instruction current = branch;
        for (int step = 0; step < MAX_GUARD_DISTANCE; step++) {
            if (hasAlternateEntry(current)) {
                throw new IOException("alternate incoming flow");
            }
            Instruction previous = getInstructionBefore(current.getAddress());
            if (previous == null || !current.getAddress().equals(previous.getFallThrough()) ||
                    !previous.getMaxAddress().add(1).equals(current.getAddress())) {
                break;
            }
            String mnemonic = previous.getMnemonicString();
            if (guard == null && Set.of("bcs", "bcs.w", "bhs", "bhs.w", "bhi", "bhi.w").contains(mnemonic)
                    && previous.getFlows().length == 1) {
                guard = previous;
            } else if (guard != null && Set.of("cmp", "cmp.w").contains(mnemonic) &&
                    previous.getRegister(0) != null && previous.getRegister(0).equals(index)) {
                Object[] operands = previous.getOpObjects(1);
                if (operands.length != 1 || !(operands[0] instanceof Scalar scalar)) {
                    throw new IOException("nonconstant compare");
                }
                long count = scalar.getUnsignedValue() + (guard.getMnemonicString().startsWith("bhi") ? 1 : 0);
                if (count < 1 || count > MAX_CASES || inItBlock(previous)) {
                    throw new IOException("invalid compare bound");
                }
                return new Bound(previous, guard, (int) count);
            } else if (!previous.getFlowType().isFallthrough() || inItBlock(previous) || clobbers(previous, index)) {
                throw new IOException("guard clobber or non-linear flow");
            }
            current = previous;
        }
        throw new IOException("no dominating unsigned compare");
    }

    private boolean inItBlock(Instruction instruction) {
        Register it = currentProgram.getRegister("itmode");
        return it != null && BigInteger.ONE.equals(currentProgram.getProgramContext().getValue(
                it, instruction.getAddress(), false));
    }

    private boolean hasAlternateEntry(Instruction instruction) {
        if (inItBlock(instruction) || getFunctionAt(instruction.getAddress()) != null) {
            return true;
        }
        for (var ref : getReferencesTo(instruction.getAddress())) {
            if (ref.getReferenceType().isFlow()) {
                return true;
            }
        }
        return false;
    }

    private boolean clobbers(Instruction instruction, Register index) {
        for (var op : instruction.getPcode()) {
            var output = op.getOutput();
            if (output == null || !output.isRegister()) {
                continue;
            }
            Register r = currentProgram.getRegister(output.getAddress(), output.getSize());
            if (r != null && (r.contains(index) || index.contains(r) ||
                    Set.of("NG", "ZR", "CY", "OV", "cpsr").contains(r.getName()))) {
                return true;
            }
        }
        return false;
    }

    private int apply(Table table, Set<Function> changed) throws Exception {
        var listing = currentProgram.getListing();
        Address start = table.branch().getAddress().add(4);
        Address end = start.add((long) table.width() * table.bound().count() - 1);
        var extent = new AddressSet(start, end);
        if (listing.getInstructions(extent, true).hasNext() || listing.getInstructionContaining(start) != null) {
            throw new IOException("table overlaps existing code");
        }
        var unique = new LinkedHashSet<>(table.targets());
        for (Address target : unique) {
            var instruction = listing.getInstructionContaining(target);
            if ((instruction != null && !instruction.getAddress().equals(target)) ||
                    listing.getDefinedDataContaining(target) != null) {
                throw new IOException("case overlaps existing code/data");
            }
        }
        if (listing.getDefinedDataContaining(start) == null && !listing.getDefinedData(extent, true).hasNext()) {
            createData(start, new ArrayDataType(table.width() == 1 ? ByteDataType.dataType : WordDataType.dataType,
                    table.bound().count(), table.width()));
        }
        Register thumb = currentProgram.getRegister("TMode");
        for (Address target : unique) {
            if (listing.getInstructionAt(target) == null) {
                currentProgram.getProgramContext().setValue(thumb, target, target, BigInteger.ONE);
                disassemble(target);
            }
            if (listing.getInstructionAt(target) == null || !BigInteger.ONE.equals(
                    currentProgram.getProgramContext().getValue(thumb, target, false))) {
                throw new IOException("case disassembly or mode failed");
            }
        }
        for (Address target : unique) {
            table.branch().addMnemonicReference(target, RefType.COMPUTED_JUMP, SourceType.ANALYSIS);
        }
        Function owner = getFunctionContaining(table.branch().getAddress());
        if (owner != null) {
            changed.add(owner);
        }
        return unique.size();
    }
}
