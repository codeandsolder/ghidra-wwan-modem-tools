// Recover ARM interworking helper-based Thumb byte switches, including unanalysed code.
// @category VNAOLTE
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.mem.MemoryBlock;
import java.io.IOException;
import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.Set;
import vnaolte.ghidra.qcom.ArmInlineSwitch;

public class RecoverArmInlineSwitches extends GhidraScript {
    private static final int CHUNK = 1 << 20;
    private static final String CATEGORY = "ARM inline Thumb switch";
    @FunctionalInterface
    private interface Scan {
        void accept(byte[] bytes, int limit, int primary, long base) throws Exception;
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1 || args.length > 2 || (args.length == 2 && !"--annotate".equals(args[1])) ||
                !"ARM".equalsIgnoreCase(currentProgram.getLanguage().getProcessor().toString()) ||
                currentProgram.getLanguage().isBigEndian() || currentProgram.getDefaultPointerSize() != 4) {
            throw new IllegalArgumentException("Expected 32-bit little-endian ARM; usage: output.tsv [--annotate]");
        }
        boolean annotate = args.length == 2;
        Set<Long> helpers = new HashSet<>();
        scan(24, (bytes, limit, primary, base) -> {
            int offset = (int) ((-base) & 3);
            for (int i = offset; i < primary; i += 4) {
                if (ArmInlineSwitch.isHelper(bytes, i, limit)) {
                    helpers.add(base + i);
                }
            }
        });
        int[] counts = new int[3];
        try (var writer = new PrintWriter(Files.newBufferedWriter(Path.of(args[0])))) {
            writer.println("call\thelper\ttable\tcount\tdefault\ttargets\tstatus");
            if (!helpers.isEmpty()) {
                scan(ArmInlineSwitch.MAX_LOOKAHEAD, (bytes, limit, primary, base) -> {
                    for (int i = (int) ((-base) & 1); i < primary && i + 4 <= limit; i += 2) {
                        int first = halfword(bytes, i);
                        if ((first & 0xf800) != 0xf000) {
                            continue;
                        }
                        var helper = ArmInlineSwitch.callTarget(base + i, first, halfword(bytes, i + 2));
                        if (helper.isEmpty() || !helpers.contains(helper.getAsLong())) {
                            continue;
                        }
                        counts[0]++;
                        var decoded = ArmInlineSwitch.decode(base + i + 4, bytes, i + 4, limit);
                        if (decoded.isEmpty() || !decoded.get().targets().stream().allMatch(this::executable)) {
                            counts[1]++;
                            writer.printf("%08x\t%08x\t%08x\t\t\t\tinvalid_table%n",
                                base + i, helper.getAsLong(), base + i + 4);
                            continue;
                        }
                        var table = decoded.get();
                        Address call = toAddr(base + i);
                        var instruction = getInstructionAt(call);
                        boolean known = instruction != null && instruction.getLength() == 4 &&
                            instruction.getFlowType().isCall() &&
                            java.util.Arrays.asList(instruction.getFlows()).contains(toAddr(helper.getAsLong()));
                        String status = known ? "decoded_call" : "raw_candidate";
                        if (annotate && known) {
                            annotate(call, table);
                            counts[2]++;
                        }
                        writer.printf("%08x\t%08x\t%08x\t%d\t%08x\t%s\t%s%n",
                            base + i, helper.getAsLong(), table.start(), table.count(), table.defaultTarget(),
                            String.join(",", table.targets().stream().map(t -> "%08x".formatted(t)).toList()), status);
                    }
                });
            }
            if (writer.checkError()) {
                throw new IOException("Could not write switch report");
            }
        }
        println("ARM_INLINE_SWITCH helpers=" + helpers.size() + " calls=" + counts[0] +
            " validated=" + (counts[0] - counts[1]) + " annotated=" + counts[2]);
    }

    private void scan(int lookahead, Scan consumer) throws Exception {
        byte[] bytes = new byte[CHUNK + lookahead];
        for (MemoryBlock block : currentProgram.getMemory().getBlocks()) {
            if (!block.isInitialized() || !block.isExecute() || block.getStart().getAddressSpace().isOverlaySpace()) {
                continue;
            }
            long start = block.getStart().getOffset();
            for (long offset = 0; offset < block.getSize(); offset += CHUNK) {
                monitor.checkCancelled();
                int primary = (int) Math.min(CHUNK, block.getSize() - offset);
                int length = (int) Math.min(primary + lookahead, block.getSize() - offset);
                int read = block.getBytes(block.getStart().add(offset), bytes, 0, length);
                if (read != length) {
                    throw new IOException("Short read at " + block.getStart().add(offset));
                }
                consumer.accept(bytes, length, primary, start + offset);
            }
        }
    }

    private boolean executable(long address) {
        Address start = toAddr(address);
        return currentProgram.getMemory().getExecuteSet().contains(start, start.add(1)) &&
            currentProgram.getMemory().getLoadedAndInitializedAddressSet().contains(start, start.add(1));
    }

    private static int halfword(byte[] bytes, int i) {
        return Byte.toUnsignedInt(bytes[i]) | (Byte.toUnsignedInt(bytes[i + 1]) << 8);
    }

    private void annotate(Address call, ArmInlineSwitch.Table table) {
        String note = "ARM inline Thumb switch: count=" + table.count() + ", table=" +
            toAddr(table.start()) + ", default=" + toAddr(table.defaultTarget()) +
            ". Helper dispatches through inline bytes; ordinary call fallthrough is not executable code.";
        String existing = currentProgram.getListing().getComment(CommentType.PRE, call);
        if (existing == null || !existing.contains(note)) {
            setPreComment(call, existing == null || existing.isEmpty() ? note : existing + "\n" + note);
        }
        createBookmark(call, CATEGORY, note);
    }
}
