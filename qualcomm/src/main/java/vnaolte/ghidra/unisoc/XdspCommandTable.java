package vnaolte.ghidra.unisoc;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/** Correlate R5-visible command triples with XDSP initializer and destination images.
 *  This interprets a specific observed store sequence, not arbitrary DSP execution.
 */
public final class XdspCommandTable {
    private static final int ACTION_COUNT = 3;

    public enum Boundary {
        AFTER_RETURN,
        AFTER_F237_0000,
        UNKNOWN,
        OUT_OF_IMAGE
    }

    /** Command -1 denotes a store into an unreferenced slot in the table span. */
    public record Handler(int command, int action, int dataWord, int initializerWord,
            int operandWord, int targetWord, Boundary boundary) {}

    public record Result(List<Handler> handlers, List<Integer> missingCommands) {
        public Result {
            handlers = List.copyOf(handlers);
            missingCommands = List.copyOf(missingCommands);
        }
    }

    private XdspCommandTable() {}

    /**
     * Pointer table contains little-endian R5 u32 host addresses, in command order.
     * A pointer equal to the window base is the observed unused-command sentinel.
     * Source and target may differ: the bootstrap initializes stage-2 program addresses.
     */
    public static Result recover(XdspProgramImage source, XdspProgramImage target,
            byte[] pointerTable, long hostBase) throws IOException {
        if (pointerTable.length == 0 || pointerTable.length % 4 != 0
                || hostBase < 0 || hostBase > 0xffff_ffffL || hostBase % 4 != 0) {
            throw new IOException("Invalid host command pointer table");
        }
        Map<Integer, List<Integer>> commands = new TreeMap<>();
        ByteBuffer pointers = ByteBuffer.wrap(pointerTable).order(ByteOrder.LITTLE_ENDIAN);
        for (int command = 0; pointers.hasRemaining(); command++) {
            long delta = Integer.toUnsignedLong(pointers.getInt()) - hostBase;
            if (delta < 0 || delta % 4 != 0 || delta / 4 > 0xffff - (ACTION_COUNT - 1)) {
                throw new IOException("Command pointer outside XDSP word address space");
            }
            if (delta != 0) {
                commands.computeIfAbsent((int) (delta / 4), ignored -> new ArrayList<>()).add(command);
            }
        }
        if (commands.isEmpty()) {
            return new Result(List.of(), List.of());
        }
        int lo = commands.keySet().stream().mapToInt(Integer::intValue).min().orElseThrow();
        int hi = commands.keySet().stream().mapToInt(Integer::intValue).max().orElseThrow();
        byte[] src = source.normalizedBytes();
        byte[] dst = target.normalizedBytes();
        List<Handler> handlers = new ArrayList<>();
        Set<Integer> found = new HashSet<>();
        int cursor = 32;
        while (cursor + 11 <= src.length / 2) {
            int i = cursor;
            cursor++;
            if (word(src, i) != 0xa200) {
                continue;
            }
            int address = word(src, i + 1);
            if (address < lo || address > hi) {
                continue;
            }
            int stores = i + 2;
            if (word(src, stores) == 0xa208 && word(src, stores + 1) == 1) {
                stores += 2;
            }
            if (!isTriple(src, stores)) {
                continue;
            }
            found.add(address);
            for (int command : commands.getOrDefault(address, List.of(-1))) {
                for (int action = 0; action < ACTION_COUNT; action++) {
                    int operand = stores + 3 * action + 1;
                    int destination = word(src, operand);
                    handlers.add(new Handler(command, action, address + action, i,
                            operand, destination, boundary(dst, destination)));
                }
            }
            cursor = stores + 3 * ACTION_COUNT;
        }
        List<Integer> missing = new ArrayList<>();
        for (var entry : commands.entrySet()) {
            if (!found.contains(entry.getKey())) {
                missing.addAll(entry.getValue());
            }
        }
        return new Result(handlers, missing);
    }

    private static boolean isTriple(byte[] bytes, int start) {
        if (start + 3 * ACTION_COUNT > bytes.length / 2) {
            return false;
        }
        for (int action = 0; action < ACTION_COUNT; action++) {
            int i = start + 3 * action;
            if (word(bytes, i) != 0x7000 || word(bytes, i + 2) != 0xcc06) {
                return false;
            }
        }
        return true;
    }

    private static Boundary boundary(byte[] bytes, int address) {
        if (address < 2 || address >= bytes.length / 2) {
            return Boundary.OUT_OF_IMAGE;
        }
        int preceding = word(bytes, address - 1);
        if (preceding == 0xf1b7 || preceding == 0xf1f7) {
            return Boundary.AFTER_RETURN;
        }
        if (preceding == 0 && word(bytes, address - 2) == 0xf237) {
            return Boundary.AFTER_F237_0000;
        }
        return Boundary.UNKNOWN;
    }

    private static int word(byte[] bytes, int index) {
        return Byte.toUnsignedInt(bytes[index * 2]) | Byte.toUnsignedInt(bytes[index * 2 + 1]) << 8;
    }
}
