package vnaolte.ghidra.unisoc;

import java.io.IOException;

/** Decode forward PC-relative Thumb-2 TBB/TBH case destinations. */
public final class ThumbBranchTable {
    private static final long ADDRESS_LIMIT = 1L << 32;

    private ThumbBranchTable() {}

    public static long[] decode(long instruction, int width, byte[] table) throws IOException {
        if (instruction < 0 || instruction >= ADDRESS_LIMIT - 4 || (instruction & 1) != 0 ||
                (width != 1 && width != 2) || table.length == 0 || table.length % width != 0) {
            throw new IOException("Invalid Thumb branch table");
        }
        long base = instruction + 4;
        long end = base + table.length;
        if (end > ADDRESS_LIMIT) {
            throw new IOException("Table exceeds address space");
        }
        long[] targets = new long[table.length / width];
        for (int i = 0; i < targets.length; i++) {
            int value = Byte.toUnsignedInt(table[i * width]);
            if (width == 2) {
                value |= Byte.toUnsignedInt(table[i * width + 1]) << 8;
            }
            long target = base + 2L * value;
            if (target < end || target >= ADDRESS_LIMIT) {
                throw new IOException("Case destination overlaps table or exceeds address space");
            }
            targets[i] = target;
        }
        return targets;
    }
}
