package vnaolte.ghidra.qcom;

import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import java.util.OptionalLong;

/** ARM interworking helper for byte-indexed inline Thumb switch tables. */
public final class ArmInlineSwitch {
    // LDRB ip,[lr,#-1]; CMP r3,ip; LDRBLO r3,[lr,r3];
    // LDRBHS r3,[lr,ip]; ADD ip,lr,r3,LSL #1; BX ip.
    private static final byte[] HELPER = HexFormat.of().parseHex(
        "01c05ee50c0053e10330de370c30de2783c08ee01cff2fe1");
    public static final int MAX_LOOKAHEAD = 514;
    private static final long ADDRESS_LIMIT = 1L << 32;

    private ArmInlineSwitch() {}

    public static boolean isHelper(byte[] bytes, int offset, int limit) {
        if (offset < 0 || limit > bytes.length || offset > limit - HELPER.length) {
            return false;
        }
        for (int i = 0; i < HELPER.length; i++) {
            if (bytes[offset + i] != HELPER[i]) {
                return false;
            }
        }
        return true;
    }

    /** Thumb BLX immediate (not BL); the ARM destination uses an aligned PC. */
    public static OptionalLong callTarget(long address, int first, int second) {
        if ((address & 1) != 0 || address < 0 || address >= ADDRESS_LIMIT - 3 ||
                (first & 0xf800) != 0xf000 || (second & 0xd001) != 0xc000) {
            return OptionalLong.empty();
        }
        int sign = (first >>> 10) & 1;
        int i1 = 1 ^ ((second >>> 13) & 1) ^ sign;
        int i2 = 1 ^ ((second >>> 11) & 1) ^ sign;
        int imm = (sign << 24) | (i1 << 23) | (i2 << 22) |
            ((first & 0x3ff) << 12) | ((second & 0x7ff) << 1);
        int delta = (imm << 7) >> 7;
        long target = ((address + 4) & ~3L) + delta;
        return target >= 0 && target < ADDRESS_LIMIT
            ? OptionalLong.of(target) : OptionalLong.empty();
    }

    /** The count byte is at aligned LR-1. Last slot is the default.
     * Each byte is an unsigned halfword displacement from the count byte. */
    public record Table(long start, int count, List<Long> targets) {
        public Table {
            targets = List.copyOf(targets);
        }
        public long endExclusive() { return start + count + 2; }
        public long defaultTarget() { return targets.getLast(); }
    }

    public static Optional<Table> decode(long start, byte[] bytes, int offset, int limit) {
        if (start < 0 || start >= ADDRESS_LIMIT || (start & 1) != 0 ||
                offset < 0 || limit > bytes.length || offset >= limit) {
            return Optional.empty();
        }
        int count = Byte.toUnsignedInt(bytes[offset]);
        int size = count + 2;
        if (size > limit - offset || start + size > ADDRESS_LIMIT) {
            return Optional.empty();
        }
        List<Long> targets = new ArrayList<>(count + 1);
        for (int i = 0; i <= count; i++) {
            long target = start + 2L * Byte.toUnsignedInt(bytes[offset + 1 + i]);
            if (target < start + size || target > ADDRESS_LIMIT - 2) {
                return Optional.empty();
            }
            targets.add(target);
        }
        return Optional.of(new Table(start, count, targets));
    }
}
