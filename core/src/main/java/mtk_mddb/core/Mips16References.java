package mtk_mddb.core;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/** Static MIPS16e direct-call and upper-immediate reference candidates. */
public final class Mips16References {
    public enum Kind { JAL, JALX, LUI }

    /** Value is the absolute call destination or the upper immediate shifted by 16. */
    public record Reference(int imageOffset, long address, Kind kind, long value) {}

    private static final long ADDRESS_SPACE_BYTES = 1L << 32;

    private Mips16References() {}

    /**
     * Search a halfword-aligned file range mapped at virtualStart.
     * Each result is an instruction-form candidate, not an established
     * instruction boundary; callers must correlate with code and symbols.
     * Virtual addresses are unsigned 32-bit byte addresses.
     */
    public static List<Reference> find(byte[] image, int start, int end, long virtualStart,
            ByteOrder order, Kind kind, long value) {
        Objects.requireNonNull(kind);
        if (start < 0 || (start & 1) != 0 || end < start || end > image.length
                || virtualStart < 0 || (virtualStart & 1) != 0
                || virtualStart >= ADDRESS_SPACE_BYTES
                || end - start > ADDRESS_SPACE_BYTES - virtualStart
                || value < 0 || value >= ADDRESS_SPACE_BYTES
                || (value & (kind == Kind.LUI ? 0xffffL : 3L)) != 0) {
            throw new IllegalArgumentException("Invalid MIPS16 scan range or reference value");
        }
        ByteBuffer view = ByteBuffer.wrap(image).order(Objects.requireNonNull(order));
        List<Reference> matches = new ArrayList<>();
        for (int at = start; at <= end - Integer.BYTES; at += Short.BYTES) {
            int first = Short.toUnsignedInt(view.getShort(at));
            int second = Short.toUnsignedInt(view.getShort(at + Short.BYTES));
            long address = virtualStart + (at - start);
            if (matches(kind, value, address, first, second)) {
                matches.add(new Reference(at, address, kind, value));
            }
        }
        return List.copyOf(matches);
    }

    private static boolean matches(Kind kind, long value, long address, int first, int second) {
        if (kind == Kind.LUI) {
            if ((first & 0xf800) != 0xf000 || (second & 0xf8e0) != 0x6820) {
                return false;
            }
            int immediate = (first & 0x1f) << 11 | (first & 0x7e0) | second & 0x1f;
            return ((long) immediate << 16) == value;
        }
        int opcode = kind == Kind.JAL ? 0x1800 : 0x1c00;
        if ((first & 0xfc00) != opcode) {
            return false;
        }
        long target = ((address + 4) & 0xf0000000L)
            | ((long) (first & 0x1f) << 23)
            | ((long) (first & 0x3e0) << 13)
            | ((long) second << 2);
        return target == value;
    }
}
