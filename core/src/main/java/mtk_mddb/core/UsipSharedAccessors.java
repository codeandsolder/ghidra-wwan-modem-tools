package mtk_mddb.core;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.List;

/**
 * Recognizes USIP shared-configuration accessor forms established by comparison
 * with same-name MIPS functions in the MT6761-family modem. Not an ISA decoder.
 * Addresses are resident-image byte offsets, not runtime addresses.
 */
public final class UsipSharedAccessors {
    private static final int FIXED_BYTES = 12;
    private static final int INDEXED_BYTES = 14;
    private static final int INDEXED_OFFSET_BYTES = 18;

    public record Accessor(int imageOffset, int length, int memberOffset, int stride) {}

    private UsipSharedAccessors() {}

    private static int half(ByteBuffer view, int at) {
        return Short.toUnsignedInt(view.getShort(at));
    }

    private static boolean memberWord(int value) {
        return (value & 0xf001) == 0xc000;
    }

    private static int memberOffset(int value) {
        return (value & 0xfff) >>> 1;
    }

    private static Accessor fixed(ByteBuffer view, int at) {
        if (at > view.limit() - FIXED_BYTES
                || view.getInt(at) != 0x58045ebd
                || view.getInt(at + 4) != 0xc2e45ef9
                || half(view, at + 8) != 0) {
            return null;
        }
        int member = half(view, at + 10);
        return memberWord(member) ? new Accessor(at, FIXED_BYTES, memberOffset(member), 0) : null;
    }

    private static Accessor indexed(ByteBuffer view, int at) {
        if (at > view.limit() - INDEXED_BYTES
                || view.getInt(at) != 0x58245ebd
                || half(view, at + 4) != 0x42e4
                || half(view, at + 8) != 0xa01a) {
            return null;
        }
        int multiplier = half(view, at + 6);
        if ((multiplier & 0xfe07) != 0x8207) {
            return null;
        }
        int stride = (multiplier >>> 3) & 0x3f;
        if (stride == 0) {
            return null;
        }
        if (view.getInt(at + 10) == 0x5ef98029) {
            return new Accessor(at, INDEXED_BYTES, 0, stride);
        }
        if (at > view.limit() - INDEXED_OFFSET_BYTES
                || view.getInt(at + 10) != 0x80295ef9
                || half(view, at + 14) != 0) {
            return null;
        }
        int member = half(view, at + 16);
        return memberWord(member)
            ? new Accessor(at, INDEXED_OFFSET_BYTES, memberOffset(member), stride) : null;
    }

    /**
     * Scan halfword-aligned code for the complete observed accessor forms.
     * Matches are candidates until supported by symbol/function context.
     * Stride zero denotes an unindexed field, not a decoded zero multiplier.
     */
    public static List<Accessor> scan(byte[] resident) {
        ByteBuffer view = ByteBuffer.wrap(resident).order(ByteOrder.BIG_ENDIAN);
        List<Accessor> results = new ArrayList<>();
        for (int at = 0; at <= resident.length - FIXED_BYTES; at += 2) {
            Accessor accessor = fixed(view, at);
            if (accessor == null) {
                accessor = indexed(view, at);
            }
            if (accessor != null) {
                results.add(accessor);
            }
        }
        return List.copyOf(results);
    }
}
