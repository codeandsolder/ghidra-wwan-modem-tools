package mtk_mddb.core;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.List;

/** Identifies calibration nano-controller images by their enclosing transfer records. */
public final class Rtw89NctlMetadata {
    private static final int RF_NCTL = 8;
    private static final int RECORD_BYTES = 8;
    private static final int CONTROL_RECORDS = 3;
    private static final int WORD_BYTES = 4;
    private static final int FILL_HALFWORD = 0x3000;
    private static final int LEGACY_CONTROL = 0x8000;
    private static final int BE4_CONTROL = 0x38000;

    private Rtw89NctlMetadata() {}

    /**
     * The offset identifies the first address/value record in the file, not a contiguous
     * bytecode blob. The address identifies the host-visible upload window, not a CPU PC.
     * The trailing fill count describes repeated halfwords; their ISA meaning is unknown.
     */
    public record Program(int offset, long address, int words, int trailingFillHalfwords) {
        public int halfwords() { return words * 2; }
        public int nonFillHalfwords() { return halfwords() - trailingFillHalfwords; }
    }

    /** Unrecognized sequences remain opaque; the transfer delimiters must both match. */
    public static List<Program> inspect(byte[] bytes, Rtw89Firmware.Element element) {
        if (element.id() != RF_NCTL) {
            throw new IllegalArgumentException("Not an RF NCTL element");
        }
        int start = element.payloadOffset();
        int size = element.size();
        if (element.offset() < 0 || element.offset() > bytes.length - 32
            || size < 0 || size > bytes.length - start || size % RECORD_BYTES != 0) {
            throw new IllegalArgumentException("Invalid NCTL element extent");
        }
        var b = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        int end = start + size;
        var result = new ArrayList<Program>();
        int p = start;
        while (p <= end - (CONTROL_RECORDS * 2 + 1) * RECORD_BYTES) {
            int control = b.getInt(p) - 0x88;
            if (isStart(b, p, control)) {
                int first = p + CONTROL_RECORDS * RECORD_BYTES;
                int stop = contiguousEnd(b, first, end);
                if (isEnd(b, stop, end, control)) {
                    result.add(new Program(first, Integer.toUnsignedLong(b.getInt(first)),
                        (stop - first) / RECORD_BYTES, trailingFill(b, first, stop)));
                    p = stop + CONTROL_RECORDS * RECORD_BYTES;
                    continue;
                }
            }
            p += RECORD_BYTES;
        }
        return List.copyOf(result);
    }

    private static boolean isStart(ByteBuffer b, int p, int control) {
        if (control != LEGACY_CONTROL && control != BE4_CONTROL) {
            return false;
        }
        return matches(b, p, control + 0x88, 0x110)
            && matches(b, p + RECORD_BYTES, control, control == LEGACY_CONTROL ? 8 : 0)
            && matches(b, p + 2 * RECORD_BYTES, control + 0x80, 5);
    }

    private static int contiguousEnd(ByteBuffer b, int first, int end) {
        long address = Integer.toUnsignedLong(b.getInt(first));
        int p = first + RECORD_BYTES;
        while (p < end && Integer.toUnsignedLong(b.getInt(p)) == address + WORD_BYTES) {
            address += WORD_BYTES;
            p += RECORD_BYTES;
        }
        return p;
    }

    private static boolean isEnd(ByteBuffer b, int p, int end, int control) {
        return p <= end - CONTROL_RECORDS * RECORD_BYTES
            && matches(b, p, control + 0x80, 4)
            && matches(b, p + RECORD_BYTES, control + 0x80, 0)
            && matches(b, p + 2 * RECORD_BYTES, control + 0x88, 0);
    }

    private static boolean matches(ByteBuffer b, int p, int address, int value) {
        return b.getInt(p) == address && b.getInt(p + WORD_BYTES) == value;
    }

    private static int trailingFill(ByteBuffer b, int start, int end) {
        int count = 0;
        for (int p = end - RECORD_BYTES; p >= start; p -= RECORD_BYTES) {
            int word = b.getInt(p + WORD_BYTES);
            if ((word >>> 16) != FILL_HALFWORD) {
                break;
            }
            count++;
            if ((word & 0xffff) != FILL_HALFWORD) {
                break;
            }
            count++;
        }
        return count;
    }
}
