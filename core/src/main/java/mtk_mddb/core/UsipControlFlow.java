package mtk_mddb.core;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.List;

/** Direct relative USIP control-transfer forms recovered from symbol-correlated code. */
public final class UsipControlFlow {
    private static final int OPCODE_MASK = 0xff000;
    private static final int FORWARD_CALL = 0xef000;
    private static final int BACKWARD_CALL = 0xe7000;
    private static final int FORWARD_JUMP = 0xee000;
    private static final int BACKWARD_JUMP = 0xe6000;
    private static final int PAGE_BIAS = 0x400;
    private static final int PAGE_BYTES = 0x1000;

    public enum Kind { CALL, JUMP }

    public record Transfer(int imageOffset, long word, Kind kind, long targetOffset) {}

    private UsipControlFlow() {}

    /**
     * Decode a four-byte form at a known halfword boundary. The sign is
     * redundantly encoded in the page field, opcode and low bit. Return null
     * for other encodings. The target is relative to the input address space;
     * it is not assumed to be resident or to have a valid instruction there.
     */
    public static Transfer decode(int word, int imageOffset) {
        if (imageOffset < 0 || (imageOffset & 1) != 0 || word < 0) {
            return null;
        }
        int opcode = word & OPCODE_MASK;
        int page = (word >>> 20) - PAGE_BIAS;
        boolean backward = page < 0;
        boolean encodedBackward = (word & 1) != 0;
        if (encodedBackward != backward) {
            return null;
        }
        Kind kind;
        if (opcode == (backward ? BACKWARD_CALL : FORWARD_CALL)) {
            kind = Kind.CALL;
        } else if (opcode == (backward ? BACKWARD_JUMP : FORWARD_JUMP)) {
            kind = Kind.JUMP;
        } else {
            return null;
        }
        long displacement = page * PAGE_BYTES + (word & 0xffe);
        long target = imageOffset + displacement;
        return new Transfer(imageOffset, Integer.toUnsignedLong(word), kind, target);
    }

    /**
     * Scan a caller-specified halfword-aligned region without claiming to have
     * recovered instruction boundaries. Results are candidates, including
     * possible false matches within longer instructions or embedded data.
     */
    public static List<Transfer> scan(byte[] resident, int start, int end) {
        if (start < 0 || (start & 1) != 0 || end < start || end > resident.length) {
            throw new IllegalArgumentException("Invalid USIP scan range");
        }
        ByteBuffer view = ByteBuffer.wrap(resident).order(ByteOrder.BIG_ENDIAN);
        List<Transfer> result = new ArrayList<>();
        for (int at = start; at <= end - Integer.BYTES; at += 2) {
            Transfer transfer = decode(view.getInt(at), at);
            if (transfer != null) {
                result.add(transfer);
            }
        }
        return List.copyOf(result);
    }

    public static List<Transfer> scan(byte[] resident) {
        return scan(resident, 0, resident.length);
    }
}
