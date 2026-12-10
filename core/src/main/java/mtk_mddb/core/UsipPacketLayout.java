package mtk_mddb.core;

import java.util.BitSet;
import java.util.Collection;

/**
 * Structural USIP packet boundaries, independently checked against named
 * MT8766 control transfers and the external MT6877 packet decoder.
 *
 * A halfword with bit 15 set closes a packet. Recover only complete
 * packets from an independently supplied function start; never guess
 * synchronization after an overlong or truncated packet.
 */
public final class UsipPacketLayout {
    public static final int MAX_UNITS = 8;

    public enum Boundary { START, INTERIOR, UNKNOWN }

    public record Summary(int packets, int completeRanges, int incompleteRanges) {}

    private final BitSet starts = new BitSet();
    private final BitSet covered = new BitSet();
    private final Summary summary;

    private UsipPacketLayout(byte[] resident, int... functionStarts) {
        int packets = 0;
        int complete = 0;
        int incomplete = 0;
        for (int i = 0; i + 1 < functionStarts.length; i++) {
            int at = functionStarts[i];
            int end = functionStarts[i + 1];
            while (at < end) {
                int units = packetUnits(resident, at, end);
                if (units == 0) {
                    break;
                }
                int index = at / Short.BYTES;
                starts.set(index);
                covered.set(index, index + units);
                at += units * Short.BYTES;
                packets++;
            }
            if (at == end) {
                complete++;
            } else {
                incomplete++;
            }
        }
        summary = new Summary(packets, complete, incomplete);
    }

    private static int packetUnits(byte[] resident, int start, int end) {
        int available = Math.min(MAX_UNITS, (end - start) / Short.BYTES);
        for (int i = 0; i < available; i++) {
            if ((resident[start + i * Short.BYTES] & 0x80) != 0) {
                return i + 1;
            }
        }
        return 0;
    }

    /**
     * Function aliases may share a start. The next distinct function start
     * bounds each scan; the last function has no independently supplied end.
     * This recovers structural boundaries, not instruction-slot ownership,
     * execution paths, or proof that all bytes in a range are code.
     */
    public static UsipPacketLayout recover(byte[] resident, Collection<Integer> functionStarts) {
        int[] ordered = functionStarts.stream().mapToInt(Integer::intValue).distinct().sorted().toArray();
        for (int start : ordered) {
            if (start < 0 || (start & 1) != 0 || start >= resident.length) {
                throw new IllegalArgumentException("Invalid USIP function start: " + start);
            }
        }
        return new UsipPacketLayout(resident, ordered);
    }

    public Boundary classify(int imageOffset) {
        if (imageOffset < 0 || (imageOffset & 1) != 0) {
            return Boundary.UNKNOWN;
        }
        int index = imageOffset / Short.BYTES;
        if (starts.get(index)) {
            return Boundary.START;
        }
        return covered.get(index) ? Boundary.INTERIOR : Boundary.UNKNOWN;
    }

    public Summary summary() {
        return summary;
    }
}
