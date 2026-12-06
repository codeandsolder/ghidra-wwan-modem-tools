package vnaolte.ghidra.unisoc;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/** Candidate discovery for firmware tables of absolute 32-bit MMIO address/value pairs. */
public final class MmioWriteTable {
    private static final long ADDRESS_LIMIT = 1L << 32;
    private static final int WORD = Integer.BYTES;
    private static final int RECORD = 2 * WORD;

    /** Half-open range of plausible MMIO target addresses. */
    public record Range(long start, long end) {
        public Range {
            if (start < 0 || end <= start || end > ADDRESS_LIMIT) {
                throw new IllegalArgumentException("Invalid MMIO address range");
            }
        }

        public boolean contains(long address) {
            return start <= address && address < end;
        }
    }

    /** A maximal run of address/value pairs, relative to the supplied buffer. */
    public record Candidate(int offset, int entries, int distinctTargets) {}

    private MmioWriteTable() {}

    /**
     * Scan both word-aligned record phases. Repeated, descending, and discontiguous targets are
     * permitted; device address ranges, target alignment, minimum length and minimum diversity
     * are supplied by the caller. A candidate is not proof of a table: literal pools can match.
     * Overlapping candidates are retained, and adjacent logical tables can form one maximal run.
     */
    public static List<Candidate> find(byte[] bytes, ByteOrder order, List<Range> ranges,
            int targetAlignment, int minEntries, int minDistinctTargets) {
        if (order == null || ranges.isEmpty() || targetAlignment < 1 ||
                (targetAlignment & (targetAlignment - 1)) != 0 || minEntries < 1 || minDistinctTargets < 1) {
            throw new IllegalArgumentException("Invalid MMIO table scan parameters");
        }
        var result = new ArrayList<Candidate>();
        var buffer = ByteBuffer.wrap(bytes).order(order);
        for (int phase = 0; phase < RECORD; phase += WORD) {
            scanPhase(buffer, ranges, targetAlignment, minEntries, minDistinctTargets, phase, result);
        }
        result.sort(Comparator.comparingInt(Candidate::offset));
        return List.copyOf(result);
    }

    private static void scanPhase(ByteBuffer buffer, List<Range> ranges, int alignment,
            int minEntries, int minDistinct, int phase, List<Candidate> result) {
        int start = phase;
        int entries = 0;
        Set<Long> targets = new HashSet<>();
        for (int offset = phase; offset <= buffer.limit() - RECORD; offset += RECORD) {
            long target = Integer.toUnsignedLong(buffer.getInt(offset));
            boolean valid = (target & (alignment - 1L)) == 0 && contains(ranges, target);
            if (valid) {
                if (entries == 0) {
                    start = offset;
                }
                entries++;
                targets.add(target);
            } else {
                append(result, start, entries, targets.size(), minEntries, minDistinct);
                entries = 0;
                targets.clear();
            }
        }
        append(result, start, entries, targets.size(), minEntries, minDistinct);
    }

    private static boolean contains(List<Range> ranges, long address) {
        for (Range range : ranges) {
            if (range.contains(address)) {
                return true;
            }
        }
        return false;
    }

    private static void append(List<Candidate> result, int start, int entries, int distinct,
            int minEntries, int minDistinct) {
        if (entries >= minEntries && distinct >= minDistinct) {
            result.add(new Candidate(start, entries, distinct));
        }
    }
}
