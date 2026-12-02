package vnaolte.ghidra.qcom;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

/**
 * Locates Qualcomm WLAN 32-bit diagnostic descriptor arrays. The Data.msc
 * record ID is the array index; source, line and format must independently
 * match every dictionary entry before a table is accepted.
 */
public final class WlanDescriptorTable {
    private static final int RECORD_SIZE = 16;
    private static final int ALIGNMENT = 4;
    private static final int SCAN_STARTS = 16 * 1024;
    private static final int STRING_CHUNK = 256;
    private static final long ADDRESS_LIMIT = 1L << 32;

    public record Range(long start, long length) {
        public Range {
            if (start < 0 || length < 0 || start > ADDRESS_LIMIT
                    || length > ADDRESS_LIMIT - start) {
                throw new IllegalArgumentException("Invalid 32-bit memory range");
            }
        }

        public long end() {
            return start + length;
        }
    }

    /** Initialized, non-overlapping ranges in one 32-bit address space. */
    public interface Memory {
        List<Range> ranges();

        void read(long address, byte[] bytes, int length) throws IOException;
    }

    public record Descriptor(long address, long formatPointer, long argumentCount,
            long sourcePointer, long sourceLine, WlanDebugDictionary.Entry entry) {}

    public record Table(long base, List<Descriptor> descriptors) {
        public Table {
            descriptors = List.copyOf(descriptors);
        }
    }

    private WlanDescriptorTable() {}

    public static List<Table> locate(WlanDebugDictionary dictionary, Memory memory)
            throws IOException {
        List<WlanDebugDictionary.Entry> entries = dictionary.entries().stream()
            .sorted(Comparator.comparingLong(WlanDebugDictionary.Entry::id)).toList();
        WlanDebugDictionary.Entry first = entries.getFirst();
        long lastId = entries.getLast().id();
        if (lastId >= ADDRESS_LIMIT / RECORD_SIZE) {
            return List.of();
        }
        long extent = (lastId + 1) * RECORD_SIZE;
        List<Range> ranges = List.copyOf(memory.ranges());
        List<Table> tables = new ArrayList<>();
        byte[] scan = new byte[(SCAN_STARTS - 1) * ALIGNMENT + RECORD_SIZE];
        byte[] record = new byte[RECORD_SIZE];
        byte[] string = new byte[STRING_CHUNK];
        for (Range range : ranges) {
            long base = (range.start() + ALIGNMENT - 1) & -ALIGNMENT;
            long lastBase = range.end() - extent;
            while (base <= lastBase) {
                int starts = (int) Math.min(SCAN_STARTS,
                    (lastBase - base) / ALIGNMENT + 1);
                int length = (starts - 1) * ALIGNMENT + RECORD_SIZE;
                memory.read(base + first.id() * RECORD_SIZE, scan, length);
                for (int i = 0; i < starts; i++) {
                    int offset = i * ALIGNMENT;
                    if (word(scan, offset + 12) != first.line()) {
                        continue;
                    }
                    long candidate = base + offset;
                    Descriptor anchor = descriptor(scan, offset,
                        candidate + first.id() * RECORD_SIZE, first);
                    if (!matches(anchor, memory, ranges, string)) {
                        continue;
                    }
                    List<Descriptor> descriptors = validate(candidate, entries,
                        memory, ranges, record, string);
                    if (!descriptors.isEmpty()) {
                        tables.add(new Table(candidate, descriptors));
                    }
                }
                base += (long) starts * ALIGNMENT;
            }
        }
        return List.copyOf(tables);
    }

    private static List<Descriptor> validate(long base,
            List<WlanDebugDictionary.Entry> entries, Memory memory, List<Range> ranges,
            byte[] record, byte[] string) throws IOException {
        List<Descriptor> descriptors = new ArrayList<>();
        for (WlanDebugDictionary.Entry entry : entries) {
            long address = base + entry.id() * RECORD_SIZE;
            memory.read(address, record, RECORD_SIZE);
            Descriptor descriptor = descriptor(record, 0, address, entry);
            if (!matches(descriptor, memory, ranges, string)) {
                return List.of();
            }
            descriptors.add(descriptor);
        }
        return descriptors;
    }

    private static Descriptor descriptor(byte[] bytes, int offset, long address,
            WlanDebugDictionary.Entry entry) {
        return new Descriptor(address, word(bytes, offset), word(bytes, offset + 4),
            word(bytes, offset + 8), word(bytes, offset + 12), entry);
    }

    private static long word(byte[] bytes, int offset) {
        return Byte.toUnsignedLong(bytes[offset])
            | Byte.toUnsignedLong(bytes[offset + 1]) << 8
            | Byte.toUnsignedLong(bytes[offset + 2]) << 16
            | Byte.toUnsignedLong(bytes[offset + 3]) << 24;
    }

    private static boolean matches(Descriptor descriptor, Memory memory,
            List<Range> ranges, byte[] buffer) throws IOException {
        WlanDebugDictionary.Entry entry = descriptor.entry();
        return descriptor.sourceLine() == entry.line()
            && matchesCString(descriptor.sourcePointer(), entry.source(), false,
                memory, ranges, buffer)
            && matchesCString(descriptor.formatPointer(), entry.format(), true,
                memory, ranges, buffer);
    }

    /**
     * Match a complete UTF-8 C string. Formats ignore outer ASCII whitespace
     * and normalize CRLF/CR to LF; source file names must match exactly.
     * Memory and temporary allocation are bounded even for corrupt pointers.
     */
    private static boolean matchesCString(long address, String value, boolean format,
            Memory memory, List<Range> ranges, byte[] buffer) throws IOException {
        Range range = ranges.stream().filter(r -> address >= r.start() && address < r.end())
            .findFirst().orElse(null);
        if (range == null) {
            return false;
        }
        String text = format ? WlanDebugDictionary.normalize(value) : value;
        byte[] expected = text.getBytes(StandardCharsets.UTF_8);
        int matched = 0;
        boolean previousCr = false;
        boolean started = false;
        long cursor = address;
        while (cursor < range.end()) {
            int length = (int) Math.min(buffer.length, range.end() - cursor);
            memory.read(cursor, buffer, length);
            for (int i = 0; i < length; i++) {
                int raw = Byte.toUnsignedInt(buffer[i]);
                if (raw == 0) {
                    return matched == expected.length;
                }
                if (format && raw == '\n' && previousCr) {
                    previousCr = false;
                    continue;
                }
                previousCr = format && raw == '\r';
                int normalized = previousCr ? '\n' : raw;
                if (format && (!started || matched == expected.length)
                        && normalized <= 0x20) {
                    continue;
                }
                started = true;
                if (matched >= expected.length
                        || normalized != Byte.toUnsignedInt(expected[matched])) {
                    return false;
                }
                matched++;
            }
            cursor += length;
        }
        return false;
    }
}
