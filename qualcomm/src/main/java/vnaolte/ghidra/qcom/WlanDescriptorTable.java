package vnaolte.ghidra.qcom;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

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
    private static final int EMBEDDED_MIN_RECORDS = 64;
    private static final int EMBEDDED_MIN_SOURCES = 4;
    private static final int EMBEDDED_MAX_ARGUMENTS = 64;
    private static final int EMBEDDED_MAX_SOURCE_LINE = 1_000_000;
    private static final int EMBEDDED_MAX_STRING_BYTES = 16 * 1024;
    private static final Pattern SOURCE_NAME = Pattern.compile(
        "[A-Za-z0-9_./+ -]+\\.(?:c|cc|cpp|cxx|h|hpp)", Pattern.CASE_INSENSITIVE);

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
            long sourcePointer, long sourceLine, long ordinal, String source, String format,
            Optional<String> argumentTypes) {}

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
                    if (!matches(anchor, first.line(), memory, ranges, string)) {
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
            if (!matches(descriptor, entry.line(), memory, ranges, string)) {
                return List.of();
            }
            descriptors.add(descriptor);
        }
        return descriptors;
    }

    private static Descriptor descriptor(byte[] bytes, int offset, long address,
            WlanDebugDictionary.Entry entry) {
        return new Descriptor(address, word(bytes, offset), word(bytes, offset + 4),
            word(bytes, offset + 8), word(bytes, offset + 12),
            entry.id(), entry.source(), entry.format(), Optional.of(entry.argumentTypes()));
    }

    private static long word(byte[] bytes, int offset) {
        return Byte.toUnsignedLong(bytes[offset])
            | Byte.toUnsignedLong(bytes[offset + 1]) << 8
            | Byte.toUnsignedLong(bytes[offset + 2]) << 16
            | Byte.toUnsignedLong(bytes[offset + 3]) << 24;
    }

    private static boolean matches(Descriptor descriptor, long sourceLine, Memory memory,
            List<Range> ranges, byte[] buffer) throws IOException {
        return descriptor.sourceLine() == sourceLine
            && matchesCString(descriptor.sourcePointer(), descriptor.source(), false,
                memory, ranges, buffer)
            && matchesCString(descriptor.formatPointer(), descriptor.format(), true,
                memory, ranges, buffer);
    }

    /**
     * Recover structural candidates when no Data.msc exists. Every 16-byte
     * record must fill an entire file-backed read-only range and resolve to a
     * plausible source name and complete UTF-8 format. Array ordinals are
     * inferred, not independently validated diagnostic IDs. No argument type
     * string or dictionary version is manufactured.
     */
    public static List<Table> locateEmbedded(Memory memory, List<Range> fileBackedReadOnly)
            throws IOException {
        List<Table> tables = new ArrayList<>();
        List<Range> ranges = List.copyOf(memory.ranges());
        byte[] record = new byte[RECORD_SIZE];
        byte[] string = new byte[EMBEDDED_MAX_STRING_BYTES];
        for (Range range : fileBackedReadOnly) {
            if (range.start() % ALIGNMENT != 0 || range.length() % RECORD_SIZE != 0
                    || range.length() / RECORD_SIZE < EMBEDDED_MIN_RECORDS
                    || ranges.stream().noneMatch(r -> range.start() >= r.start()
                        && range.end() <= r.end())) {
                continue;
            }
            List<Descriptor> descriptors = new ArrayList<>();
            Set<String> sources = new HashSet<>();
            Map<Long, Optional<String>> strings = new HashMap<>();
            for (long offset = 0; offset < range.length(); offset += RECORD_SIZE) {
                long address = range.start() + offset;
                memory.read(address, record, RECORD_SIZE);
                long formatPointer = word(record, 0);
                long argumentCount = word(record, 4);
                long sourcePointer = word(record, 8);
                long sourceLine = word(record, 12);
                if (argumentCount > EMBEDDED_MAX_ARGUMENTS || sourceLine == 0
                        || sourceLine > EMBEDDED_MAX_SOURCE_LINE) {
                    break;
                }
                Optional<String> source = cachedCString(sourcePointer, memory, ranges,
                    string, strings);
                if (source.isEmpty() || !SOURCE_NAME.matcher(source.get()).matches()) {
                    break;
                }
                Optional<String> format = cachedCString(formatPointer, memory, ranges,
                    string, strings);
                if (format.isEmpty()) {
                    break;
                }
                sources.add(source.get());
                descriptors.add(new Descriptor(address, formatPointer, argumentCount,
                    sourcePointer, sourceLine, offset / RECORD_SIZE, source.get(),
                    WlanDebugDictionary.normalize(format.get()), Optional.empty()));
            }
            if (descriptors.size() == range.length() / RECORD_SIZE
                    && sources.size() >= EMBEDDED_MIN_SOURCES) {
                tables.add(new Table(range.start(), descriptors));
            }
        }
        return List.copyOf(tables);
    }

    private static Optional<String> cachedCString(long address, Memory memory,
            List<Range> ranges, byte[] buffer, Map<Long, Optional<String>> cache)
            throws IOException {
        Optional<String> result = cache.get(address);
        if (result == null) {
            result = readCString(address, memory, ranges, buffer);
            cache.put(address, result);
        }
        return result;
    }

    private static Optional<String> readCString(long address, Memory memory,
            List<Range> ranges, byte[] buffer) throws IOException {
        Range range = ranges.stream().filter(r -> address >= r.start() && address < r.end())
            .findFirst().orElse(null);
        if (range == null) {
            return Optional.empty();
        }
        // Fixed-size memory reads; a missing terminator fails closed.
        int length = (int) Math.min(buffer.length, range.end() - address);
        memory.read(address, buffer, length);
        for (int i = 0; i < length; i++) {
            if (buffer[i] == 0) {
                try {
                    String value = StandardCharsets.UTF_8.newDecoder()
                        .decode(ByteBuffer.wrap(buffer, 0, i)).toString();
                    if (value.codePoints().anyMatch(c -> Character.isISOControl(c)
                            && c != '\r' && c != '\n' && c != '\t')) {
                        return Optional.empty();
                    }
                    return Optional.of(value);
                } catch (CharacterCodingException exception) {
                    return Optional.empty();
                }
            }
        }
        return Optional.empty();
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
