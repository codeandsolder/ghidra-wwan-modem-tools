package vnaolte.ghidra.unisoc;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.Charset;
import java.util.ArrayList;
import java.util.List;

/** Source/line/format records in the PE32 MTC debug-information DLL.
 * No execution of the DLL is required; all addresses are preferred-image VAs.
 */
public final class MtcTraceDictionary {
    private static final long GROUP_MASK = 0xffc00000L;
    private static final int GROUP_MARKER = 254;
    private static final int ROW_SIZE = 20;
    private static final int MAX_STRING_BYTES = 65536;
    private static final long U32_LIMIT = 1L << 32;

    public record Entry(long id, String group, String format, int flags, String source, long line) {}
    public record Table(int fileOffset, int endOffset, List<Entry> entries) {
        public Table {
            entries = List.copyOf(entries);
        }
    }

    private record Section(long rva, long virtualSize, int rawOffset, int rawSize) {}
    private record Row(long id, long format, long flags, long source, long line) {}
    private record Pe(byte[] bytes, ByteBuffer buffer, long base, List<Section> sections) {
        String string(long va, Charset charset) throws IOException {
            long rva = va - base;
            for (Section section : sections) {
                long delta = rva - section.rva();
                if (delta < 0 || delta >= Math.max(section.virtualSize(), section.rawSize())) {
                    continue;
                }
                if (delta >= section.rawSize()) {
                    // A pointer into the mapped zero-initialized section tail is an empty C string.
                    return "";
                }
                int start = section.rawOffset() + (int) delta;
                int end = (int) Math.min((long) section.rawOffset() + section.rawSize(),
                    (long) start + MAX_STRING_BYTES);
                int cursor = start;
                while (cursor < end && bytes[cursor] != 0) {
                    cursor++;
                }
                if (cursor == end && (cursor != section.rawOffset() + section.rawSize() ||
                        section.virtualSize() <= section.rawSize())) {
                    throw new IOException("Unterminated MTC string");
                }
                return new String(bytes, start, cursor - start, charset);
            }
            throw new IOException("MTC string VA outside PE sections: " + Long.toHexString(va));
        }
    }

    private MtcTraceDictionary() {}

    private static long u32(ByteBuffer b, int offset) {
        return Integer.toUnsignedLong(b.getInt(offset));
    }

    private static void range(long offset, long size, long limit) throws IOException {
        if (offset < 0 || size < 0 || offset > limit || size > limit - offset) {
            throw new IOException("Invalid PE or MTC range");
        }
    }

    private static Pe pe(byte[] bytes) throws IOException {
        ByteBuffer b = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        range(0, 64, bytes.length);
        if (Short.toUnsignedInt(b.getShort(0)) != 0x5a4d) {
            throw new IOException("Not an MZ image");
        }
        long header = u32(b, 0x3c);
        range(header, 24, bytes.length);
        int p = (int) header;
        if (b.getInt(p) != 0x4550) {
            throw new IOException("Missing PE signature");
        }
        int count = Short.toUnsignedInt(b.getShort(p + 6));
        int optional = Short.toUnsignedInt(b.getShort(p + 20));
        range(header + 24, optional + (long) count * 40, bytes.length);
        if (optional < 32 || count == 0 || b.getShort(p + 24) != 0x10b) {
            throw new IOException("Expected PE32 optional header");
        }
        long base = u32(b, p + 52);
        int table = p + 24 + optional;
        List<Section> sections = new ArrayList<>();
        for (int i = 0; i < count; i++) {
            int s = table + i * 40;
            long virtual = u32(b, s + 8);
            long rva = u32(b, s + 12);
            long size = u32(b, s + 16);
            long raw = u32(b, s + 20);
            range(raw, size, bytes.length);
            range(base + rva, Math.max(virtual, size), U32_LIMIT);
            var section = new Section(rva, virtual, (int) raw, (int) size);
            for (Section existing : sections) {
                if (rva < existing.rva() + Math.max(existing.virtualSize(), existing.rawSize()) &&
                        existing.rva() < rva + Math.max(virtual, size)) {
                    throw new IOException("Overlapping PE virtual sections");
                }
            }
            sections.add(section);
        }
        return new Pe(bytes, b, base, List.copyOf(sections));
    }

    private static Row row(ByteBuffer b, int offset) {
        return new Row(u32(b, offset), u32(b, offset + 4), u32(b, offset + 8),
            u32(b, offset + 12), u32(b, offset + 16));
    }

    private static boolean groupMarker(Row r) {
        return r.flags() == GROUP_MARKER && r.id() != 0 &&
            (r.id() & GROUP_MASK) == r.id() && r.line() == 0;
    }

    private static Entry entry(Pe pe, Row r, Entry previous, Charset charset) throws IOException {
        String format = pe.string(r.format(), charset);
        String source = pe.string(r.source(), charset);
        if (groupMarker(r)) {
            if (format.isBlank() || !source.isEmpty() ||
                    (previous != null && r.id() <= previous.id())) {
                throw new IOException("Invalid MTC group marker");
            }
            return new Entry(r.id(), format, format, GROUP_MARKER, source, 0);
        }
        if (previous == null || r.id() != previous.id() + 1 ||
                (r.id() & GROUP_MASK) != (previous.id() & GROUP_MASK) || r.flags() > 1) {
            throw new IOException("Invalid MTC record sequence");
        }
        return new Entry(r.id(), previous.group(), format, (int) r.flags(), source, r.line());
    }

    /** Parse an independently identified extent, rejecting every malformed row. */
    public static Table read(byte[] image, int offset, int count, Charset charset) throws IOException {
        Pe pe = pe(image);
        if (count <= 0) {
            throw new IOException("Empty MTC table");
        }
        range(offset, (long) count * ROW_SIZE, image.length);
        int end = (int) (offset + (long) count * ROW_SIZE);
        List<Entry> entries = new ArrayList<>();
        Entry previous = null;
        for (int p = offset; p < end; p += ROW_SIZE) {
            previous = entry(pe, row(pe.buffer(), p), previous, charset);
            entries.add(previous);
        }
        return new Table(offset, end, entries);
    }

    /**
     * Discover contiguous table candidates in file-backed PE sections. Require
     * multiple group markers with at least one entry each; return separate
     * candidates rather than guessing which is the intended dictionary.
     */
    public static List<Table> locate(byte[] image, Charset charset) throws IOException {
        Pe pe = pe(image);
        List<Table> tables = new ArrayList<>();
        for (Section section : pe.sections()) {
            int end = section.rawOffset() + section.rawSize();
            int p = section.rawOffset();
            while (p <= end - ROW_SIZE) {
                if (u32(pe.buffer(), p + 8) != GROUP_MARKER ||
                        !groupMarker(row(pe.buffer(), p))) {
                    p += 4;
                    continue;
                }
                List<Entry> entries = new ArrayList<>();
                Entry previous = null;
                int cursor = p;
                int groupsWithRecords = 0;
                for (; cursor <= end - ROW_SIZE; cursor += ROW_SIZE) {
                    Row current = row(pe.buffer(), cursor);
                    try {
                        Entry next = entry(pe, current, previous, charset);
                        if (next.flags() != GROUP_MARKER && previous != null &&
                                previous.flags() == GROUP_MARKER) {
                            groupsWithRecords++;
                        }
                        entries.add(next);
                        previous = next;
                    } catch (IOException invalid) {
                        break;
                    }
                }
                if (groupsWithRecords >= 2) {
                    tables.add(new Table(p, cursor, entries));
                    p = cursor;
                } else {
                    p += 4;
                }
            }
        }
        return List.copyOf(tables);
    }
}
