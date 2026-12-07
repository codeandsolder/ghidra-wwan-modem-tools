package mtk_mddb.core;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/** Indexed legacy LTED v2 DATAA, found in CATD archives predating RocksDB DATAI. */
public final class LegacyLted {
    private static final int PAGE_BYTES = 0x20000;
    private static final int PAGE_HEADER = 32;
    private static final int INDEX_ENTRY = 8;
    private static final int MAX_INPUT = 512 * 1024 * 1024;

    public record Section(int group, int slot, int offset, int length) {}
    public record Match(int group, int slot, int page, int record, int offset, String text) {}
    /** Parameter metadata words are preserved verbatim until their type encoding is understood. */
    public record TraceParameter(long flags, long typeCode, long extra, String typeName) {}
    public record TraceDefinition(long id, long moduleWord, String name, String format,
            long sizeWord, List<TraceParameter> parameters) {}
    private record Leaf(int start, int entries, int dataEnd) {}
    private record Slice(int start, int length) {}

    private final byte[] data;
    private final ByteBuffer view;
    private final List<Section> sections;

    private LegacyLted(byte[] data) throws IOException {
        this.data = data;
        view = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
        sections = parseDirectory();
    }

    public static LegacyLted open(Path path) throws IOException {
        if (Files.size(path) > MAX_INPUT) {
            throw new IOException("LTED input too large");
        }
        return decode(Files.readAllBytes(path));
    }

    public static LegacyLted decode(byte[] input) throws IOException {
        return new LegacyLted(tag(input, 0, "CATD") ? EdbArchive.decodeDataA(input) : input.clone());
    }

    public byte[] data() {
        return data.clone();
    }

    public List<Section> sections() {
        return sections;
    }

    private static boolean tag(byte[] bytes, int offset, String tag) {
        if (offset < 0 || offset > bytes.length - tag.length()) {
            return false;
        }
        for (int i = 0; i < tag.length(); i++) {
            if (bytes[offset + i] != tag.charAt(i)) {
                return false;
            }
        }
        return true;
    }

    private long word(int offset) {
        return Integer.toUnsignedLong(view.getInt(offset));
    }

    private List<Section> parseDirectory() throws IOException {
        if (data.length < 12 || !tag(data, 0, "LTED") || word(4) != 2) {
            throw new IOException("Expected LTED version 2");
        }
        long groups = word(8);
        if (groups == 0 || groups > (data.length - 12) / 4) {
            throw new IOException("Invalid LTED group count");
        }
        long directoryEnd = 12 + groups * 4;
        List<Section> result = new ArrayList<>();
        long expected = -1;
        for (int group = 0; group < groups; group++) {
            long header = word(12 + group * 4);
            if (header != directoryEnd || header > data.length - 8L
                    || !tag(data, (int) header, "HEAD")) {
                throw new IOException("Invalid LTED group directory at " + group);
            }
            long count = word((int) header + 4);
            if (count > (data.length - header - 8) / 8) {
                throw new IOException("Invalid LTED section count");
            }
            directoryEnd = header + 8 + count * 8;
            for (int slot = 0; slot < count; slot++) {
                int entry = (int) header + 8 + slot * 8;
                long offset = word(entry);
                long length = word(entry + 4);
                if (offset + length > data.length || (expected != -1 && offset != expected)) {
                    throw new IOException("Invalid or noncontiguous LTED section at " + group + ":" + slot);
                }
                expected = offset + length;
                if (length != 0) {
                    result.add(new Section(group, slot, (int) offset, (int) length));
                }
            }
        }
        if (result.isEmpty() || result.getFirst().offset() != directoryEnd || expected != data.length) {
            throw new IOException("LTED directory does not cover the payload");
        }
        return List.copyOf(result);
    }

    private Leaf leaf(Section section, int page) {
        int start = section.offset() + page * PAGE_BYTES;
        if (word(start) != (0xffff0000L | page) || word(start + 4) != 3) {
            return null;
        }
        long entries = word(start + 8);
        long end = word(start + 12);
        long free = word(start + 16);
        if (end < PAGE_HEADER || end + free + entries * INDEX_ENTRY != PAGE_BYTES) {
            return null;
        }
        return new Leaf(start, (int) entries, (int) end);
    }

    /**
     * Search local, NUL-terminated leaf values; preserve physical section/page/slot identity.
     * Indirect/deleted/negative offsets and binary values are not interpreted as text.
     */
    public List<Match> query(String needle, int limit) {
        if (needle.isBlank() || limit <= 0) {
            throw new IllegalArgumentException("Expected a nonempty query and positive limit");
        }
        String folded = needle.toLowerCase(Locale.ROOT);
        List<Match> result = new ArrayList<>();
        for (Section section : sections) {
            if (!paged(section)) {
                continue;
            }
            for (int page = 1; page < section.length() / PAGE_BYTES; page++) {
                Leaf leaf = leaf(section, page);
                if (leaf == null) {
                    continue;
                }
                for (int record = 0; record < leaf.entries(); record++) {
                    Slice slice = localRecord(leaf, record);
                    if (slice == null || slice.length() < 2) {
                        continue;
                    }
                    int at = slice.start();
                    int count = slice.length() - 1;
                    if (data[at + count] != 0 || !printable(at, count)) {
                        continue;
                    }
                    String value = new String(data, at, count, StandardCharsets.US_ASCII);
                    if (value.toLowerCase(Locale.ROOT).contains(folded)) {
                        result.add(new Match(section.group(), section.slot(), page, record, at, value));
                        if (result.size() == limit) {
                            return List.copyOf(result);
                        }
                    }
                }
            }
        }
        return List.copyOf(result);
    }

    private Slice localRecord(Leaf leaf, int record) {
        if (record < 0 || record >= leaf.entries()) {
            return null;
        }
        int entry = leaf.start() + PAGE_BYTES - (record + 1) * INDEX_ENTRY;
        long offset = word(entry);
        long length = word(entry + 4);
        if (offset < PAGE_HEADER || length == 0 || offset + length > leaf.dataEnd()) {
            return null;
        }
        return new Slice(leaf.start() + (int) offset, (int) length);
    }

    private Section section(int group, int slot) {
        return sections.stream().filter(s -> s.group() == group && s.slot() == slot)
            .findFirst().orElse(null);
    }

    private boolean paged(Section section) {
        return section != null && section.length() >= PAGE_BYTES
            && section.length() % PAGE_BYTES == 0 && word(section.offset()) == 0xffff0000L
            && word(section.offset() + 4) == 1;
    }

    private Slice reference(Section section, int pointer) throws IOException {
        int page = Short.toUnsignedInt(view.getShort(pointer));
        int record = Short.toUnsignedInt(view.getShort(pointer + 2));
        if (!paged(section) || page >= section.length() / PAGE_BYTES) {
            throw new IOException("Invalid LTED trace page reference");
        }
        Leaf target = leaf(section, page);
        Slice slice = target == null ? null : localRecord(target, record);
        if (slice == null) {
            throw new IOException("Unresolved LTED trace reference " + page + ":" + record);
        }
        return slice;
    }

    private String traceString(Section strings, int pointer) throws IOException {
        Slice value = reference(strings, pointer);
        if (data[value.start() + value.length() - 1] != 0) {
            throw new IOException("Unterminated LTED trace string");
        }
        return new String(data, value.start(), value.length() - 1, StandardCharsets.UTF_8);
    }

    /**
     * Resolve the observed group-12 trace schema: definition, parameter, string,
     * and parameter-list tables. An empty query enumerates all definitions.
     */
    public List<TraceDefinition> traces(String needle, int limit) throws IOException {
        if (limit <= 0) {
            throw new IllegalArgumentException("Expected positive trace limit");
        }
        Section defs = section(12, 0);
        Section params = section(12, 1);
        Section strings = section(12, 4);
        Section lists = section(12, 5);
        if (!paged(defs)) {
            return List.of();
        }
        String folded = needle.toLowerCase(Locale.ROOT);
        List<TraceDefinition> result = new ArrayList<>();
        for (int page = 1; page < defs.length() / PAGE_BYTES; page++) {
            Leaf leaf = leaf(defs, page);
            if (leaf == null) {
                continue;
            }
            for (int record = 0; record < leaf.entries(); record++) {
                Slice def = localRecord(leaf, record);
                if (def == null) {
                    continue;
                }
                if (def.length() != 64) {
                    throw new IOException("Unsupported LTED trace definition record size");
                }
                int at = def.start();
                String name = traceString(strings, at + 8);
                String format = traceString(strings, at + 16);
                long count = word(at + 28);
                List<TraceParameter> descriptors = new ArrayList<>();
                if (count != 0) {
                    Slice list = reference(lists, at + 32);
                    if (list.length() != count * 8) {
                        throw new IOException("LTED trace parameter-list length disagrees with count");
                    }
                    for (int i = 0; i < count; i++) {
                        Slice param = reference(params, list.start() + i * 8);
                        if (param.length() != 20) {
                            throw new IOException("Unsupported LTED trace parameter descriptor size");
                        }
                        int p = param.start();
                        descriptors.add(new TraceParameter(word(p), word(p + 4), word(p + 8),
                            traceString(strings, p + 12)));
                    }
                }
                if (name.toLowerCase(Locale.ROOT).contains(folded)
                        || format.toLowerCase(Locale.ROOT).contains(folded)
                        || descriptors.stream().anyMatch(d -> d.typeName().toLowerCase(Locale.ROOT)
                            .contains(folded))) {
                    result.add(new TraceDefinition(word(at), word(at + 4), name, format,
                        word(at + 24), List.copyOf(descriptors)));
                    if (result.size() == limit) {
                        return List.copyOf(result);
                    }
                }
            }
        }
        return List.copyOf(result);
    }

    private boolean printable(int offset, int length) {
        for (int i = offset; i < offset + length; i++) {
            int value = Byte.toUnsignedInt(data[i]);
            if ((value < 32 && value != 9 && value != 10 && value != 13) || value > 126) {
                return false;
            }
        }
        return true;
    }
}
