package mtk_mddb.core;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/** MediaTek SSPM PT image directory, optionally in a named MTK partition wrapper. */
public final class SspmFirmware {
    public static final int DM = 0;
    public static final int PM = 1;
    public static final int CPM = 3;
    public static final int XFILE = 99;
    public static final int VECTOR_BYTES = 0x80;
    public static final int MT6761_CPM_ADDRESS = 0x16000;
    private static final long PT_MAGIC = 0x58901690L;
    private static final long MTK_MAGIC = 0x58881688L;
    private static final long EXT_MAGIC = 0x58891689L;
    private static final int PT_HEADER = 24;
    private static final int WRAPPER_HEADER = 512;

    public record Section(int id, int offset, int length) {}
    public record Vector(int address, int target) {}
    public record Image(List<Section> sections, int trailerOffset, int payloadEnd) {
        public Image {
            sections = List.copyOf(sections);
        }
        public Section section(int id) {
            return sections.stream().filter(s -> s.id() == id).findFirst().orElseThrow(
                () -> new IllegalArgumentException("Missing SSPM section " + id));
        }
    }

    private SspmFirmware() {}

    private static long u32(ByteBuffer b, int offset) {
        return Integer.toUnsignedLong(b.getInt(offset));
    }

    public static Image parse(byte[] source) {
        ByteBuffer b = ByteBuffer.wrap(source).order(ByteOrder.LITTLE_ENDIAN);
        int start = 0;
        int end = source.length;
        if (source.length >= WRAPPER_HEADER && u32(b, 0) == MTK_MAGIC) {
            byte[] name = "tinysys-sspm".getBytes(StandardCharsets.US_ASCII);
            if (!Arrays.equals(source, 8, 8 + name.length, name, 0, name.length)
                    || source[8 + name.length] != 0 || u32(b, 48) != EXT_MAGIC) {
                throw new IllegalArgumentException("Not a named SSPM MTK image");
            }
            long header = u32(b, 52);
            long length = u32(b, 4);
            if (header < WRAPPER_HEADER || header > source.length
                    || length > source.length - header) {
                throw new IllegalArgumentException("Invalid SSPM MTK payload extent");
            }
            start = (int) header;
            end = (int) (header + length);
        }
        List<Section> sections = new ArrayList<>();
        Set<Integer> ids = new HashSet<>();
        int cursor = start;
        while (cursor <= end - PT_HEADER && u32(b, cursor) == PT_MAGIC) {
            long header = u32(b, cursor + 4);
            long length = u32(b, cursor + 8);
            long alignment = u32(b, cursor + 12);
            int id = b.getInt(cursor + 16);
            if (header < PT_HEADER || header > end - cursor || alignment == 0
                    || (alignment & (alignment - 1)) != 0 || id < 0 || !ids.add(id)) {
                throw new IllegalArgumentException("Invalid or duplicate SSPM PT header");
            }
            long data = cursor + header;
            long aligned = (length + alignment - 1) & -alignment;
            if (aligned > end - data) {
                throw new IllegalArgumentException("Truncated SSPM PT section");
            }
            sections.add(new Section(id, (int) data, (int) length));
            cursor = (int) (data + aligned);
        }
        if (cursor > end - 3 || source[cursor] != 'E'
                || source[cursor + 1] != 'N' || source[cursor + 2] != 'D'
                || !ids.containsAll(Set.of(DM, PM, XFILE))) {
            throw new IllegalArgumentException("Missing SSPM sections or END marker");
        }
        return new Image(sections, cursor, end);
    }

    public static byte[] extract(byte[] source, Section section) {
        if (section.offset() < 0 || section.length() < 0 || section.offset() > source.length
                || section.length() > source.length - section.offset()) {
            throw new IllegalArgumentException("Invalid SSPM section extent");
        }
        return Arrays.copyOfRange(source, section.offset(),
            Math.addExact(section.offset(), section.length()));
    }

    /**
     * Recognize the MT6761-style MD32 program: 32 big-endian PC-relative branch
     * instructions, with targets in the resident program. The modem MD32 vector
     * format instead consists of bare halfword indices.
     */
    public static List<Vector> vectors(byte[] program) {
        if (program.length <= VECTOR_BYTES || (program.length & 1) != 0) {
            throw new IllegalArgumentException("Invalid SSPM MD32 program length");
        }
        ByteBuffer code = ByteBuffer.wrap(program).order(ByteOrder.BIG_ENDIAN);
        List<Vector> result = new ArrayList<>();
        for (int address = 0; address < VECTOR_BYTES; address += 4) {
            int instruction = code.getInt(address);
            if ((instruction & 0xffe00000) != 0x1e000000) {
                throw new IllegalArgumentException("Not an SSPM MD32 branch-vector table");
            }
            int target = address + ((instruction << 11) >> 11) * 2;
            if (target < VECTOR_BYTES || target >= program.length) {
                throw new IllegalArgumentException("SSPM vector outside resident program");
            }
            result.add(new Vector(address, target));
        }
        return List.copyOf(result);
    }

    /** Validate the fixed address map used by the MT6761 SSPM preloader. */
    public static void validateMt6761(byte[] source, Image image) {
        Section pm = image.section(PM);
        Section dm = image.section(DM);
        if ((long) pm.length() + dm.length() > MT6761_CPM_ADDRESS) {
            throw new IllegalArgumentException("SSPM resident program/data exceed TCM");
        }
        for (Section section : image.sections()) {
            if (section.id() == CPM && ((section.length() & 1) != 0
                    || section.length() > 0x20000)) {
                throw new IllegalArgumentException("Invalid SSPM CPM section");
            }
        }
        vectors(extract(source, pm));
    }
}
