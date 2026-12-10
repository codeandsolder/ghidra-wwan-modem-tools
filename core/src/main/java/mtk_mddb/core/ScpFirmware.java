package mtk_mddb.core;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.TreeMap;

/** MT6761-family Cortex-M4 SCP partition and linker-overlay metadata. */
public final class ScpFirmware {
    public static final int TCM_SIZE = 0x40000;
    public static final int MAIN_BASE = 0x800;
    private static final int MAGIC = 0x58881688;
    private static final int EXT_MAGIC = 0x58891689;
    public static final int HEADER_SIZE = 512;
    private static final String BOOT_NAME = "tinysys-loader-CM4_A";
    private static final String MAIN_NAME = "tinysys-scp-CM4_A";

    public record Payload(int offset, int length, int base) {}
    public record Vector(int index, int target) {}
    public record Overlay(String name, int slot, int loadAddress, int address,
                          int length, int entry) {}
    public record Image(Optional<Payload> bootstrap, Payload main) {}
    private record Descriptor(String name, int slot, int start, int end, int entry) {}

    private ScpFirmware() {}

    private static ByteBuffer little(byte[] source) {
        return ByteBuffer.wrap(source).order(ByteOrder.LITTLE_ENDIAN);
    }

    private static boolean nameMatches(byte[] source, int offset, String name) {
        byte[] expected = name.getBytes(StandardCharsets.US_ASCII);
        return Arrays.equals(source, offset, offset + expected.length, expected, 0, expected.length)
            && source[offset + expected.length] == 0;
    }

    private static Payload payload(byte[] source, ByteBuffer words, int offset, int base) {
        long header = Integer.toUnsignedLong(words.getInt(offset + 52));
        long length = Integer.toUnsignedLong(words.getInt(offset + 4));
        if (words.getInt(offset + 48) != EXT_MAGIC || header < HEADER_SIZE
                || header > source.length - offset || length < 64
                || length > source.length - offset - header
                || (base == 0 && length > MAIN_BASE)) {
            throw new IllegalArgumentException("Invalid SCP partition extent");
        }
        var result = new Payload((int) (offset + header), (int) length, base);
        vectors(extract(source, result), base);
        return result;
    }

    /** Cheap structural gate shared by the loader and full parser. */
    public static boolean matchesHeader(byte[] prefix) {
        return prefix.length >= HEADER_SIZE && little(prefix).getInt(0) == MAGIC
            && (nameMatches(prefix, 8, MAIN_NAME) || nameMatches(prefix, 8, BOOT_NAME));
    }

    /** Accept the named main wrapper alone or the complete signed multi-image partition. */
    public static Image parse(byte[] source) {
        if (!matchesHeader(source)) {
            throw new IllegalArgumentException("Not a named MediaTek SCP partition");
        }
        var words = little(source);
        if (nameMatches(source, 8, MAIN_NAME)) {
            return new Image(Optional.empty(), payload(source, words, 0, MAIN_BASE));
        }
        var bootstrap = payload(source, words, 0, 0);
        Payload main = null;
        int cursor = (bootstrap.offset() + bootstrap.length() + 3) & ~3;
        while (cursor <= source.length - HEADER_SIZE) {
            if (words.getInt(cursor) == MAGIC && nameMatches(source, cursor + 8, MAIN_NAME)) {
                if (main != null) {
                    throw new IllegalArgumentException("Ambiguous SCP main image");
                }
                main = payload(source, words, cursor, MAIN_BASE);
                cursor = (main.offset() + main.length() + 3) & ~3;
            } else {
                cursor += 4;
            }
        }
        if (main == null) {
            throw new IllegalArgumentException("Missing SCP main image");
        }
        return new Image(Optional.of(bootstrap), main);
    }

    public static byte[] extract(byte[] source, Payload payload) {
        if (payload.offset() < 0 || payload.length() < 0 || payload.offset() > source.length
                || payload.length() > source.length - payload.offset()) {
            throw new IllegalArgumentException("Invalid SCP payload extent");
        }
        return Arrays.copyOfRange(source, payload.offset(), payload.offset() + payload.length());
    }

    public static List<Vector> vectors(byte[] image, int base) {
        if (image.length < 64 || base < 0 || base >= TCM_SIZE) {
            throw new IllegalArgumentException("Invalid SCP vector image");
        }
        var words = little(image);
        int limit = base + Math.min(image.length, TCM_SIZE - base);
        int stack = words.getInt(0);
        if (stack <= base || stack > TCM_SIZE || (stack & 7) != 0
                || !validEntry(words.getInt(4), base + 64, limit)) {
            throw new IllegalArgumentException("Invalid SCP stack or reset vector");
        }
        List<Vector> vectors = new ArrayList<>();
        int firstCode = limit;
        for (int i = 1; i < Math.min(256, image.length / 4) && base + i * 4 < firstCode; i++) {
            int value = words.getInt(i * 4);
            if (value == 0) {
                continue;
            }
            if (!validEntry(value, base + 64, limit)) {
                break;
            }
            firstCode = Math.min(firstCode, value & ~1);
            vectors.add(new Vector(i, value & ~1));
        }
        return List.copyOf(vectors);
    }

    private static boolean validEntry(int value, int lower, int upper) {
        return (value & 1) != 0 && (value & ~1) >= lower && (value & ~1) < upper;
    }

    private static int half(ByteBuffer words, int offset) {
        return Short.toUnsignedInt(words.getShort(offset));
    }

    /** Decode Thumb-1 LDR literal into a specific register, or return -1. */
    private static int literal(ByteBuffer words, int offset, int register, int resident) {
        if (offset < 0 || offset > resident - 2) {
            return -1;
        }
        int insn = half(words, offset);
        if ((insn & 0xff00) != (0x4800 | register << 8)) {
            return -1;
        }
        int target = ((offset + 4) & ~3) + ((insn & 255) << 2);
        return target <= resident - 4 ? words.getInt(target) : -1;
    }

    private static String asciiName(byte[] image, int address, int resident) {
        int start = address - MAIN_BASE;
        if (start < 0 || start >= resident) {
            return "";
        }
        int end = start;
        while (end < resident && end - start < 64) {
            int c = image[end] & 255;
            if (c == 0) {
                return end == start ? "" : new String(image, start, end - start, StandardCharsets.US_ASCII);
            }
            if (!(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
                    || c >= '0' && c <= '9' || c == '_' || c == '-')) {
                return "";
            }
            end++;
        }
        return "";
    }

    /**
     * Recover the MT6761 GCC sensor-overlay initializer pattern. Descriptor fields are
     * dynamically filled by Thumb literal loads and stores, not stored in the image.
     * Require an initialized same-slot resident fallback to prove the shared VMA,
     * and complete, contiguous coverage of the nonzero extended image. Unknown layouts
     * intentionally yield no executable overlays, preserving the storage bytes instead.
     */
    public static List<Overlay> overlays(byte[] image) {
        int resident = Math.min(image.length, TCM_SIZE - MAIN_BASE);
        if (image.length <= resident) {
            return List.of();
        }
        var words = little(image);
        var descriptors = new TreeMap<Integer, Descriptor>();
        for (int p = 4; p <= resident - 10; p += 2) {
            // STR r2,[r3,#8]; MOV r0,r4; LDR r2,...; STR r4,[r3,#4]; STR r2,[r3,#12].
            if (half(words, p) != 0x609a || half(words, p + 2) != 0x4620
                    || half(words, p + 6) != 0x605c || half(words, p + 8) != 0x60da) {
                continue;
            }
            int record = literal(words, p - 4, 3, resident);
            if (record < 0) {
                record = literal(words, p - 6, 3, resident);
            }
            int start = literal(words, p - 2, 2, resident);
            int end = literal(words, p + 4, 2, resident);
            int offset = record - MAIN_BASE;
            if (offset < 0 || offset > resident - 20 || (offset & 3) != 0
                    || start < MAIN_BASE || end < start || end - MAIN_BASE > image.length
                    || words.getInt(offset + 4) != 0 || words.getInt(offset + 8) != 0
                    || words.getInt(offset + 12) != 0) {
                continue;
            }
            int slot = words.getInt(offset);
            int entry = words.getInt(offset + 16);
            if (slot < 0 || slot > 9 || !validEntry(entry, MAIN_BASE, TCM_SIZE)) {
                continue;
            }
            String name = "";
            for (int back = p - 4; back >= Math.max(0, p - 24) && name.isEmpty(); back -= 2) {
                name = asciiName(image, literal(words, back, 4, resident), resident);
            }
            if (!name.isEmpty()) {
                descriptors.put(record, new Descriptor(name, slot, start, end, entry & ~1));
            }
        }
        var byLoad = new TreeMap<Integer, Overlay>();
        for (var descriptor : descriptors.values()) {
            if (descriptor.start() < TCM_SIZE || descriptor.end() <= descriptor.start()) {
                continue;
            }
            int length = descriptor.end() - descriptor.start();
            var bases = descriptors.values().stream()
                .filter(d -> d.slot() == descriptor.slot() && d.start() == d.end()
                    && d.start() < TCM_SIZE && d.start() >= MAIN_BASE)
                .map(Descriptor::start).distinct().toList();
            if (bases.size() != 1) {
                return List.of();
            }
            int address = bases.getFirst();
            if (length > TCM_SIZE - address || descriptor.entry() < address
                    || descriptor.entry() >= address + length) {
                return List.of();
            }
            var overlay = new Overlay(descriptor.name(), descriptor.slot(), descriptor.start(),
                address, length, descriptor.entry());
            if (byLoad.put(descriptor.start(), overlay) != null) {
                return List.of();
            }
        }
        int cursor = resident;
        for (var overlay : byLoad.values()) {
            int start = overlay.loadAddress() - MAIN_BASE;
            if (start < cursor || !zeroRange(image, cursor, start)) {
                return List.of();
            }
            cursor = start + overlay.length();
        }
        return zeroRange(image, cursor, image.length) ? List.copyOf(byLoad.values()) : List.of();
    }

    private static boolean zeroRange(byte[] image, int start, int end) {
        for (int i = start; i < end; i++) {
            if (image[i] != 0) {
                return false;
            }
        }
        return true;
    }
}
