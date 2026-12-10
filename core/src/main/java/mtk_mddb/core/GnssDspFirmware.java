package mtk_mddb.core;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CancellationException;
import java.util.function.BooleanSupplier;

/** MediaTek GNSS DSP word-addressed image with a four-word little-endian header. */
public final class GnssDspFirmware {
    private static final int HEADER_BYTES = 8;
    public static final int BOOT_PROBE_BYTES = HEADER_BYTES + 12;
    private static final int SCAN_CHUNK_BYTES = 1 << 20;
    private static final int ADDRESS_SPACE_WORDS = 0x10000;

    public record Image(int offset, int wordCount, int loadAddress, int entryAddress, int key) {
        public int byteLength() {
            return HEADER_BYTES + 2 * wordCount;
        }
    }

    public record BootStub(int address, int target, String kind) {}

    /** Consecutive absolute branch vectors followed by absolute call/return stubs. */
    public static List<BootStub> bootLayout(byte[] source, int offset) {
        Image image = parse(source, offset);
        List<BootStub> result = new ArrayList<>();
        int i = 0;
        while (i + 1 < image.wordCount() && word(source, image, i) == 0x4180) {
            result.add(new BootStub(image.loadAddress() + i, word(source, image, i + 1), "vector"));
            i += 2;
        }
        while (i + 2 < image.wordCount() && word(source, image, i) == 0x41c0
                && word(source, image, i + 2) == 0x4580) {
            result.add(new BootStub(image.loadAddress() + i, word(source, image, i + 1), "dispatch"));
            i += 3;
        }
        return List.copyOf(result);
    }

    private GnssDspFirmware() {}

    private static int u16(byte[] source, int offset) {
        return Byte.toUnsignedInt(source[offset]) | (Byte.toUnsignedInt(source[offset + 1]) << 8);
    }

    public static Image parse(byte[] source, int offset) {
        if (offset < 0 || offset > source.length - HEADER_BYTES) {
            throw new IllegalArgumentException("Truncated GNSS DSP header");
        }
        int count = u16(source, offset);
        int load = u16(source, offset + 2);
        int entry = u16(source, offset + 4);
        int key = u16(source, offset + 6);
        if (count == 0 || count > ADDRESS_SPACE_WORDS - load
                || entry < load || entry >= load + count
                || count > (source.length - offset - HEADER_BYTES) / 2) {
            throw new IllegalArgumentException("Invalid GNSS DSP image extent or entry");
        }
        return new Image(offset, count, load, entry, key);
    }

    private static int word(byte[] source, Image image, int index) {
        return (u16(source, image.offset() + HEADER_BYTES + 2 * index) - image.key()) & 0xffff;
    }

    public static byte[] decode(byte[] source, int offset) {
        Image image = parse(source, offset);
        byte[] result = new byte[2 * image.wordCount()];
        for (int i = 0; i < image.wordCount(); i++) {
            int value = word(source, image, i);
            result[2 * i] = (byte) value;
            result[2 * i + 1] = (byte) (value >>> 8);
        }
        return result;
    }

    /** A bounded prefix suffices to identify a complete standalone boot-vector image. */
    public static boolean matchesStandalone(byte[] prefix, long length) {
        if (prefix.length < BOOT_PROBE_BYTES) {
            return false;
        }
        Image image = candidate(prefix, 0, 0, length);
        return image != null && image.byteLength() == length;
    }

    /**
     * Scan for the observed branch-vector boot layout. Explicit parsing remains available
     * for other layouts; this heuristic does not identify a chip or prove authenticity.
     */
    public static List<Image> scan(byte[] source) {
        List<Image> result = new ArrayList<>();
        for (int off = 0; off <= source.length - BOOT_PROBE_BYTES; off++) {
            Image image = candidate(source, off, off, source.length - (long) off);
            if (image != null) {
                result.add(image);
            }
        }
        return List.copyOf(result);
    }

    @FunctionalInterface
    public interface Reader {
        byte[] read(int offset, int length) throws IOException;
    }

    /** Scan a random-access source without retaining the whole source in memory. */
    public static List<Image> scan(int size, Reader reader, BooleanSupplier cancelled) throws IOException {
        return scanReader(size, reader, cancelled, false);
    }

    /** Stop at the first valid image when probing a possible container. */
    public static boolean containsImage(int size, Reader reader, BooleanSupplier cancelled) throws IOException {
        return !scanReader(size, reader, cancelled, true).isEmpty();
    }

    private static List<Image> scanReader(int size, Reader reader, BooleanSupplier cancelled,
            boolean firstOnly) throws IOException {
        if (size < 0) {
            throw new IllegalArgumentException("Negative GNSS scan extent");
        }
        List<Image> result = new ArrayList<>();
        int base = 0;
        while (base <= size - BOOT_PROBE_BYTES) {
            checkCancelled(cancelled);
            int starts = Math.min(SCAN_CHUNK_BYTES, size - BOOT_PROBE_BYTES - base + 1);
            // Retain the exact overlap needed to test every unaligned start once.
            int length = starts + BOOT_PROBE_BYTES - 1;
            byte[] chunk = reader.read(base, length);
            if (chunk.length != length) {
                throw new IOException("Short GNSS scan read at " + base);
            }
            for (int i = 0; i < starts; i++) {
                if ((i & 0x3fff) == 0) {
                    checkCancelled(cancelled);
                }
                int offset = base + i;
                Image image = candidate(chunk, i, offset, size - (long) offset);
                if (image != null) {
                    result.add(image);
                    if (firstOnly) {
                        return List.copyOf(result);
                    }
                }
            }
            base += starts;
        }
        checkCancelled(cancelled);
        return List.copyOf(result);
    }

    private static void checkCancelled(BooleanSupplier cancelled) {
        if (cancelled.getAsBoolean()) {
            throw new CancellationException("GNSS image scan cancelled");
        }
    }

    private static Image candidate(byte[] bytes, int local, int offset, long remaining) {
        int count = u16(bytes, local);
        int load = u16(bytes, local + 2);
        int entry = u16(bytes, local + 4);
        if (count < 6 || count > ADDRESS_SPACE_WORDS - load
                || entry != load + 4 || count > (remaining - HEADER_BYTES) / 2) {
            return null;
        }
        int key = u16(bytes, local + 6);
        for (int i = 0; i < 6; i += 2) {
            int instruction = (u16(bytes, local + HEADER_BYTES + 2 * i) - key) & 0xffff;
            int target = (u16(bytes, local + HEADER_BYTES + 2 * (i + 1)) - key) & 0xffff;
            if (instruction != 0x4180 || target < load || target >= load + count) {
                return null;
            }
        }
        return new Image(offset, count, load, entry, key);
    }
}
