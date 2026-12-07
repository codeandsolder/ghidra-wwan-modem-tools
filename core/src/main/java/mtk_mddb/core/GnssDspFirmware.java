package mtk_mddb.core;

import java.util.ArrayList;
import java.util.List;

/** MediaTek GNSS DSP word-addressed image with a four-word little-endian header. */
public final class GnssDspFirmware {
    private static final int HEADER_BYTES = 8;
    private static final int ADDRESS_SPACE_WORDS = 0x10000;

    public record Image(int offset, int wordCount, int loadAddress, int entryAddress, int key) {
        public int byteLength() {
            return HEADER_BYTES + 2 * wordCount;
        }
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

    /**
     * Scan for the observed branch-vector boot layout. Explicit parsing remains available
     * for other layouts; this heuristic does not identify a chip or prove authenticity.
     */
    public static List<Image> scan(byte[] source) {
        List<Image> result = new ArrayList<>();
        for (int off = 0; off <= source.length - HEADER_BYTES - 12; off++) {
            int count = u16(source, off);
            int load = u16(source, off + 2);
            int entry = u16(source, off + 4);
            if (count < 6 || count > ADDRESS_SPACE_WORDS - load
                    || entry != load + 4 || count > (source.length - off - HEADER_BYTES) / 2) {
                continue;
            }
            Image candidate = parse(source, off);
            boolean valid = true;
            for (int i = 0; i < 6; i += 2) {
                int target = word(source, candidate, i + 1);
                if (word(source, candidate, i) != 0x4180 || target < load || target >= load + count) {
                    valid = false;
                    break;
                }
            }
            if (valid) {
                result.add(candidate);
                off += candidate.byteLength() - 1;
            }
        }
        return List.copyOf(result);
    }
}
