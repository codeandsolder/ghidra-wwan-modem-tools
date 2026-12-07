package casic;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.zip.CRC32;

/** CASIC single-image UBF container and URANUS6 startup-layout reconstruction. */
public final class CasicUbf {
    public static final int MIN_HEADER_BYTES = 0xd0;
    public static final long IMAGE_BASE = 0x10000000L;
    private static final int CRC_BYTES = 4;
    private static final byte[] ZERO_TAIL = {
        8, 0x34, 0, 0x22, 0, (byte)0xe0, 0x42, 0x54,
        1, 0x39, (byte)0xfc, (byte)0xd5, 0x70, 0x47, 0, 0
    };

    private CasicUbf() {}

    public record Metadata(String model, String version, String buildPath, String timestamp) {}
    public record Header(int length, long flashOffset, int payloadOffset, int codeType, Metadata metadata) {}
    public record ScrambleRegion(int start, int end, int mask) {
        public ScrambleRegion {
            if (start < 0 || end <= start || (start & 3) != 0 || (end & 3) != 0) {
                throw new IllegalArgumentException("Invalid aligned CASIC scramble region");
            }
        }
    }
    public record Startup(long stackTop, long reset, long zeroStart, long zeroLength,
                          long trampoline, ScrambleRegion region) {}
    public record Vector(int index, long address) {}

    private static int word(byte[] data, int offset) {
        return ByteBuffer.wrap(data, offset, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
    }

    private static long unsignedWord(byte[] data, int offset) {
        return Integer.toUnsignedLong(word(data, offset));
    }

    private static String text(byte[] bytes, int start, int end) {
        int stop = start;
        while (stop < end && bytes[stop] != 0) {
            stop++;
        }
        return new String(bytes, start, stop - start, StandardCharsets.US_ASCII);
    }

    /** Parse one documented ATGM UBF block; offsets are relative to its header. */
    public static Header header(byte[] source) {
        if (source.length < MIN_HEADER_BYTES + CRC_BYTES
                || source[0] != 0x41 || source[1] != 0x54) {
            throw new IllegalArgumentException("Not a CASIC UBF container");
        }
        long length = unsignedWord(source, 2);
        long flashOffset = unsignedWord(source, 6);
        long payloadOffset = unsignedWord(source, 10);
        int type = Short.toUnsignedInt(ByteBuffer.wrap(source, 14, 2)
            .order(ByteOrder.LITTLE_ENDIAN).getShort());
        if (payloadOffset < MIN_HEADER_BYTES || payloadOffset > source.length - CRC_BYTES
                || length == 0 || length != source.length - payloadOffset - CRC_BYTES
                || (length & 3) != 0 || type < 1 || type > 3) {
            throw new IllegalArgumentException("Unsupported or malformed single-block CASIC UBF");
        }
        return new Header((int)length, flashOffset, (int)payloadOffset, type,
            new Metadata(text(source, 0x10, 0x20), text(source, 0x20, 0x30),
                text(source, 0x30, 0xb0), text(source, 0xb0, 0xd0)));
    }

    /** Extract one UBF block and validate the documented XOR32 checksum. */
    public static byte[] payload(byte[] source) {
        Header header = header(source);
        byte[] image = Arrays.copyOfRange(source, header.payloadOffset(), source.length - CRC_BYTES);
        int xor = 0;
        for (int i = 0; i < image.length; i += 4) {
            xor ^= word(image, i);
        }
        if (xor != word(source, source.length - CRC_BYTES)) {
            throw new IllegalArgumentException("CASIC UBF XOR checksum mismatch");
        }
        return image;
    }

    /** URANUS6 navigation image adds an internal CRC32 residue beyond the UBF XOR. */
    public static byte[] navigationImage(byte[] source) {
        if (header(source).codeType() != 1) {
            throw new IllegalArgumentException("Not a CASIC navigation image");
        }
        byte[] image = payload(source);
        CRC32 crc = new CRC32();
        crc.update(image);
        if (crc.getValue() != 0xffffffffL) {
            throw new IllegalArgumentException("URANUS6 image CRC mismatch");
        }
        return image;
    }

    public static Metadata metadata(byte[] source) {
        return header(source).metadata();
    }

    /** Apply the observed address-index OR-mask XOR transform; also its own inverse. */
    public static byte[] transform(byte[] image, ScrambleRegion region) {
        if (region.end() > image.length - CRC_BYTES) {
            throw new IllegalArgumentException("CASIC scramble region exceeds image");
        }
        byte[] decoded = image.clone();
        ByteBuffer output = ByteBuffer.wrap(decoded).order(ByteOrder.LITTLE_ENDIAN);
        for (int off = region.start(); off < region.end(); off += 4) {
            output.putInt(off, word(image, off) ^ (region.mask() | ((off - region.start()) / 4)));
        }
        return decoded;
    }

    private static boolean thumbInImage(long target, int imageLength) {
        return (target & 1) != 0 && target >= IMAGE_BASE && target - IMAGE_BASE < imageLength - CRC_BYTES;
    }

    /**
     * Recover region using the observed compiler startup zero routine and its inline arguments.
     * This is a structural detector, not a blanket claim that all CASIC chips use this layout.
     * Call transform with an explicitly established region for other specimens.
     */
    public static Startup discoverStartup(byte[] image) {
        int end = image.length - 20;
        if (end < 0x100 || (image.length & 3) != 0
                || !Arrays.equals(image, end, end + ZERO_TAIL.length, ZERO_TAIL, 0, ZERO_TAIL.length)) {
            throw new IllegalArgumentException("Unsupported CASIC startup tail");
        }
        long stack = unsignedWord(image, 0);
        long reset = unsignedWord(image, 4);
        if (!thumbInImage(reset, image.length) || stack <= IMAGE_BASE + image.length
                || stack >= IMAGE_BASE + 0x1000000L || (stack & 7) != 0) {
            throw new IllegalArgumentException("Invalid CASIC Cortex-M vector table");
        }
        int table = end - 20;
        List<Startup> matches = new ArrayList<>();
        for (int start = 0x100; start < table - 12; start += 4) {
            int mask = word(image, start);
            if (word(image, start - 4) != 0 || (mask & 3) != 2 || word(image, start + 4) != (mask | 1)
                    || word(image, start + 8) != (mask | 2)) {
                continue;
            }
            ScrambleRegion region = new ScrambleRegion(start, end, mask);
            if (decodedWord(image, region, table) != (int)(IMAGE_BASE + end - 4 + 1)
                    || decodedWord(image, region, end - 4) != 0x68616820) {
                continue;
            }
            long zeroStart = Integer.toUnsignedLong(decodedWord(image, region, table + 4));
            long zeroLength = Integer.toUnsignedLong(decodedWord(image, region, table + 8));
            long trampoline = Integer.toUnsignedLong(decodedWord(image, region, table + 12));
            if (zeroStart < IMAGE_BASE + image.length || zeroStart >= stack
                    || zeroLength == 0 || zeroLength > stack - zeroStart
                    || !thumbInImage(trampoline, image.length)
                    || reset - IMAGE_BASE < start || reset - IMAGE_BASE >= end) {
                continue;
            }
            matches.add(new Startup(stack, reset, zeroStart, zeroLength, trampoline, region));
        }
        if (matches.size() != 1) {
            throw new IllegalArgumentException("No unique CASIC scramble layout");
        }
        return matches.getFirst();
    }

    private static int decodedWord(byte[] image, ScrambleRegion region, int offset) {
        return word(image, offset) ^ (region.mask() | ((offset - region.start()) / 4));
    }

    public static byte[] decode(byte[] source) {
        byte[] image = navigationImage(source);
        return transform(image, discoverStartup(image).region());
    }

    /** Consecutive Cortex-M vector table ending at the earliest code destination. */
    public static List<Vector> vectors(byte[] image) {
        List<Vector> result = new ArrayList<>();
        if (image.length < 64 || !thumbInImage(unsignedWord(image, 4), image.length)) {
            throw new IllegalArgumentException("Invalid CASIC vectors");
        }
        int end = Math.min(image.length - CRC_BYTES, 0x400);
        for (int i = 1; i * 4 < end; i++) {
            long target = unsignedWord(image, i * 4);
            if (target == 0) {
                continue;
            }
            if (!thumbInImage(target, image.length)) {
                break;
            }
            long addr = target & ~1L;
            end = Math.min(end, (int)(addr - IMAGE_BASE));
            result.add(new Vector(i, addr));
        }
        return List.copyOf(result);
    }
}
