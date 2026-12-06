package vnaolte.ghidra.unisoc;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

/** ARM scatter-loader table and LZ initialization stream, as verified in MECPV1.0.
 * Addresses are unsigned 32-bit values; callers supply the verified handler addresses.
 */
public final class ArmScatterImage {
    public enum Operation { DECOMPRESS, COPY, ZERO }
    public enum Codec { WIDE_DISTANCE, SHORT_DISTANCE_ZERO_FILL }
    public record Region(long source, long destination, long length, Operation operation) {}
    public record Decoded(byte[] bytes, int consumed) {}
    private static final long ADDRESS_LIMIT = 1L << 32;
    private ArmScatterImage() {}

    private static int offset(byte[] image, long base, long address, long length) throws IOException {
        long offset = address - base;
        if (offset < 0 || length < 0 || offset > image.length || length > image.length - offset) {
            throw new IOException("Scatter source outside image: " + Long.toHexString(address));
        }
        return (int) offset;
    }

    /** The anchor stores two signed, self-relative offsets to the beginning and end of the table. */
    public static List<Region> parse(byte[] image, long base, long anchor,
            long decompress, long copy, long zero) throws IOException {
        if (base < 0 || base > ADDRESS_LIMIT - image.length || (decompress & ~1L) == (copy & ~1L) ||
                (decompress & ~1L) == (zero & ~1L) || (copy & ~1L) == (zero & ~1L)) {
            throw new IOException("Invalid scatter layout");
        }
        ByteBuffer b = ByteBuffer.wrap(image).order(ByteOrder.LITTLE_ENDIAN);
        int a = offset(image, base, anchor, 8);
        long start = anchor + b.getInt(a);
        long end = anchor + b.getInt(a + 4);
        if (end <= start || (end - start) % 16 != 0) {
            throw new IOException("Invalid scatter table bounds");
        }
        int p = offset(image, base, start, end - start);
        List<Region> regions = new ArrayList<>();
        for (long cursor = start; cursor < end; cursor += 16, p += 16) {
            long src = Integer.toUnsignedLong(b.getInt(p));
            long dst = Integer.toUnsignedLong(b.getInt(p + 4));
            long length = Integer.toUnsignedLong(b.getInt(p + 8));
            long encoded = Integer.toUnsignedLong(b.getInt(p + 12));
            // The startup routine subtracts odd handler words from table_start - 1,
            // then forces Thumb state. An odd word is not an ordinary Thumb pointer.
            long handler = ((encoded & 1) == 0 ? encoded : (start - 1 - encoded) & 0xffffffffL) & ~1L;
            Operation op;
            if (handler == (decompress & ~1L)) {
                op = Operation.DECOMPRESS;
            } else if (handler == (copy & ~1L)) {
                op = Operation.COPY;
            } else if (handler == (zero & ~1L)) {
                op = Operation.ZERO;
            } else {
                throw new IOException("Unknown scatter handler: " + Long.toHexString(handler));
            }
            if (length == 0 || length > ADDRESS_LIMIT - dst) {
                throw new IOException("Invalid scatter destination range");
            }
            if (op != Operation.DECOMPRESS && (length & 3) != 0) {
                throw new IOException("Unaligned word-copy or zero length");
            }
            if (op != Operation.ZERO) {
                offset(image, base, src, op == Operation.COPY ? length : 1);
            }
            regions.add(new Region(src, dst, length, op));
        }
        List<Region> ordered = regions.stream().sorted(Comparator.comparingLong(Region::destination)).toList();
        long previousEnd = 0;
        for (Region region : ordered) {
            if (region.destination() < previousEnd) {
                throw new IOException("Overlapping scatter destinations");
            }
            previousEnd = region.destination() + region.length();
        }
        return List.copyOf(regions);
    }

    /** Decode exactly the requested output length; report the number of input bytes consumed. */
    public static Decoded decode(byte[] input, int start, int end, int length, Codec codec) throws IOException {
        if (start < 0 || end < start || end > input.length || length < 0) {
            throw new IOException("Invalid scatter decode bounds");
        }
        // Every token emits at most 257 backreference bytes plus 254 literals.
        if (length > (long) (end - start) * 511) {
            throw new IOException("Impossible scatter expansion");
        }
        byte[] out = new byte[length];
        int p = start;
        int n = 0;
        while (n < length) {
            int tag = read(input, p, end);
            p++;
            int literals = tag & (codec == Codec.SHORT_DISTANCE_ZERO_FILL ? 7 : 3);
            int match = tag >>> 4;
            if (literals == 0) {
                literals = read(input, p, end);
                p++;
            }
            if (match == 0) {
                match = read(input, p, end);
                p++;
            }
            if (literals == 0) {
                throw new IOException("Zero scatter literal count");
            }
            literals--;
            if (literals > end - p || literals > length - n) {
                throw new IOException("Invalid scatter literal run");
            }
            System.arraycopy(input, p, out, n, literals);
            p += literals;
            n += literals;
            boolean shortDistance = codec == Codec.SHORT_DISTANCE_ZERO_FILL;
            if (shortDistance && (tag & 8) == 0) {
                if (match > length - n) {
                    throw new IOException("Invalid scatter zero run");
                }
                n += match; // New output storage is already zero-initialized.
            } else if (shortDistance || match != 0) {
                int distance = read(input, p, end);
                p++;
                if (!shortDistance) {
                    int mode = tag & 12;
                    if (mode == 12) {
                        distance += read(input, p, end) << 8;
                        p++;
                    } else {
                        distance += mode << 6;
                    }
                }
                int count = match + 2;
                if (distance == 0 || distance > n || count > length - n) {
                    throw new IOException("Invalid scatter backreference");
                }
                for (int i = 0; i < count; i++, n++) {
                    out[n] = out[n - distance];
                }
            }
        }
        return new Decoded(out, p - start);
    }

    private static int read(byte[] input, int index, int end) throws IOException {
        if (index >= end) {
            throw new IOException("Truncated scatter stream");
        }
        return Byte.toUnsignedInt(input[index]);
    }
}
