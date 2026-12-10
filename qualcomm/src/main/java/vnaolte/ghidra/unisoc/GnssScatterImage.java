package vnaolte.ghidra.unisoc;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;

/** Direct-address ARM scatter startup used by Unisoc GNSS and GNSS-BD images. */
public final class GnssScatterImage {
    private static final long ADDRESS_LIMIT = 1L << 32;
    private static final int MAX_RUNTIME = 64 * 1024 * 1024;
    private static final HexFormat HEX = HexFormat.of();
    private static final byte[] START = HEX.parseHex("dff80cd0");
    private static final byte[] RETURN = HEX.parseHex("00480047");
    private static final byte[] DISPATCH = HEX.parseHex("064c074d06e0e06840f0010394e8070098471034ac42f6d3");
    private static final byte[] SHORT = HEX.parseHex("70b58c1810f8015b15f0070301d110f8");
    private static final byte[] WIDE = HEX.parseHex("70b58d1810f8014b14f0030201d110f8");
    private static final byte[] ZERO = HEX.parseHex("002001e001c1121f002afbd17047");
    public record Restored(long destination, byte[] bytes, ArmScatterImage.Operation operation) {}
    public record Layout(int dispatcher, int tableStart, int tableEnd, ArmScatterImage.Codec codec,
            List<Restored> regions) {}
    private GnssScatterImage() {}

    private static boolean matches(byte[] image, int offset, byte[] pattern) {
        return offset >= 0 && offset <= image.length - pattern.length &&
            Arrays.equals(image, offset, offset + pattern.length, pattern, 0, pattern.length);
    }

    /** Decode a Thumb-2 BL immediate, including negative displacements. */
    private static int branchTarget(ByteBuffer data, int offset) throws IOException {
        int first = Short.toUnsignedInt(data.getShort(offset));
        int second = Short.toUnsignedInt(data.getShort(offset + 2));
        if ((first & 0xf800) != 0xf000 || (second & 0xd000) != 0xd000) {
            throw new IOException("GNSS startup does not call scatter dispatcher");
        }
        int sign = first >>> 10 & 1;
        int i1 = 1 ^ (second >>> 13 & 1) ^ sign;
        int i2 = 1 ^ (second >>> 11 & 1) ^ sign;
        int displacement = sign << 24 | i1 << 23 | i2 << 22 | (first & 0x3ff) << 12 | (second & 0x7ff) << 1;
        return offset + 4 + (displacement << 7 >> 7);
    }

    public static Layout restore(byte[] image) throws IOException {
        if (image.length < 0x134 || !matches(image, 0x120, START) || !matches(image, 0x128, RETURN)) {
            throw new IOException("Unrecognized GNSS reset startup");
        }
        var data = ByteBuffer.wrap(image).order(ByteOrder.LITTLE_ENDIAN);
        int dispatcher = branchTarget(data, 0x124);
        if (!matches(image, dispatcher, DISPATCH) || dispatcher > image.length - 0x34) {
            throw new IOException("Unrecognized GNSS scatter dispatcher");
        }
        int table = data.getInt(dispatcher + 0x1c);
        int end = data.getInt(dispatcher + 0x20);
        int decompress = dispatcher + 0x24;
        ArmScatterImage.Codec codec;
        if (matches(image, decompress, SHORT)) {
            codec = ArmScatterImage.Codec.SHORT_DISTANCE_ZERO_FILL;
        } else if (matches(image, decompress, WIDE)) {
            codec = ArmScatterImage.Codec.WIDE_DISTANCE;
        } else {
            throw new IOException("Unrecognized GNSS decompression handler");
        }
        if (table <= decompress || end <= table || end > image.length || (end - table) % 16 != 0) {
            throw new IOException("Invalid GNSS scatter table bounds");
        }
        var entries = new ArrayList<ArmScatterImage.Region>();
        long total = 0;
        for (int p = table; p < end; p += 16) {
            long source = Integer.toUnsignedLong(data.getInt(p));
            long destination = Integer.toUnsignedLong(data.getInt(p + 4));
            long length = Integer.toUnsignedLong(data.getInt(p + 8));
            int handler = data.getInt(p + 12);
            ArmScatterImage.Operation op;
            if (handler == decompress) {
                op = ArmScatterImage.Operation.DECOMPRESS;
                if (source < end || source >= image.length) {
                    throw new IOException("GNSS compressed source outside payload");
                }
            } else if (matches(image, handler, ZERO)) {
                op = ArmScatterImage.Operation.ZERO;
                if (((destination | length) & 3) != 0) {
                    throw new IOException("Unaligned GNSS zero-fill range");
                }
            } else {
                throw new IOException("Unknown GNSS scatter handler");
            }
            total += length;
            if (length == 0 || total > MAX_RUNTIME || length > ADDRESS_LIMIT - destination || destination < end) {
                throw new IOException("Invalid GNSS scatter destination");
            }
            entries.add(new ArmScatterImage.Region(source, destination, length, op));
        }
        var ordered = entries.stream().sorted(Comparator.comparingLong(ArmScatterImage.Region::destination)).toList();
        long previous = 0;
        for (var entry : ordered) {
            if (entry.destination() < previous) {
                throw new IOException("Overlapping GNSS scatter destinations");
            }
            previous = entry.destination() + entry.length();
        }
        var restored = new ArrayList<Restored>();
        for (var entry : ordered) {
            byte[] bytes;
            if (entry.operation() == ArmScatterImage.Operation.ZERO) {
                bytes = new byte[(int) entry.length()];
            } else {
                long bound = image.length;
                for (var other : entries) {
                    // The GNSS linker stores the packed-payload end as the unused
                    // source word of the following zero-fill record.
                    if (other.source() > entry.source()) {
                        bound = Math.min(bound, other.source());
                    }
                    if (other.destination() > entry.source()) {
                        bound = Math.min(bound, other.destination());
                    }
                }
                if (entry.source() >= ordered.getFirst().destination()) {
                    throw new IOException("GNSS compressed source lies in runtime scatter ranges");
                }
                bytes = ArmScatterImage.decode(image, (int) entry.source(), (int) bound,
                    (int) entry.length(), codec).bytes();
            }
            restored.add(new Restored(entry.destination(), bytes, entry.operation()));
        }
        if (restored.stream().noneMatch(r -> r.operation() == ArmScatterImage.Operation.DECOMPRESS)) {
            throw new IOException("GNSS scatter has no initialized data");
        }
        return new Layout(dispatcher, table, end, codec, List.copyOf(restored));
    }
}
