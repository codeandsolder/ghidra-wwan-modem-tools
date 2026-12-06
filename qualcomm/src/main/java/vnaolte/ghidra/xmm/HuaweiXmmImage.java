package vnaolte.ghidra.xmm;

import ghidra.app.util.bin.ByteProvider;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import vnaolte.ghidra.unisoc.ArmScatterImage;

/** Read-only Huawei XMM6260 NGFF update container and ARM11 startup layout. */
public final class HuaweiXmmImage {
    public static final int PREFIX_SIZE = 0x5c;
    public static final int HEADER_MIN = 0x64;
    public static final int PROBE_SIZE = PREFIX_SIZE + HEADER_MIN;
    public static final long MAIN_BASE = 0x61480000L;
    public static final int MAIN_TYPE = 0x36;
    private static final byte[] MAGIC = hex("55aa5aa5");
    private static final byte[] PLATFORM = ":XMM6260__1:".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] BOARD = "HWEW11.1".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] SCATTER = hex("0f00bae814e04fe2010013e303f04710");
    private static final byte[] DECOMPRESS = hex("01c08fe21cff2fe18a18037801305c07640f01d1047801301d1101d105780130");
    private static final byte[] COPY = hex("102052e27800b0287800a128fbffff8a822eb0e13000b0283000a1280040904500408145");
    private static final byte[] ZERO = hex("0030a0e30040a0e30050a0e30060a0e3102052e27800a128fcffff8a822eb0e13000a12800308145");

    public record Record(int index, int variant, int type, long offset, long headerSize, long payloadSize) {
        public long payloadOffset() { return offset + headerSize; }
        public long end() { return payloadOffset() + payloadSize; }
        public long next() { return (end() + 3) & ~3L; }
    }

    public record Scatter(long base, long anchor, long decompress, long copy, long zero,
                          List<ArmScatterImage.Region> regions) {}

    private HuaweiXmmImage() {}

    private static byte[] hex(String s) { return HexFormat.of().parseHex(s); }

    private static boolean at(byte[] data, int offset, byte[] pattern) {
        return offset >= 0 && offset <= data.length - pattern.length
            && Arrays.equals(data, offset, offset + pattern.length, pattern, 0, pattern.length);
    }

    private static ByteBuffer littleEndian(byte[] data) {
        return ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
    }

    private static boolean headerMatches(byte[] bytes, int off) {
        return off >= 0 && off <= bytes.length - HEADER_MIN && at(bytes, off, MAGIC)
            && littleEndian(bytes).getInt(off + 8) == 1
            && at(bytes, off + 12, BOARD) && at(bytes, off + 60, PLATFORM);
    }

    public static boolean matches(byte[] bytes) {
        return headerMatches(bytes, PREFIX_SIZE);
    }

    public static List<Record> parse(ByteProvider provider, TaskMonitor monitor)
            throws IOException, CancelledException {
        long size = provider.length();
        if (size < PROBE_SIZE) {
            throw new IOException("Truncated Huawei XMM container");
        }
        List<Record> records = new ArrayList<>();
        long pos = PREFIX_SIZE;
        while (pos < size) {
            monitor.checkCancelled();
            if (size - pos < HEADER_MIN) {
                throw new IOException("Truncated XMM record header at " + Long.toHexString(pos));
            }
            byte[] header = provider.readBytes(pos, HEADER_MIN);
            if (!headerMatches(header, 0)) {
                throw new IOException("Invalid XMM record header at " + Long.toHexString(pos));
            }
            ByteBuffer b = littleEndian(header);
            long headerSize = Integer.toUnsignedLong(b.getInt(4));
            long payloadSize = Integer.toUnsignedLong(b.getInt(24));
            if (headerSize < HEADER_MIN || headerSize > size - pos
                    || payloadSize > size - pos - headerSize) {
                throw new IOException("Invalid XMM record bounds");
            }
            var record = new Record(records.size(), Byte.toUnsignedInt(header[20]),
                Short.toUnsignedInt(b.getShort(22)), pos, headerSize, payloadSize);
            if (record.next() > size) {
                throw new IOException("Truncated XMM record alignment");
            }
            records.add(record);
            pos = record.next();
        }
        return List.copyOf(records);
    }

    /** Locate the ARM scatter dispatcher, identify its handlers by instruction signatures,
     * and accept only a unique fully validated table at the supported XMM6260 main base.
     */
    public static Scatter findScatter(byte[] image, TaskMonitor monitor)
            throws IOException, CancelledException {
        ByteBuffer b = littleEndian(image);
        Scatter found = null;
        for (int p = 0; p <= image.length - 28; p += 4) {
            if ((p & 0x3fff) == 0) {
                monitor.checkCancelled();
            }
            if (!at(image, p, SCATTER)) {
                continue;
            }
            int anchor = p + 20;
            long first = (long) anchor + b.getInt(anchor);
            long end = (long) anchor + b.getInt(anchor + 4);
            if (first < 0 || end <= first || end > image.length || (end - first) % 16 != 0) {
                continue;
            }
            long decompress = -1;
            long copy = -1;
            long zero = -1;
            boolean invalid = false;
            for (int i = (int) first; i < end; i += 16) {
                long address = Integer.toUnsignedLong(b.getInt(i + 12));
                long offset = address - MAIN_BASE;
                if (offset < 0 || offset >= image.length || (offset & 3) != 0) {
                    invalid = true;
                    break;
                }
                if (at(image, (int) offset, DECOMPRESS) && (decompress == -1 || decompress == address)) {
                    decompress = address;
                } else if (at(image, (int) offset, COPY) && (copy == -1 || copy == address)) {
                    copy = address;
                } else if (at(image, (int) offset, ZERO) && (zero == -1 || zero == address)) {
                    zero = address;
                } else {
                    invalid = true;
                    break;
                }
            }
            if (invalid || decompress == -1 || copy == -1 || zero == -1) {
                continue;
            }
            List<ArmScatterImage.Region> regions;
            try {
                regions = ArmScatterImage.parse(image, MAIN_BASE, MAIN_BASE + anchor, decompress, copy, zero);
            } catch (IOException e) {
                continue;
            }
            if (found != null) {
                throw new IOException("Ambiguous XMM scatter table");
            }
            found = new Scatter(MAIN_BASE, MAIN_BASE + anchor, decompress, copy, zero, regions);
        }
        if (found == null) {
            throw new IOException("No verified XMM6260 main scatter table");
        }
        return found;
    }
}
