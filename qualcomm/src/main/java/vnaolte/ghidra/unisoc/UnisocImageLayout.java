package vnaolte.ghidra.unisoc;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;

import ghidra.app.util.bin.ByteProvider;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Read-only, byte-preserving views of Unisoc DHTB and SCI1 containers. */
public final class UnisocImageLayout {
    private static final int DHTB = 0x42544844;
    private static final int SCI1 = 0x31494353;
    private static final int DHTB_HEADER = 0x200;
    private static final int SIGN_HEADER = 0x60;
    private static final int SCI_ROW = 12;
    private static final int SCI_END = 0x100;
    private static final int SCI_SHA1 = 0x400;
    private static final int SHA1_BYTES = 20;

    public record Region(String name, long offset, long size, String description) {}

    private UnisocImageLayout() {}

    static boolean matches(byte[] bytes) {
        if (bytes.length < 8) {
            return false;
        }
        long magic = u32(bytes, 0);
        return magic == SCI1 || (magic == DHTB && u32(bytes, 4) == 1);
    }

    public static List<Region> parse(ByteProvider provider, TaskMonitor monitor)
            throws IOException, CancelledException {
        monitor.checkCancelled();
        long length = provider.length();
        if (length < 8) {
            throw new IOException("Truncated Unisoc image");
        }
        byte[] start = provider.readBytes(0, 8);
        if (!matches(start)) {
            throw new IOException("Unsupported Unisoc image header");
        }
        List<Region> regions = new ArrayList<>();
        if (u32(start, 0) == DHTB) {
            parseDhtb(provider, length, regions);
        }
        else {
            parseSci(provider, length, regions, monitor);
        }
        return coverUnclaimed(regions, length);
    }

    private static void parseDhtb(ByteProvider provider, long length, List<Region> regions)
            throws IOException {
        if (length < DHTB_HEADER) {
            throw new IOException("Truncated DHTB header");
        }
        byte[] header = provider.readBytes(0, DHTB_HEADER);
        long payloadSize = u32(header, 0x30);
        requireRange(DHTB_HEADER, payloadSize, length, "DHTB payload");
        long end = DHTB_HEADER + payloadSize;
        regions.add(new Region("header.bin", 0, DHTB_HEADER, "DHTB version 1"));
        String suffix = payloadSuffix(provider, payloadSize);
        regions.add(new Region("payload" + suffix, DHTB_HEADER, payloadSize,
            "Declared payload; packed flag 0x" + Long.toHexString(u32(header, 0x34)) +
            ", firmware size 0x" + Long.toHexString(u32(header, 0x38))));
        if (end < length) {
            parseDhtbTail(provider, length, end, regions);
        }
    }

    private static String payloadSuffix(ByteProvider provider, long size) throws IOException {
        if (size >= 8) {
            byte[] magic = provider.readBytes(DHTB_HEADER, 8);
            if (u32(magic, 0) == SCI1) {
                return ".sci";
            }
            if (u32(magic, 0) == 0x52444e41 && u32(magic, 4) == 0x2144494f) {
                return ".bootimg";
            }
        }
        return ".bin";
    }

    private static void parseDhtbTail(ByteProvider provider, long length, long end,
            List<Region> regions) throws IOException {
        if (length - end >= SIGN_HEADER) {
            byte[] header = provider.readBytes(end, SIGN_HEADER);
            long signedSize = u64(header, 0x10);
            long signedOffset = u64(header, 0x18);
            long certificateSize = u64(header, 0x20);
            long certificateOffset = u64(header, 0x28);
            // Packed SCI1 can describe a signed subimage rather than the whole
            // declared payload. Keep structural fields, not a verification claim.
            if (signedOffset >= DHTB_HEADER && signedOffset <= end &&
                signedSize > 0 && signedSize <= end - signedOffset &&
                certificateOffset >= end + SIGN_HEADER && certificateOffset <= length &&
                certificateSize > 0 && certificateSize <= length - certificateOffset) {
                regions.add(new Region("signature-header.bin", end, SIGN_HEADER,
                    "Signature metadata (not verified); declared signed size 0x" +
                    Long.toHexString(signedSize)));
                regions.add(new Region("certificate.bin", certificateOffset, certificateSize,
                    "Declared certificate bytes (not verified)"));
                return;
            }
        }
        regions.add(new Region("trailer.bin", end, length - end,
            "Opaque trailing bytes; signature layout not recognized"));
    }

    private static void parseSci(ByteProvider provider, long length, List<Region> regions,
            TaskMonitor monitor) throws IOException, CancelledException {
        if (length < 2 * SCI_ROW) {
            throw new IOException("Truncated SCI1 directory");
        }
        long earliestData = length;
        long cursor = SCI_ROW;
        int index = 0;
        boolean ended = false;
        while (cursor <= earliestData - SCI_ROW) {
            monitor.checkCancelled();
            byte[] row = provider.readBytes(cursor, SCI_ROW);
            long flags = u32(row, 0);
            long offset = u32(row, 4);
            long size = u32(row, 8);
            long type = flags & 0xff;
            if (type == 0) {
                throw new IOException("SCI1 entry has reserved type zero");
            }
            requireRange(offset, size, length, "SCI1 entry");
            earliestData = Math.min(earliestData, offset);
            cursor += SCI_ROW;
            if (cursor > earliestData) {
                throw new IOException("SCI1 directory overlaps data");
            }
            String stem = String.format(Locale.ROOT, "entry-%04d-type-%02x", index, type);
            String details = "SCI1 flags 0x" + Long.toHexString(flags);
            if ((flags & SCI_SHA1) != 0) {
                if (size <= SHA1_BYTES) {
                    throw new IOException("SCI1 SHA-1 prefix exceeds entry");
                }
                regions.add(new Region(stem + ".sha1", offset, SHA1_BYTES,
                    details + "; stored SHA-1 prefix (not verified)"));
                offset += SHA1_BYTES;
                size -= SHA1_BYTES;
            }
            regions.add(new Region(stem + (type == 1 ? "-modem.bin" : ".bin"),
                offset, size, details));
            index++;
            if ((flags & SCI_END) != 0) {
                ended = true;
                break;
            }
        }
        if (!ended) {
            throw new IOException("SCI1 directory lacks end marker");
        }
        regions.add(new Region("directory.bin", 0, cursor, "SCI1 image directory"));
    }

    private static List<Region> coverUnclaimed(List<Region> regions, long length)
            throws IOException {
        regions.sort(Comparator.comparingLong(Region::offset));
        List<Region> covered = new ArrayList<>();
        long cursor = 0;
        for (Region region : regions) {
            requireRange(region.offset(), region.size(), length, region.name());
            if (region.offset() < cursor) {
                throw new IOException("Overlapping Unisoc image regions: " + region.name());
            }
            addGap(covered, cursor, region.offset());
            covered.add(region);
            cursor = region.offset() + region.size();
        }
        addGap(covered, cursor, length);
        return List.copyOf(covered);
    }

    private static void addGap(List<Region> regions, long start, long end) {
        if (end > start) {
            regions.add(new Region("unclaimed-" + Long.toHexString(start) + ".bin",
                start, end - start, "Uninterpreted bytes"));
        }
    }

    private static void requireRange(long offset, long size, long length, String name)
            throws IOException {
        if (offset < 0 || offset > length || size <= 0 || size > length - offset) {
            throw new IOException(name + " exceeds image bounds or is empty");
        }
    }

    private static long u32(byte[] data, int offset) {
        return Integer.toUnsignedLong(ByteBuffer.wrap(data, offset, Integer.BYTES)
            .order(ByteOrder.LITTLE_ENDIAN).getInt());
    }

    private static long u64(byte[] data, int offset) {
        return ByteBuffer.wrap(data, offset, Long.BYTES).order(ByteOrder.LITTLE_ENDIAN).getLong();
    }
}
