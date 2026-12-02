package mtk_mddb.core;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/** MediaTek mt76 RAM and Wi-Fi/BT patch container layouts, independent of CPU ISA. */
public final class ConnacFirmware {
    private static final int RAM_TRAILER = 36;
    private static final int RAM_REGION = 40;
    private static final int PATCH_HEADER = 96;
    private static final int PATCH_SECTION = 64;

    public enum Format { RAM, WIFI_PATCH, BT_PATCH }

    public enum Protection { PLAIN, ENCRYPTED, AES, SCRAMBLE, UNKNOWN }

    /** Bluetooth-specific words in the section descriptor. */
    public record BluetoothDetails(long sectionKind, long downloadModeCrcType, long crc) {
        public boolean selectedForMt6639Bluetooth() {
            return (downloadModeCrcType & 0xff) == 1;
        }
    }

    public record Region(int index, int headerOffset, int fileOffset, int size,
                         long address, long downloadSize, long flags, long type,
                         long decompressionCrc, long decompressionSize, long decompressionBlockSize,
                         long alignment, BluetoothDetails bluetooth, boolean downloadable,
                         Protection protection, boolean entryPoint) {}

    public record Image(Format format, String buildDate, String version, int headerOffset, int tableOffset,
                        int metadataOffset, int metadataSize, List<Region> regions) {
        public Image {
            regions = List.copyOf(regions);
        }
    }

    private ConnacFirmware() {}

    public static Image parse(byte[] bytes, Format format) {
        return switch (format) {
            case RAM -> parseRam(bytes);
            case WIFI_PATCH -> parsePatch(bytes, format, ByteOrder.BIG_ENDIAN);
            case BT_PATCH -> parsePatch(bytes, format, ByteOrder.LITTLE_ENDIAN);
        };
    }

    private static Image parseRam(byte[] bytes) {
        require(bytes.length >= RAM_TRAILER, "Truncated RAM trailer");
        int trailer = bytes.length - RAM_TRAILER;
        int count = Byte.toUnsignedInt(bytes[trailer + 2]);
        require(count > 0 && count <= trailer / RAM_REGION, "Invalid RAM region count");
        int table = trailer - count * RAM_REGION;
        ByteBuffer b = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        List<Region> regions = new ArrayList<>();
        int offset = 0;
        for (int i = 0; i < count; i++) {
            int h = table + i * RAM_REGION;
            long length = u32(b, h + 20);
            require(length <= table - offset, "RAM region exceeds payload");
            long address = u32(b, h + 16);
            long flags = Byte.toUnsignedInt(bytes[h + 24]);
            long type = Byte.toUnsignedInt(bytes[h + 25]);
            regions.add(new Region(i, h, offset, (int) length, address, length, flags, type,
                u32(b, h), u32(b, h + 4), u32(b, h + 8), 0, null,
                (flags & 0x40) == 0, (flags & 1) != 0 ? Protection.ENCRYPTED : Protection.PLAIN,
                (flags & 0x60) == 0x20));
            offset += (int) length;
        }
        return new Image(Format.RAM, ascii(bytes, trailer + 17, 15), ascii(bytes, trailer + 7, 10),
            trailer, table, offset, table - offset, regions);
    }

    private static Image parsePatch(byte[] bytes, Format format, ByteOrder order) {
        require(bytes.length >= PATCH_HEADER, "Truncated patch header");
        ByteBuffer b = ByteBuffer.wrap(bytes).order(order);
        long count = u32(b, 44);
        require(count > 0 && count <= (bytes.length - PATCH_HEADER) / PATCH_SECTION,
            "Invalid patch section count");
        int payloadStart = PATCH_HEADER + (int) count * PATCH_SECTION;
        List<Region> regions = new ArrayList<>();
        for (int i = 0; i < count; i++) {
            int h = PATCH_HEADER + i * PATCH_SECTION;
            long type = u32(b, h);
            long offset = u32(b, h + 4);
            long length = u32(b, h + 8);
            require(offset >= payloadStart && offset <= bytes.length && length <= bytes.length - offset,
                "Patch section exceeds payload");
            boolean hasDownloadInfo = format == Format.BT_PATCH || (type & 0xffff) == 2;
            long address = hasDownloadInfo ? u32(b, h + 12) : 0;
            long downloadSize = hasDownloadInfo ? u32(b, h + 16) : 0;
            long flags = hasDownloadInfo ? u32(b, h + 20) : 0;
            require(!hasDownloadInfo || downloadSize <= length, "Patch download exceeds section");
            BluetoothDetails bluetooth = format == Format.BT_PATCH ?
                new BluetoothDetails(u32(b, h + 28), u32(b, h + 32), u32(b, h + 36)) : null;
            long alignment = hasDownloadInfo ? u32(b, h + 24) : 0;
            boolean downloadable = hasDownloadInfo && downloadSize > 0;
            regions.add(new Region(i, h, (int) offset, (int) length, address, downloadSize,
                flags, type, 0, 0, 0, alignment, bluetooth, downloadable,
                hasDownloadInfo ? patchProtection(flags) : Protection.PLAIN, false));
        }
        return new Image(format, ascii(bytes, 0, 16), ascii(bytes, 16, 4), 0, PATCH_HEADER, 0, 0, regions);
    }

    private static Protection patchProtection(long flags) {
        if (flags == 0xffffffffL) {
            return Protection.UNKNOWN;
        }
        return switch ((int) (flags >>> 24)) {
            case 0 -> Protection.PLAIN;
            case 1 -> Protection.AES;
            case 2 -> Protection.SCRAMBLE;
            default -> Protection.UNKNOWN;
        };
    }

    private static long u32(ByteBuffer b, int offset) {
        return Integer.toUnsignedLong(b.getInt(offset));
    }

    private static String ascii(byte[] bytes, int offset, int length) {
        int end = offset;
        while (end < offset + length && bytes[end] != 0) {
            end++;
        }
        return new String(bytes, offset, end - offset, StandardCharsets.US_ASCII).strip();
    }

    private static void require(boolean condition, String message) {
        if (!condition) {
            throw new IllegalArgumentException(message);
        }
    }
}
