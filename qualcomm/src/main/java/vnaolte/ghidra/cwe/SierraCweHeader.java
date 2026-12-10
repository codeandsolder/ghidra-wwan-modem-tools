package vnaolte.ghidra.cwe;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.zip.CRC32;

import ghidra.app.util.bin.ByteProvider;

final class SierraCweHeader {
    static final int HEADER_SIZE = 0x190;
    static final int PREFIX_CRC_OFFSET = 0x100;

    enum EmbeddedHeader { NONE, ELF, MBN }

    final long headerOffset;
    final String type;
    final String product;
    final long payloadSize;
    final long checksum;
    final String version;
    final String date;
    final boolean compressed;
    final EmbeddedHeader embeddedHeader;

    private SierraCweHeader(long headerOffset, String type, String product, long payloadSize,
            long checksum, String version, String date, boolean compressed,
            EmbeddedHeader embeddedHeader) {
        this.headerOffset = headerOffset;
        this.type = type;
        this.product = product;
        this.payloadSize = payloadSize;
        this.checksum = checksum;
        this.version = version;
        this.date = date;
        this.compressed = compressed;
        this.embeddedHeader = embeddedHeader;
    }

    long payloadOffset() {
        return headerOffset + HEADER_SIZE;
    }

    long totalSize() {
        return HEADER_SIZE + payloadSize;
    }

    boolean isContainer() {
        return "SPKG".equals(type) || "BOOT".equals(type) || "MODM".equals(type) ||
            "APPL".equals(type);
    }

    /** The first 256 bytes are an optional executable header, not fixed padding. */
    static boolean hasValidPrefixCrc(byte[] bytes) {
        if (bytes.length < PREFIX_CRC_OFFSET + Integer.BYTES) {
            return false;
        }
        CRC32 crc = new CRC32();
        crc.update(bytes, 0, PREFIX_CRC_OFFSET);
        return (crc.getValue() ^ 0xffffffffL) == u32be(bytes, PREFIX_CRC_OFFSET);
    }

    /** Recognize only executable headers whose declared layout spans the CWE header. */
    static EmbeddedHeader embeddedHeader(byte[] h, long payloadSize, boolean compressed) {
        if (h.length < HEADER_SIZE) {
            return EmbeddedHeader.NONE;
        }
        ByteBuffer b = ByteBuffer.wrap(h).order(ByteOrder.LITTLE_ENDIAN);
        if (h[0] == 0x7f && h[1] == 'E' && h[2] == 'L' && h[3] == 'F'
                && h[6] == 1 && (h[5] == 1 || h[5] == 2)) {
            b.order(h[5] == 1 ? ByteOrder.LITTLE_ENDIAN : ByteOrder.BIG_ENDIAN);
            boolean elf32 = h[4] == 1;
            boolean elf64 = h[4] == 2;
            if ((elf32 || elf64) && b.getInt(20) == 1) {
                long phoff = elf32 ? Integer.toUnsignedLong(b.getInt(28)) : b.getLong(32);
                int ehsize = Short.toUnsignedInt(b.getShort(elf32 ? 40 : 52));
                int phentsize = Short.toUnsignedInt(b.getShort(elf32 ? 42 : 54));
                int phnum = Short.toUnsignedInt(b.getShort(elf32 ? 44 : 56));
                if (phoff == HEADER_SIZE && ehsize == (elf32 ? 52 : 64)
                        && phentsize == (elf32 ? 32 : 56) && phnum > 0 && phnum < 0xffff
                        && (compressed || (long) phnum * phentsize <= payloadSize)) {
                    return EmbeddedHeader.ELF;
                }
            }
        }
        // Qualcomm MBN v3 short header; image_src is relative to the 40-byte header.
        b.order(ByteOrder.LITTLE_ENDIAN);
        long imageSize = Integer.toUnsignedLong(b.getInt(16));
        long codeSize = Integer.toUnsignedLong(b.getInt(20));
        long sigSize = Integer.toUnsignedLong(b.getInt(28));
        long certSize = Integer.toUnsignedLong(b.getInt(36));
        if (b.getInt(0) > 0 && b.getInt(4) == 3
                && b.getInt(8) == HEADER_SIZE - 40 && b.getInt(12) != 0
                && codeSize > 0 && imageSize == codeSize + sigSize + certSize
                && !compressed && imageSize == payloadSize) {
            return EmbeddedHeader.MBN;
        }
        return EmbeddedHeader.NONE;
    }

    static SierraCweHeader read(ByteProvider provider, long offset) throws IOException {
        if (offset < 0 || offset > provider.length() - HEADER_SIZE) {
            throw new IOException("Truncated CWE header at 0x" + Long.toHexString(offset));
        }
        byte[] h = provider.readBytes(offset, HEADER_SIZE);
        if (!hasValidPrefixCrc(h)) {
            throw new IOException("Bad CWE prefix CRC at 0x" + Long.toHexString(offset));
        }
        String type = ascii(h, 0x10c, 4);
        if (!validType(type)) {
            throw new IOException("Invalid CWE component type at 0x" + Long.toHexString(offset));
        }
        String product = ascii(h, 0x110, 4);
        long payloadSize = u32be(h, 0x114);
        long checksum = u32be(h, 0x118);
        String version = asciiZ(h, 0x11c, 0x54);
        String date = asciiZ(h, 0x170, 8);
        boolean compressed = h[0x17c] != 0;
        if (payloadSize > provider.length() - offset - HEADER_SIZE) {
            throw new IOException("CWE payload extends past EOF for " + type + " at 0x" +
                Long.toHexString(offset));
        }
        return new SierraCweHeader(offset, type, product, payloadSize, checksum, version, date,
            compressed, embeddedHeader(h, payloadSize, compressed));
    }

    static boolean validType(String type) {
        return type.matches("[A-Za-z0-9_]{4}");
    }

    private static long u32be(byte[] b, int off) {
        return ((long) (b[off] & 0xff) << 24) |
            ((long) (b[off + 1] & 0xff) << 16) |
            ((long) (b[off + 2] & 0xff) << 8) |
            (b[off + 3] & 0xff);
    }

    private static String ascii(byte[] b, int off, int len) {
        return new String(b, off, len, StandardCharsets.US_ASCII);
    }

    private static String asciiZ(byte[] b, int off, int len) {
        int end = off;
        int limit = Math.min(b.length, off + len);
        while (end < limit && b[end] != 0) {
            end++;
        }
        return new String(b, off, end - off, StandardCharsets.US_ASCII);
    }
}
