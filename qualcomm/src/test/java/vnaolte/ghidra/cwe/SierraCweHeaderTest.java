package vnaolte.ghidra.cwe;

import static org.junit.jupiter.api.Assertions.*;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.zip.CRC32;
import org.junit.jupiter.api.Test;

class SierraCweHeaderTest {
    private static byte[] header() { return new byte[SierraCweHeader.HEADER_SIZE]; }
    private static void setCrc(byte[] h) {
        CRC32 crc = new CRC32();
        crc.update(h, 0, 256);
        ByteBuffer.wrap(h).putInt(256, (int) ~crc.getValue());
    }
    @Test void prefixCrcCoversPaddingAndExecutableBytes() {
        byte[] h = header();
        setCrc(h);
        assertEquals(0xf2697aa7, ByteBuffer.wrap(h).getInt(256));
        assertTrue(SierraCweHeader.hasValidPrefixCrc(h));
        h[0] = 0x7f;
        assertFalse(SierraCweHeader.hasValidPrefixCrc(h));
        setCrc(h);
        assertTrue(SierraCweHeader.hasValidPrefixCrc(h));
        h[255] = 1;
        assertFalse(SierraCweHeader.hasValidPrefixCrc(h));
        assertFalse(SierraCweHeader.hasValidPrefixCrc(new byte[259]));
    }
    @Test void elfRequiresProgramTableAtPayloadBoundary() {
        byte[] h = header();
        ByteBuffer b = ByteBuffer.wrap(h).order(ByteOrder.LITTLE_ENDIAN);
        b.put(new byte[]{0x7f, 'E', 'L', 'F', 1, 1, 1});
        b.putInt(20, 1).putInt(28, 400).putShort(40, (short) 52)
            .putShort(42, (short) 32).putShort(44, (short) 12);
        assertEquals(SierraCweHeader.EmbeddedHeader.ELF, SierraCweHeader.embeddedHeader(h, 384, false));
        assertEquals(SierraCweHeader.EmbeddedHeader.NONE, SierraCweHeader.embeddedHeader(h, 383, false));
        assertEquals(SierraCweHeader.EmbeddedHeader.ELF, SierraCweHeader.embeddedHeader(h, 100, true));
        b.putInt(28, 52);
        assertEquals(SierraCweHeader.EmbeddedHeader.NONE, SierraCweHeader.embeddedHeader(h, 384, false));
    }
    @Test void mbnRequiresMatchingImageLayout() {
        byte[] h = header();
        ByteBuffer b = ByteBuffer.wrap(h).order(ByteOrder.LITTLE_ENDIAN);
        b.putInt(0x16).putInt(3).putInt(360).putInt(0x40100000)
            .putInt(382252).putInt(382252).putInt(0x4015d52c).putInt(0)
            .putInt(0x4015d52c).putInt(0);
        assertEquals(SierraCweHeader.EmbeddedHeader.MBN, SierraCweHeader.embeddedHeader(h, 382252, false));
        assertEquals(SierraCweHeader.EmbeddedHeader.NONE, SierraCweHeader.embeddedHeader(h, 382251, false));
        b.putInt(8, 0);
        assertEquals(SierraCweHeader.EmbeddedHeader.NONE, SierraCweHeader.embeddedHeader(h, 382252, false));
    }
}
