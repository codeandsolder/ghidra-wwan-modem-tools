package vnaolte.ghidra.unisoc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.Test;

final class MtcTraceDictionaryTest {
    private static final int BASE = 0x10000000;
    private static final int TABLE = 0x240;
    private static final int RVA = 0x1000;
    private static final int RAW = 0x200;
    private static final int ZERO = BASE + RVA + 0x200;

    @Test
    void readsAndLocatesGroupsWithVirtualEmptySource() throws IOException {
        byte[] image = fixture();
        var found = MtcTraceDictionary.locate(image, StandardCharsets.ISO_8859_1);
        assertEquals(1, found.size());
        var table = MtcTraceDictionary.read(image, TABLE, 4, StandardCharsets.ISO_8859_1);
        assertEquals(table, found.getFirst());
        assertEquals("SDI", table.entries().get(1).group());
        assertEquals("trace %d", table.entries().get(1).format());
        assertEquals("test.c", table.entries().get(1).source());
        assertEquals(42, table.entries().get(1).line());
        assertEquals("", table.entries().get(3).source());
    }

    @Test
    void rejectsMalformedExplicitExtent() {
        byte[] image = fixture();
        ByteBuffer b = ByteBuffer.wrap(image).order(ByteOrder.LITTLE_ENDIAN);
        b.putInt(TABLE + 20, 0x01000002);
        assertThrows(IOException.class, () -> MtcTraceDictionary.read(
            image, TABLE, 4, StandardCharsets.ISO_8859_1));
        assertThrows(IOException.class, () -> MtcTraceDictionary.read(
            image, TABLE, Integer.MAX_VALUE, StandardCharsets.ISO_8859_1));
    }

    @Test
    void rejectsUnmappedPointerAndInvalidPe() throws IOException {
        byte[] image = fixture();
        ByteBuffer b = ByteBuffer.wrap(image).order(ByteOrder.LITTLE_ENDIAN);
        b.putInt(TABLE + 24, BASE + 0x7000);
        assertThrows(IOException.class, () -> MtcTraceDictionary.read(
            image, TABLE, 4, StandardCharsets.ISO_8859_1));
        assertTrue(MtcTraceDictionary.locate(image, StandardCharsets.ISO_8859_1).isEmpty());
        b.putInt(0x3c, -1);
        assertThrows(IOException.class, () -> MtcTraceDictionary.locate(
            image, StandardCharsets.ISO_8859_1));
    }

    private static byte[] fixture() {
        byte[] bytes = new byte[0x400];
        ByteBuffer b = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        b.putShort(0, (short) 0x5a4d).putInt(0x3c, 0x80);
        b.putInt(0x80, 0x4550).putShort(0x86, (short) 1).putShort(0x94, (short) 0xe0);
        b.putShort(0x98, (short) 0x10b).putInt(0xb4, BASE);
        b.putInt(0x180, 0x300).putInt(0x184, RVA).putInt(0x188, 0x200).putInt(0x18c, RAW);
        int sdi = string(bytes, 0x300, "SDI");
        int trace = string(bytes, 0x310, "trace %d");
        int source = string(bytes, 0x320, "test.c");
        int sim = string(bytes, 0x330, "SIM");
        write(b, TABLE, 0x01000000, sdi, 254, ZERO, 0);
        write(b, TABLE + 20, 0x01000001, trace, 0, source, 42);
        write(b, TABLE + 40, 0x01400000, sim, 254, ZERO, 0);
        write(b, TABLE + 60, 0x01400001, trace, 1, ZERO, 0);
        return bytes;
    }

    private static int string(byte[] image, int offset, String value) {
        byte[] bytes = value.getBytes(StandardCharsets.ISO_8859_1);
        System.arraycopy(bytes, 0, image, offset, bytes.length);
        return BASE + RVA + offset - RAW;
    }

    private static void write(ByteBuffer b, int p, int id, int format, int flags, int source, int line) {
        b.putInt(p, id).putInt(p + 4, format).putInt(p + 8, flags)
            .putInt(p + 12, source).putInt(p + 16, line);
    }
}
