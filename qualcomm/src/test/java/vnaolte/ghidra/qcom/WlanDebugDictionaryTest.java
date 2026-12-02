package vnaolte.ghidra.qcom;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.StringReader;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.List;

import org.junit.jupiter.api.Test;

final class WlanDebugDictionaryTest {
    private static final long BASE = 0x80000000L;
    private static final int TABLE = 0x100;
    private static final int SOURCE = 0x300;
    private static final int FIRST_FORMAT = 0x340;
    private static final int SECOND_FORMAT = 0x400;

    @Test
    void parsesMultilineAndUtf8Records() throws IOException {
        WlanDebugDictionary dictionary = dictionary();
        assertEquals(319294671, dictionary.version());
        assertEquals(2, dictionary.entries().size());
        assertEquals("ii", dictionary.entries().getFirst().argumentTypes());
        assertEquals("a.c", dictionary.entries().getFirst().source());
        assertEquals(42, dictionary.entries().getFirst().line());
        assertEquals("two\n lines %s",
            WlanDebugDictionary.normalize(dictionary.entries().getLast().format()));
    }

    @Test
    void rejectsMalformedInputAndDuplicateIds() {
        assertThrows(IOException.class, () -> WlanDebugDictionary.read(
            new StringReader("wrong\n")));
        assertThrows(IOException.class, () -> WlanDebugDictionary.read(
            new StringReader("VERSION:1\n0,,[ a.c : 1 ] a\n0,,[ b.c : 2 ] b\n")));
        assertThrows(IOException.class, () -> WlanDebugDictionary.read(
            new StringReader("VERSION:1\n0,,[ bad record\n")));
    }

    @Test
    void locatesSparseArrayAndPreservesIndependentArgumentWord() throws IOException {
        byte[] image = image();
        var tables = WlanDescriptorTable.locate(dictionary(), new TestMemory(image));
        assertEquals(1, tables.size());
        var table = tables.getFirst();
        assertEquals(BASE + TABLE, table.base());
        assertEquals(2, table.descriptors().size());
        var second = table.descriptors().getLast();
        assertEquals(BASE + TABLE + 3 * 16, second.address());
        assertEquals(7, second.argumentCount());
        assertEquals(BASE + SECOND_FORMAT, second.formatPointer());
        assertEquals(3, second.ordinal());
    }

    @Test
    void rejectsPartialTableAndUnterminatedFormat() throws IOException {
        byte[] image = image();
        image[TABLE + 3 * 16 + 12] = 9;
        assertTrue(WlanDescriptorTable.locate(dictionary(), new TestMemory(image)).isEmpty());
        image = image();
        for (int i = SECOND_FORMAT + "two\r\n lines %s   ".getBytes(StandardCharsets.UTF_8).length;
                i < image.length; i++) {
            image[i] = ' ';
        }
        assertTrue(WlanDescriptorTable.locate(dictionary(), new TestMemory(image)).isEmpty());
    }

    @Test
    void retainsMultipleIndependentlyValidatedTables() throws IOException {
        byte[] image = image();
        System.arraycopy(image, TABLE, image, TABLE + 0x80, 4 * 16);
        assertEquals(2, WlanDescriptorTable.locate(dictionary(), new TestMemory(image)).size());
    }

    @Test
    void discoversCompleteEmbeddedTableWithoutInventingDictionaryEvidence() throws IOException {
        byte[] image = embeddedImage();
        var range = new WlanDescriptorTable.Range(BASE + TABLE, 64 * 16);
        var tables = WlanDescriptorTable.locateEmbedded(new TestMemory(image), List.of(range));
        assertEquals(1, tables.size());
        var last = tables.getFirst().descriptors().getLast();
        assertEquals(63, last.ordinal());
        assertEquals("module3.c", last.source());
        assertEquals(64, last.sourceLine());
        assertTrue(last.argumentTypes().isEmpty());
    }

    @Test
    void rejectsIncompleteOrCorruptedEmbeddedTables() throws IOException {
        byte[] image = embeddedImage();
        var range = new WlanDescriptorTable.Range(BASE + TABLE, 64 * 16);
        assertTrue(WlanDescriptorTable.locateEmbedded(new TestMemory(image),
            List.of(new WlanDescriptorTable.Range(BASE + TABLE, 65 * 16))).isEmpty());
        assertTrue(WlanDescriptorTable.locateEmbedded(new TestMemory(image),
            List.of(new WlanDescriptorTable.Range(BASE + TABLE, 63 * 16))).isEmpty());
        ByteBuffer.wrap(image).order(ByteOrder.LITTLE_ENDIAN).putInt(TABLE + 63 * 16 + 8, 0);
        assertTrue(WlanDescriptorTable.locateEmbedded(new TestMemory(image), List.of(range)).isEmpty());
    }

    private static byte[] embeddedImage() {
        byte[] image = new byte[0x1000];
        ByteBuffer data = ByteBuffer.wrap(image).order(ByteOrder.LITTLE_ENDIAN);
        for (int i = 0; i < 4; i++) {
            putString(image, 0x600 + i * 16, "module" + i + ".c");
        }
        putString(image, 0x700, "packet %d");
        for (int i = 0; i < 64; i++) {
            int offset = TABLE + i * 16;
            data.putInt(offset, (int) (BASE + 0x700));
            data.putInt(offset + 4, 1);
            data.putInt(offset + 8, (int) (BASE + 0x600 + i % 4 * 16));
            data.putInt(offset + 12, i + 1);
        }
        return image;
    }

    private static WlanDebugDictionary dictionary() throws IOException {
        return WlanDebugDictionary.read(new StringReader(
            "VERSION:319294671\r\n\n"
            + "0,ii,[ a.c : 42 ] packet %d, %d \n"
            + "3,s,[ a.c : 123 ] two\r\n lines %s\n"));
    }

    private static byte[] image() {
        byte[] bytes = new byte[0x1000];
        ByteBuffer data = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        putRecord(data, TABLE, FIRST_FORMAT, 2, 42);
        putRecord(data, TABLE + 3 * 16, SECOND_FORMAT, 7, 123);
        putString(bytes, SOURCE, "a.c");
        putString(bytes, FIRST_FORMAT, "packet %d, %d");
        putString(bytes, SECOND_FORMAT, "two\r\n lines %s   ");
        return bytes;
    }

    private static void putRecord(ByteBuffer data, int offset, int format, int count,
            int line) {
        data.putInt(offset, (int) (BASE + format));
        data.putInt(offset + 4, count);
        data.putInt(offset + 8, (int) (BASE + SOURCE));
        data.putInt(offset + 12, line);
    }

    private static void putString(byte[] data, int offset, String value) {
        byte[] text = value.getBytes(StandardCharsets.UTF_8);
        System.arraycopy(text, 0, data, offset, text.length);
    }

    private record TestMemory(byte[] image) implements WlanDescriptorTable.Memory {
        @Override
        public List<WlanDescriptorTable.Range> ranges() {
            return List.of(new WlanDescriptorTable.Range(BASE, image.length));
        }

        @Override
        public void read(long address, byte[] bytes, int length) {
            System.arraycopy(image, Math.toIntExact(address - BASE), bytes, 0, length);
        }
    }
}
