package mtk_mddb.core;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.tukaani.xz.LZMA2Options;
import org.tukaani.xz.LZMAOutputStream;

class LegacyLtedTest {
    private static final int PAGE = 0x20000;
    private static final int HEADER = 40;

    private static void tag(byte[] data, int offset, String tag) {
        byte[] bytes = tag.getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(bytes, 0, data, offset, bytes.length);
    }

    private static ByteBuffer view(byte[] data) {
        return ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
    }

    private static byte[] example() {
        byte[] data = new byte[HEADER + 3 * PAGE + 8];
        ByteBuffer b = view(data);
        tag(data, 0, "LTED");
        b.putInt(4, 2).putInt(8, 1).putInt(12, 16);
        tag(data, 16, "HEAD");
        b.putInt(20, 2).putInt(24, HEADER).putInt(28, 3 * PAGE)
            .putInt(32, HEADER + 3 * PAGE).putInt(36, 8);
        b.putInt(HEADER, 0xffff0000).putInt(HEADER + 4, 1);
        int start = HEADER + 2 * PAGE;
        b.putInt(start, 0xffff0002).putInt(start + 4, 3).putInt(start + 8, 3);
        byte[] value = "Needle\0notneedle\0".getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(value, 0, data, start + 32, value.length);
        b.putInt(start + 12, 32 + value.length)
            .putInt(start + 16, PAGE - 32 - value.length - 24);
        b.putInt(start + PAGE - 8, 32).putInt(start + PAGE - 4, 7);
        b.putInt(start + PAGE - 16, 39).putInt(start + PAGE - 12, 10);
        b.putInt(start + PAGE - 24, -4).putInt(start + PAGE - 20, 7);
        return data;
    }

    @Test
    void validatesDirectoryAndSearchesLeafRecords() throws IOException {
        byte[] data = example();
        var db = LegacyLted.decode(data);
        assertEquals(List.of(new LegacyLted.Section(0, 0, HEADER, 3 * PAGE),
            new LegacyLted.Section(0, 1, HEADER + 3 * PAGE, 8)), db.sections());
        var matches = db.query("NEEDLE", 10);
        assertEquals(2, matches.size());
        assertEquals(new LegacyLted.Match(0, 0, 2, 0, HEADER + 2 * PAGE + 32, "Needle"),
            matches.getFirst());
        assertEquals("notneedle", matches.get(1).text());
        assertEquals(1, db.query("needle", 1).size());
        assertArrayEquals(data, db.data());
    }

    @Test
    void rejectsMalformedDirectoryAndSkipsUnresolvedSlots() throws IOException {
        byte[] data = example();
        view(data).putInt(32, HEADER + 3 * PAGE - 1);
        assertThrows(IOException.class, () -> LegacyLted.decode(data));
        byte[] corrupted = example();
        view(corrupted).putInt(12, Integer.MAX_VALUE);
        assertThrows(IOException.class, () -> LegacyLted.decode(corrupted));
        byte[] leaf = example();
        view(leaf).putInt(HEADER + 2 * PAGE + 8, Integer.MAX_VALUE);
        assertEquals(List.of(), LegacyLted.decode(leaf).query("needle", 10));
        assertThrows(IllegalArgumentException.class, () -> LegacyLted.decode(example()).query("", 1));
    }

    private static void table(byte[] data, int base, byte[]... records) {
        ByteBuffer b = view(data);
        b.putInt(base, 0xffff0000).putInt(base + 4, 1);
        int page = base + 2 * PAGE;
        b.putInt(page, 0xffff0002).putInt(page + 4, 3).putInt(page + 8, records.length);
        int offset = 32;
        for (int i = 0; i < records.length; i++) {
            byte[] r = records[i];
            System.arraycopy(r, 0, data, page + offset, r.length);
            b.putInt(page + PAGE - (i + 1) * 8, offset)
                .putInt(page + PAGE - (i + 1) * 8 + 4, r.length);
            offset += r.length;
        }
        b.putInt(page + 12, offset).putInt(page + 16, PAGE - offset - 8 * records.length);
    }

    private static byte[] traceExample() {
        int groups = 13;
        int header = 12 + groups * 4 + groups * 8 + 6 * 8;
        byte[] data = new byte[header + 12 * PAGE];
        ByteBuffer b = view(data);
        tag(data, 0, "LTED");
        b.putInt(4, 2).putInt(8, groups);
        int h = 12 + groups * 4;
        for (int g = 0; g < groups; g++, h += 8) {
            b.putInt(12 + g * 4, h);
            tag(data, h, "HEAD");
            b.putInt(h + 4, g == 12 ? 6 : 0);
        }
        int base = header;
        for (int slot = 0; slot < 6; slot++) {
            int length = slot == 2 || slot == 3 ? 0 : 3 * PAGE;
            b.putInt(h + 8 * slot, base).putInt(h + 8 * slot + 4, length);
            base += length;
        }
        byte[] definition = new byte[64];
        view(definition).putInt(0, 0x2fc000c6).putInt(4, 3).putInt(8, 2)
            .putInt(16, 0x10002).putInt(24, 4).putInt(28, 1).putInt(32, 2);
        byte[] parameter = new byte[20];
        view(parameter).putInt(0, 1).putInt(4, 11).putInt(8, 3).putInt(12, 0x20002);
        byte[] list = new byte[8];
        view(list).putInt(0, 2);
        table(data, header, definition);
        table(data, header + 3 * PAGE, parameter);
        table(data, header + 6 * PAGE, "GPS_SYNC\0".getBytes(StandardCharsets.US_ASCII),
            "counter=%d\0".getBytes(StandardCharsets.US_ASCII),
            "uint32\0".getBytes(StandardCharsets.US_ASCII));
        table(data, header + 9 * PAGE, list);
        return data;
    }

    @Test
    void resolvesTraceMetadataAcrossTables() throws IOException {
        byte[] data = traceExample();
        var db = LegacyLted.decode(data);
        var expected = new LegacyLted.TraceDefinition(0x2fc000c6, 3, "GPS_SYNC", "counter=%d", 4,
            List.of(new LegacyLted.TraceParameter(1, 11, 3, "uint32")));
        assertEquals(List.of(expected), db.traces("", 10));
        assertEquals(List.of(expected), db.traces("gps", 10));
        assertEquals(List.of(), db.traces("absent", 10));
        int start = db.sections().getFirst().offset() + 2 * PAGE + 32;
        view(data).putInt(start + 28, 2);
        assertThrows(IOException.class, () -> LegacyLted.decode(data).traces("", 10));
    }

    @Test
    void readsCatdDataaWithoutDatai() throws Exception {
        byte[] source = example();
        LZMA2Options options = new LZMA2Options();
        options.setDictSize(1 << 20);
        ByteArrayOutputStream compressed = new ByteArrayOutputStream();
        int props;
        try (LZMAOutputStream stream = new LZMAOutputStream(compressed, options, true)) {
            props = stream.getProps();
            stream.write(source);
        }
        byte[] payload = compressed.toByteArray();
        byte[] archive = new byte[32 + 5 + payload.length];
        tag(archive, 0, "CATD");
        tag(archive, 12, "DATAA");
        view(archive).putInt(20, 32).putInt(24, 5 + payload.length).putInt(28, source.length);
        archive[32] = (byte) props;
        view(archive).putInt(33, options.getDictSize());
        System.arraycopy(payload, 0, archive, 37, payload.length);
        assertArrayEquals(source, LegacyLted.decode(archive).data());
        view(archive).putInt(28, source.length - 1);
        assertThrows(IOException.class, () -> LegacyLted.decode(archive));
    }
}
