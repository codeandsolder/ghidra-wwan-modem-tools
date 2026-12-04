package mtk_mddb.core;

import static org.junit.jupiter.api.Assertions.*;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;

import org.junit.jupiter.api.Test;

class MtkTvPackageTest {
    private static MtkTvPackage.Reader reader(byte[] data) {
        return (offset, length) -> Arrays.copyOfRange(data, Math.toIntExact(offset),
            Math.toIntExact(offset) + length);
    }

    @Test void parsesOpaqueAndPlainRecordsWithExactBoundaries() throws IOException {
        byte[] data = new byte[0x170 + 61 + 72];
        ByteBuffer b = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
        b.position(0x170);
        b.put(new byte[]{'r','o','m',0}).putInt(1).putInt(1);
        b.position(0x170 + 61);
        b.put(new byte[]{'v','e','n','d'}).putInt(0).putInt(12);
        b.position(0x170 + 61 + 60);
        b.put(new byte[]{'i','M','t','K'}).putInt(0).putInt(123);
        var entries = MtkTvPackage.parse(reader(data), data.length);
        assertEquals(2, entries.size());
        assertTrue(MtkTvPackage.matches(reader(data), data.length));
        assertEquals("rom", entries.get(0).name());
        assertTrue(entries.get(0).encrypted());
        assertThrows(IOException.class, () -> MtkTvPackage.plainPayload(reader(data), entries.get(0)));
        var payload = MtkTvPackage.plainPayload(reader(data), entries.get(1));
        assertEquals(8, payload.metadataSize());
        assertEquals(4, payload.size());
        assertEquals(data.length - 4, payload.offset());
        assertThrows(IOException.class, () -> MtkTvPackage.parse(reader(data), data.length - 1));
        assertFalse(MtkTvPackage.matches(reader(new byte[1024]), 1024));
    }

    @Test void rawLz4HandlesOverlapAndRejectsBadMatches() throws IOException {
        byte[] encoded = {0x12, 'a', 1, 0, 0x30, 'x', 'y', 'z'};
        assertArrayEquals("aaaaaaaxyz".getBytes(java.nio.charset.StandardCharsets.US_ASCII),
            MtkTvPackage.decodeLz4(encoded, 10));
        assertThrows(IOException.class, () -> MtkTvPackage.decodeLz4(new byte[]{0,0,0}, 4));
        assertThrows(IOException.class, () -> MtkTvPackage.decodeLz4(encoded, 9));
        assertThrows(IOException.class, () -> MtkTvPackage.decodeLz4(new byte[]{(byte)0xf0}, 20));
    }

    @Test void reconstructsSegmentedImageWithZeroAndRawLz4Blocks() throws IOException {
        int start = MtkTvPackage.INITIAL_PLAIN_SIZE;
        byte[] data = new byte[start + 32 + 48];
        ByteBuffer b = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
        b.position(start);
        b.putInt(4).putInt(16).putInt(1).putInt(0);
        b.putInt(4).putInt(0).putInt(0x12345678).putInt(0);
        b.putInt(4).putInt(21).putInt(2).putInt(0);
        b.putInt(4).putInt(5).putInt(0x12345678).putInt(0);
        b.put(new byte[]{0x40, 't','e','s','t'});
        var layout = MtkTvPackage.segments(reader(data), new MtkTvPackage.Payload(0, data.length, 0));
        assertTrue(layout.supported());
        assertEquals(start + 8, layout.outputSize());
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        MtkTvPackage.writeDecoded(reader(data), layout, out);
        assertArrayEquals(new byte[]{0,0,0,0,'t','e','s','t'},
            Arrays.copyOfRange(out.toByteArray(), start, start + 8));
        assertThrows(IOException.class, () -> MtkTvPackage.segments(reader(data),
            new MtkTvPackage.Payload(0, data.length - 1, 0)));
    }
}
