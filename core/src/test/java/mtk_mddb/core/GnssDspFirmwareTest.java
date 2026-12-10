package mtk_mddb.core;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertFalse;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;
import java.util.concurrent.CancellationException;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

class GnssDspFirmwareTest {
    private static final int[] WORDS = {0x4180, 0x8006, 0x4180, 0x8007, 0x4180, 0x8006, 0x4580, 0xffff};

    private static byte[] image(int key, int offset) {
        byte[] bytes = new byte[offset + 8 + WORDS.length * 2];
        ByteBuffer b = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        b.position(offset);
        b.putShort((short) WORDS.length).putShort((short) 0x8000)
            .putShort((short) 0x8004).putShort((short) key);
        for (int word : WORDS) {
            b.putShort((short) (word + key));
        }
        return bytes;
    }

    @Test
    void recognizesVectorsAndDispatchWithoutTreatingRomTargetsAsLoaded() {
        int[] words = {0x4180, 0x8009, 0x4180, 0x8009, 0x4180, 0x8009,
            0x41c0, 0x0123, 0x4580, 0x4580};
        ByteBuffer b = ByteBuffer.allocate(8 + words.length * 2).order(ByteOrder.LITTLE_ENDIAN);
        b.putShort((short) words.length).putShort((short) 0x8000)
            .putShort((short) 0x8004).putShort((short) 0x7b);
        for (int word : words) {
            b.putShort((short) (word + 0x7b));
        }
        var layout = GnssDspFirmware.bootLayout(b.array(), 0);
        assertEquals(4, layout.size());
        assertEquals(new GnssDspFirmware.BootStub(0x8006, 0x0123, "dispatch"), layout.getLast());
    }

    @Test
    void additiveDecodeIncludesOperandsAndWraparound() {
        ByteBuffer expected = ByteBuffer.allocate(WORDS.length * 2).order(ByteOrder.LITTLE_ENDIAN);
        for (int word : WORDS) {
            expected.putShort((short) word);
        }
        for (int key : new int[]{0, 0x7b, 0xffff, 0x8000}) {
            byte[] data = image(key, 3);
            var parsed = GnssDspFirmware.parse(data, 3);
            assertEquals(key, parsed.key());
            assertEquals(0x8000, parsed.loadAddress());
            assertEquals(0x8004, parsed.entryAddress());
            assertEquals(24, parsed.byteLength());
            assertArrayEquals(expected.array(), GnssDspFirmware.decode(data, 3));
            assertEquals(java.util.List.of(parsed), GnssDspFirmware.scan(data));
        }
    }

    @Test
    void rejectsTruncatedAndInvalidExtents() {
        byte[] data = image(0x7b, 0);
        assertThrows(IllegalArgumentException.class, () -> GnssDspFirmware.parse(data, -1));
        assertThrows(IllegalArgumentException.class, () -> GnssDspFirmware.parse(data, 1));
        assertThrows(IllegalArgumentException.class,
            () -> GnssDspFirmware.parse(java.util.Arrays.copyOf(data, data.length - 1), 0));
        data[4] = 0x40;
        assertThrows(IllegalArgumentException.class, () -> GnssDspFirmware.parse(data, 0));
        assertTrue(GnssDspFirmware.scan(data).isEmpty());
    }

    @Test
    void probesOnlyCompleteStandaloneImagesFromTheirPrefix() {
        byte[] data = image(0xffff, 0);
        byte[] prefix = Arrays.copyOf(data, GnssDspFirmware.BOOT_PROBE_BYTES);
        assertTrue(GnssDspFirmware.matchesStandalone(prefix, data.length));
        assertFalse(GnssDspFirmware.matchesStandalone(prefix, data.length + 1));
        assertFalse(GnssDspFirmware.matchesStandalone(prefix, data.length - 1));
        assertFalse(GnssDspFirmware.matchesStandalone(Arrays.copyOf(prefix, prefix.length - 1), data.length));
        prefix[8] ^= 1;
        assertFalse(GnssDspFirmware.matchesStandalone(prefix, data.length));
    }

    @Test
    void boundedScanPreservesUnalignedAndCrossChunkImagesAndStopsAtFirstMatch() throws Exception {
        byte[] fixture = image(0x7b, 0);
        byte[] source = new byte[3 * (1 << 20) + fixture.length];
        int[] offsets = {7, (1 << 20) - 9, source.length - fixture.length};
        for (int offset : offsets) {
            System.arraycopy(fixture, 0, source, offset, fixture.length);
        }
        AtomicInteger reads = new AtomicInteger();
        GnssDspFirmware.Reader reader = (offset, length) -> {
            assertTrue(length <= (1 << 20) + GnssDspFirmware.BOOT_PROBE_BYTES - 1);
            reads.incrementAndGet();
            return Arrays.copyOfRange(source, offset, offset + length);
        };
        var images = GnssDspFirmware.scan(source.length, reader, () -> false);
        assertEquals(Arrays.stream(offsets).boxed().toList(), images.stream().map(GnssDspFirmware.Image::offset).toList());
        assertEquals(GnssDspFirmware.scan(source), images);
        assertTrue(reads.get() > 1);
        reads.set(0);
        assertTrue(GnssDspFirmware.containsImage(source.length, reader, () -> false));
        assertEquals(1, reads.get());
        assertThrows(CancellationException.class,
            () -> GnssDspFirmware.scan(source.length, reader, () -> true));
    }

    @Test
    void scanRejectsInvalidVectorButExplicitParseStillWorks() {
        byte[] data = image(0x7b, 0);
        data[8] ^= 1;
        assertEquals(8, GnssDspFirmware.parse(data, 0).wordCount());
        assertTrue(GnssDspFirmware.scan(data).isEmpty());
    }
}
