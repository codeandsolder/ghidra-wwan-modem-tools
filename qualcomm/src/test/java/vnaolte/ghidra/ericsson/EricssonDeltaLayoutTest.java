package vnaolte.ghidra.ericsson;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;
import java.util.List;

import ghidra.app.util.bin.ByteArrayProvider;
import ghidra.util.task.TaskMonitor;
import org.junit.jupiter.api.Test;
import org.tukaani.xz.LZMA2Options;
import org.tukaani.xz.LZMAOutputStream;

final class EricssonDeltaLayoutTest {
    private static final int RECORD = 0x6e;
    private static final int HEADER = 97;
    private static final int WRAPPER = 0x670;
    private static final byte[] PAYLOAD = {1, 2, 3, 4, 5};

    @Test
    void recognizesRawAndSignedImagesAndDecodesAllStreams() throws Exception {
        byte[] raw = image();
        assertTrue(EricssonDeltaLayout.matches(raw));
        byte[] wrapped = new byte[WRAPPER + raw.length];
        wrapped[0] = (byte) 0xba;
        wrapped[1] = (byte) 0xbe;
        wrapped[2] = 2;
        System.arraycopy(raw, 0, wrapped, WRAPPER, raw.length);
        assertTrue(EricssonDeltaLayout.matches(wrapped));
        assertFalse(EricssonDeltaLayout.matches(Arrays.copyOf(wrapped, WRAPPER)));
        try (ByteArrayProvider provider = new ByteArrayProvider(wrapped)) {
            var streams = EricssonDeltaLayout.parse(provider, TaskMonitor.DUMMY);
            assertEquals(12, streams.size());
            assertDecodedRecord(provider, streams.subList(0, 6));
            assertDecodedRecord(provider, streams.subList(6, 12));
        }
    }

    @Test
    void rejectsTruncatedAndExcessiveLengths() throws Exception {
        byte[] raw = image();
        try (ByteArrayProvider provider = new ByteArrayProvider(Arrays.copyOf(raw, raw.length - 1))) {
            assertThrows(IOException.class, () -> EricssonDeltaLayout.parse(provider, TaskMonitor.DUMMY));
        }
        put(raw, RECORD + HEADER - 24, -1);
        try (ByteArrayProvider provider = new ByteArrayProvider(raw)) {
            assertThrows(IOException.class, () -> EricssonDeltaLayout.parse(provider, TaskMonitor.DUMMY));
        }
    }

    @Test
    void rejectsIncorrectDecodedSize() throws Exception {
        byte[] raw = image();
        put(raw, RECORD + HEADER + 5, PAYLOAD.length - 1);
        try (ByteArrayProvider provider = new ByteArrayProvider(raw)) {
            var stream = EricssonDeltaLayout.parse(provider, TaskMonitor.DUMMY).getFirst();
            assertThrows(IOException.class, () -> EricssonDeltaLayout.decode(provider, stream, TaskMonitor.DUMMY));
        }
    }

    @Test
    void reversesBlocksWithoutReversingBytesOrMisplacingPartialBlock() {
        int block = 0x20000;
        byte[] descending = new byte[2 * block + 3];
        Arrays.fill(descending, 0, 3, (byte) 3);
        Arrays.fill(descending, 3, block + 3, (byte) 2);
        Arrays.fill(descending, block + 3, descending.length, (byte) 1);
        byte[] ascending = EricssonDeltaLayout.reverseEraseBlocks(descending);
        assertEquals(1, ascending[0]);
        assertEquals(1, ascending[block - 1]);
        assertEquals(2, ascending[block]);
        assertEquals(2, ascending[2 * block - 1]);
        assertEquals(3, ascending[2 * block]);
        assertEquals(3, ascending[ascending.length - 1]);
        assertArrayEquals(PAYLOAD, EricssonDeltaLayout.reverseEraseBlocks(PAYLOAD));
        assertArrayEquals(new byte[0], EricssonDeltaLayout.reverseEraseBlocks(new byte[0]));
    }

    private static void assertDecodedRecord(ByteArrayProvider provider,
            List<EricssonDeltaLayout.Stream> streams) throws Exception {
        assertArrayEquals(PAYLOAD, EricssonDeltaLayout.decode(provider, streams.getFirst(), TaskMonitor.DUMMY));
        for (var stream : streams.subList(1, streams.size())) {
            assertArrayEquals(new byte[0], EricssonDeltaLayout.decode(provider, stream, TaskMonitor.DUMMY));
        }
    }

    private static byte[] image() throws IOException {
        byte[] header = new byte[RECORD];
        byte[] magic = {'d', 'e', 'l', 't', 'a', 2, 1, 6};
        System.arraycopy(magic, 0, header, 0, magic.length);
        put(header, 0x36, 2);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.writeBytes(header);
        record(out, true);
        out.writeBytes(new byte[10]);
        record(out, false);
        return out.toByteArray();
    }

    private static void record(ByteArrayOutputStream out, boolean endMarker) throws IOException {
        byte[] header = new byte[HEADER];
        put(header, 0, 0xa15e);
        put(header, 4, 1);
        put(header, 8, 1);
        put(header, 12, 1);
        put(header, 16, 4);
        byte[][] streams = new byte[6][];
        for (int i = 0; i < streams.length; i++) {
            streams[i] = compress(i == 0 ? PAYLOAD : new byte[0], endMarker);
            put(header, HEADER - 24 + i * 4, streams[i].length);
        }
        out.writeBytes(header);
        for (byte[] stream : streams) {
            out.writeBytes(stream);
        }
    }

    private static byte[] compress(byte[] data, boolean endMarker) throws IOException {
        ByteArrayOutputStream compressed = new ByteArrayOutputStream();
        LZMA2Options options = new LZMA2Options();
        options.setDictSize(0x40000);
        int properties;
        try (LZMAOutputStream stream = new LZMAOutputStream(compressed, options, endMarker)) {
            properties = stream.getProps();
            stream.write(data);
        }
        byte[] header = new byte[13];
        header[0] = (byte) properties;
        put(header, 1, options.getDictSize());
        put(header, 5, data.length);
        ByteArrayOutputStream result = new ByteArrayOutputStream();
        result.writeBytes(header);
        result.writeBytes(compressed.toByteArray());
        return result.toByteArray();
    }

    private static void put(byte[] bytes, int offset, int value) {
        ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).putInt(offset, value);
    }
}
