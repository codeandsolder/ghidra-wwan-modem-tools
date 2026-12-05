package vnaolte.ghidra.ericsson;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import ghidra.app.util.bin.ByteProvider;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import org.tukaani.xz.LZMAInputStream;

/** Read-only layout of Ericsson delta 2.1, with six LZMA-alone streams per record. */
public final class EricssonDeltaLayout {
    private static final byte[] DELTA = {'d', 'e', 'l', 't', 'a', 2, 1, 6};
    private static final byte[] BABE = {(byte) 0xba, (byte) 0xbe, 2, 0};
    private static final byte[] RECORD = {0x5e, (byte) 0xa1, 0, 0, 1, 0, 0, 0,
        1, 0, 0, 0, 1, 0, 0, 0, 4, 0, 0, 0};
    private static final int SIGNED_DELTA_OFFSET = 0x670;
    private static final int FIRST_RECORD = 0x6e;
    private static final int RECORD_HEADER = 97;
    private static final int STREAM_COUNT = 6;
    private static final int LZMA_HEADER = 13;
    private static final int MAX_STREAM = 128 * 1024 * 1024;
    private static final int MAX_DICT = 16 * 1024 * 1024;
    private static final int MAX_RECORDS = 4096;
    private static final int ERASE_BLOCK = 0x20000;
    static final int PROBE_SIZE = SIGNED_DELTA_OFFSET + DELTA.length;

    private EricssonDeltaLayout() { }

    public record Stream(int record, int index, long offset, int compressedSize,
            int size, int properties, int dictionary) { }

    public static boolean matches(byte[] bytes) {
        return deltaOffset(bytes) >= 0;
    }

    private static int deltaOffset(byte[] bytes) {
        if (startsWith(bytes, 0, DELTA)) {
            return 0;
        }
        if (startsWith(bytes, 0, BABE) && startsWith(bytes, SIGNED_DELTA_OFFSET, DELTA)) {
            return SIGNED_DELTA_OFFSET;
        }
        return -1;
    }

    private static boolean startsWith(byte[] bytes, int offset, byte[] prefix) {
        return offset >= 0 && offset <= bytes.length - prefix.length
            && Arrays.equals(bytes, offset, offset + prefix.length, prefix, 0, prefix.length);
    }

    public static List<Stream> parse(ByteProvider provider, TaskMonitor monitor)
            throws IOException, CancelledException {
        int base = deltaOffset(provider.readBytes(0, Math.min(provider.length(), PROBE_SIZE)));
        if (base < 0) {
            throw new IOException("Not an Ericsson delta 2.1 image");
        }
        long count = u32(provider.readBytes(base + 0x36L, 4), 0);
        if (count == 0 || count > MAX_RECORDS) {
            throw new IOException("Invalid Ericsson delta record count");
        }
        long cursor = base + FIRST_RECORD;
        List<Stream> streams = new ArrayList<>();
        for (int record = 0; record < count; record++) {
            monitor.checkCancelled();
            cursor = findRecord(provider, cursor, record == 0 ? 0 : 16);
            byte[] header = provider.readBytes(cursor, RECORD_HEADER);
            cursor += RECORD_HEADER;
            for (int index = 0; index < STREAM_COUNT; index++) {
                long compressed = u32(header, RECORD_HEADER - 4 * STREAM_COUNT + 4 * index);
                if (compressed < LZMA_HEADER || compressed > MAX_STREAM
                        || compressed > provider.length() - cursor) {
                    throw new IOException("Invalid compressed Ericsson delta stream length");
                }
                byte[] lzma = provider.readBytes(cursor, LZMA_HEADER);
                long dictionary = u32(lzma, 1);
                long size = u32(lzma, 5);
                if ((lzma[0] & 0xff) >= 225 || dictionary > MAX_DICT
                        || size > MAX_STREAM || u32(lzma, 9) != 0) {
                    throw new IOException("Unsupported Ericsson delta LZMA parameters");
                }
                streams.add(new Stream(record, index, cursor, (int) compressed,
                    (int) size, lzma[0] & 0xff, (int) dictionary));
                cursor += compressed;
            }
        }
        return List.copyOf(streams);
    }

    private static long findRecord(ByteProvider provider, long cursor, int gap) throws IOException {
        for (int skip = 0; skip <= gap; skip++) {
            long offset = cursor + skip;
            if (offset > provider.length() - RECORD_HEADER) {
                break;
            }
            if (Arrays.equals(provider.readBytes(offset, RECORD.length), RECORD)) {
                return offset;
            }
        }
        throw new IOException("Missing Ericsson delta record at 0x" + Long.toHexString(cursor));
    }

    public static byte[] decode(ByteProvider provider, Stream stream, TaskMonitor monitor)
            throws IOException, CancelledException {
        byte[] raw = provider.readBytes(stream.offset() + LZMA_HEADER,
            stream.compressedSize() - LZMA_HEADER);
        try {
            return decodeRaw(raw, stream, stream.size(), monitor);
        } catch (IOException fixedSizeFailure) {
            try {
                return decodeRaw(raw, stream, -1, monitor);
            } catch (IOException markerFailure) {
                markerFailure.addSuppressed(fixedSizeFailure);
                throw markerFailure;
            }
        }
    }

    private static byte[] decodeRaw(byte[] raw, Stream stream, long length, TaskMonitor monitor)
            throws IOException, CancelledException {
        try (ByteArrayInputStream input = new ByteArrayInputStream(raw);
                LZMAInputStream lzma = new LZMAInputStream(input, length,
                    (byte) stream.properties(), stream.dictionary())) {
            byte[] result = new byte[stream.size()];
            int cursor = 0;
            while (cursor < result.length) {
                monitor.checkCancelled();
                int read = lzma.read(result, cursor, Math.min(65536, result.length - cursor));
                if (read < 0) {
                    throw new IOException("Short Ericsson delta LZMA stream");
                }
                cursor += read;
            }
            if (lzma.read() != -1 || input.available() != 0) {
                throw new IOException("Inconsistent Ericsson delta LZMA stream boundary");
            }
            return result;
        }
    }

    /** Candidate reconstruction for descending 128 KiB flash blocks. */
    public static byte[] reverseEraseBlocks(byte[] data) {
        byte[] result = new byte[data.length];
        int first = data.length % ERASE_BLOCK;
        int offset = 0;
        int destination = data.length;
        while (offset < data.length) {
            int length = offset == 0 && first != 0 ? first : ERASE_BLOCK;
            destination -= length;
            System.arraycopy(data, offset, result, destination, length);
            offset += length;
        }
        return result;
    }

    private static long u32(byte[] bytes, int offset) {
        return (bytes[offset] & 0xffL) | (bytes[offset + 1] & 0xffL) << 8
            | (bytes[offset + 2] & 0xffL) << 16 | (bytes[offset + 3] & 0xffL) << 24;
    }
}
