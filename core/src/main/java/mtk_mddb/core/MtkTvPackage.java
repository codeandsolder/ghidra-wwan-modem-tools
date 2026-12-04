package mtk_mddb.core;

import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * Read-only index of the newer MediaTek television PKG record chain.
 * The encrypted top-level header and record prefixes remain opaque. Structural
 * recognition does not verify signatures or authenticate the firmware.
 */
public final class MtkTvPackage {
    public static final int HEADER_SIZE = 0x170;
    public static final int RECORD_HEADER_SIZE = 12;
    public static final int RECORD_PREFIX_SIZE = 48;
    public static final int INITIAL_PLAIN_SIZE = 0x100000;
    private static final long KNOWN_FLAGS = 0x101L;
    // Explicit resource limit for the in-memory raw LZ4 block decoder.
    private static final int MAX_BLOCK_BYTES = 64 * 1024 * 1024;

    @FunctionalInterface
    public interface Reader {
        byte[] read(long offset, int length) throws IOException;
    }

    public record Entry(int index, String name, long offset, long flags, long size) {
        public long bodyOffset() { return offset + RECORD_HEADER_SIZE; }
        public long bodySize() { return RECORD_PREFIX_SIZE + size; }
        public long recordSize() { return RECORD_HEADER_SIZE + bodySize(); }
        public boolean encrypted() { return (flags & 1) != 0; }
        public boolean compressed() { return (flags & 0x100) != 0; }
        public boolean flagsKnown() { return (flags & ~KNOWN_FLAGS) == 0; }
    }

    public record Payload(long offset, long size, long metadataSize) {}
    public enum Encoding { ZERO, LZ4, UNKNOWN }
    public record Segment(long offset, long compressedSize, long outputSize, long checkWord,
                          long sequence, Encoding encoding) {}
    public record Segments(Payload payload, List<Segment> blocks, long outputSize) {
        public Segments { blocks = List.copyOf(blocks); }
        public boolean supported() {
            return blocks.stream().noneMatch(b -> b.encoding() == Encoding.UNKNOWN);
        }
    }

    private MtkTvPackage() {}

    public static List<Entry> parse(Reader reader, long length) throws IOException {
        if (length < HEADER_SIZE + RECORD_HEADER_SIZE + RECORD_PREFIX_SIZE) {
            throw new IOException("Truncated MediaTek TV package");
        }
        List<Entry> entries = new ArrayList<>();
        long pos = HEADER_SIZE;
        while (pos != length) {
            if (length - pos < RECORD_HEADER_SIZE + RECORD_PREFIX_SIZE) {
                throw new IOException("Truncated TV PKG record at " + pos);
            }
            byte[] descriptor = readExact(reader, pos, RECORD_HEADER_SIZE);
            String name = parseName(descriptor);
            long flags = u32(descriptor, 4);
            long size = u32(descriptor, 8);
            Entry entry = new Entry(entries.size(), name, pos, flags, size);
            if (entry.recordSize() > length - pos) {
                throw new IOException("TV PKG record exceeds input: " + name);
            }
            entries.add(entry);
            pos += entry.recordSize();
        }
        return List.copyOf(entries);
    }

    /**
     * No known cleartext package magic is available. Require a complete chain
     * with multiple plausible descriptors before automatically claiming a file.
     */
    public static boolean matches(Reader reader, long length) throws IOException {
        try {
            List<Entry> entries = parse(reader, length);
            return entries.size() >= 2 && entries.stream().anyMatch(Entry::flagsKnown);
        } catch (IOException e) {
            return false;
        }
    }

    public static Payload plainPayload(Reader reader, Entry entry) throws IOException {
        if (entry.encrypted() || !entry.flagsKnown()) {
            throw new IOException("Opaque TV PKG record: " + entry.name());
        }
        long start = entry.bodyOffset() + RECORD_PREFIX_SIZE;
        long remaining = entry.size();
        long meta = 0;
        if (remaining >= 4) {
            byte[] magic = readExact(reader, start, 4);
            if (magic[0] == 'i' && magic[1] == 'M' && magic[2] == 't' && magic[3] == 'K') {
                if (remaining < 8) {
                    throw new IOException("Truncated iMtK metadata");
                }
                meta = 8 + u32(readExact(reader, start + 4, 4), 0);
                if (meta > remaining) {
                    throw new IOException("iMtK metadata exceeds record");
                }
            }
        }
        return new Payload(start + meta, remaining - meta, meta);
    }

    /** Index the segmented variant observed in the Changhong Android 9 image. */
    public static Segments segments(Reader reader, Payload payload) throws IOException {
        if (payload.size() < INITIAL_PLAIN_SIZE) {
            throw new IOException("Short segmented payload");
        }
        List<Segment> blocks = new ArrayList<>();
        long pos = INITIAL_PLAIN_SIZE;
        long total = INITIAL_PLAIN_SIZE;
        while (pos < payload.size()) {
            if (payload.size() - pos < 32) {
                throw new IOException("Truncated segment headers");
            }
            byte[] h = readExact(reader, payload.offset() + pos, 32);
            long logicalSize = u32(h, 0);
            long outerSize = u32(h, 4);
            long sequence = u32(h, 8);
            long outputSize = u32(h, 16);
            long compressedSize = u32(h, 20);
            long checkWord = u32(h, 24);
            long dataPos = pos + 32;
            if (compressedSize > payload.size() - dataPos || outputSize == 0) {
                throw new IOException("Invalid segmented payload extent");
            }
            long next = (dataPos + compressedSize + 15) & ~15L;
            if (next > payload.size()) {
                throw new IOException("Truncated segment alignment");
            }
            Encoding kind = Encoding.UNKNOWN;
            if (logicalSize == outputSize && outerSize == compressedSize + 16) {
                if (compressedSize == 0) {
                    kind = Encoding.ZERO;
                } else if (compressedSize <= MAX_BLOCK_BYTES && outputSize <= MAX_BLOCK_BYTES &&
                           (checkWord & 0xffffff00L) != 0) {
                    // LZHS uses an 8-bit check value. Do not treat Zstandard
                    // frames as raw LZ4 blocks. Other encodings stay opaque.
                    byte[] prefix = readExact(reader, payload.offset() + dataPos,
                        (int) Math.min(4, compressedSize));
                    if (!(prefix.length == 4 && u32(prefix, 0) == 0xfd2fb528L)) {
                        kind = Encoding.LZ4;
                    }
                }
            }
            blocks.add(new Segment(payload.offset() + dataPos, compressedSize, logicalSize,
                checkWord, sequence, kind));
            try {
                total = Math.addExact(total, logicalSize);
            } catch (ArithmeticException e) {
                throw new IOException("Segmented image length overflows", e);
            }
            pos = next;
        }
        return new Segments(payload, blocks, total);
    }

    /** Write an indexed LZ4/zero image without loading the complete partition into memory. */
    public static void writeDecoded(Reader reader, Segments segments, OutputStream output)
            throws IOException {
        if (!segments.supported()) {
            throw new IOException("Unsupported compression segment");
        }
        output.write(readExact(reader, segments.payload().offset(), INITIAL_PLAIN_SIZE));
        byte[] zeros = new byte[65536];
        for (Segment s : segments.blocks()) {
            if (s.encoding() == Encoding.ZERO) {
                long remaining = s.outputSize();
                while (remaining > 0) {
                    int n = (int) Math.min(remaining, zeros.length);
                    output.write(zeros, 0, n);
                    remaining -= n;
                }
            } else {
                byte[] compressed = readExact(reader, s.offset(), Math.toIntExact(s.compressedSize()));
                output.write(decodeLz4(compressed, Math.toIntExact(s.outputSize())));
            }
        }
    }

    /** Raw LZ4 block, with overlap-aware match copies and exact output validation. */
    static byte[] decodeLz4(byte[] input, int outputSize) throws IOException {
        if (outputSize < 0 || outputSize > MAX_BLOCK_BYTES) {
            throw new IOException("LZ4 block exceeds decoder resource limit");
        }
        byte[] output = new byte[outputSize];
        int src = 0;
        int dst = 0;
        while (src < input.length) {
            int token = input[src] & 0xff;
            src++;
            int literals = token >>> 4;
            if (literals == 15) {
                int extra;
                do {
                    if (src == input.length) {
                        throw new IOException("Truncated LZ4 literal length");
                    }
                    extra = input[src] & 0xff;
                    src++;
                    if (extra > output.length - literals) {
                        throw new IOException("LZ4 literal overflow");
                    }
                    literals += extra;
                } while (extra == 255);
            }
            if (literals > input.length - src || literals > output.length - dst) {
                throw new IOException("LZ4 literal exceeds input or output");
            }
            System.arraycopy(input, src, output, dst, literals);
            src += literals;
            dst += literals;
            if (src == input.length) {
                break;
            }
            if (input.length - src < 2) {
                throw new IOException("Truncated LZ4 match offset");
            }
            int distance = (input[src] & 0xff) | ((input[src + 1] & 0xff) << 8);
            src += 2;
            if (distance == 0 || distance > dst) {
                throw new IOException("Invalid LZ4 match offset");
            }
            int match = (token & 15) + 4;
            if ((token & 15) == 15) {
                int extra;
                do {
                    if (src == input.length) {
                        throw new IOException("Truncated LZ4 match length");
                    }
                    extra = input[src] & 0xff;
                    src++;
                    if (extra > output.length - match) {
                        throw new IOException("LZ4 match overflow");
                    }
                    match += extra;
                } while (extra == 255);
            }
            if (match > output.length - dst) {
                throw new IOException("LZ4 match exceeds output");
            }
            for (int i = 0; i < match; i++) {
                output[dst + i] = output[dst + i - distance];
            }
            dst += match;
        }
        if (dst != output.length) {
            throw new IOException("Short LZ4 output");
        }
        return output;
    }

    private static String parseName(byte[] descriptor) throws IOException {
        int n = 0;
        while (n < 4 && descriptor[n] != 0) {
            int c = descriptor[n] & 0xff;
            if (!(c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' ||
                  c >= 'a' && c <= 'z' || c == '_' || c == '-')) {
                throw new IOException("Invalid TV PKG record identifier");
            }
            n++;
        }
        if (n == 0) {
            throw new IOException("Empty TV PKG record identifier");
        }
        for (int i = n; i < 4; i++) {
            if (descriptor[i] != 0) {
                throw new IOException("Invalid TV PKG identifier padding");
            }
        }
        return new String(descriptor, 0, n, StandardCharsets.US_ASCII);
    }

    private static byte[] readExact(Reader reader, long offset, int length) throws IOException {
        byte[] result = reader.read(offset, length);
        if (result.length != length) {
            throw new IOException("Short TV PKG read");
        }
        return result;
    }

    private static long u32(byte[] b, int off) {
        return (b[off] & 0xffL) | ((b[off + 1] & 0xffL) << 8) |
            ((b[off + 2] & 0xffL) << 16) | ((b[off + 3] & 0xffL) << 24);
    }
}
