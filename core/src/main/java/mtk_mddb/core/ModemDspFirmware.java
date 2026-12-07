package mtk_mddb.core;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Comparator;
import java.util.List;

/** MediaTek GFH/DSP! container with USIP, RAKE and SCQ16 section tables. */
public final class ModemDspFirmware {
    private static final int DSP_DIRECTORY_OFFSET = 0x18;
    private static final int DESCRIPTOR_BYTES = 16;
    private static final int VECTOR_BYTES = 0x80;
    private static final int XOR_BYTES = 16;
    private static final int MD32_WORD_XOR = 0x1e;
    private static final int USIP_VECTOR_BYTES = 0x400;
    private static final int USIP_BRANCH_PREFIX = 0x400e0000;
    private static final int USIP_BRANCH_ZERO = 0x400ee000;
    private static final String RAKE = "RAKE";
    private static final String SCQ16 = "SCQ16";
    private static final String USIP = "USIP";
    private static final String CODE = "code";
    private static final String DATA = "data";

    public record Chunk(int offset, int length) {}
    public record Section(String group, int index, String kind, int descriptorOffset,
            int length, long destinationField, long checksum, List<Chunk> chunks,
            boolean xorEncoded) {}
    public record Transfer(long sourceAddress, int length, long destinationAddress) {}
    public record Vector(int address, long word, int target) {}
    public record Layout(int dspHeaderOffset, int imageLength, List<Section> sections,
            List<Transfer> usipBootstrapCopies, String vectorXorMask, String codeXorMask) {}

    private final byte[] source;
    private final ByteBuffer view;
    private final int imageLength;
    private final List<Section> sections = new ArrayList<>();
    private final List<Transfer> transfers = new ArrayList<>();

    private ModemDspFirmware(byte[] source, int imageLength) {
        this.source = source;
        this.imageLength = imageLength;
        view = ByteBuffer.wrap(source).order(ByteOrder.LITTLE_ENDIAN);
    }

    private static boolean tag(byte[] bytes, int offset, String value) {
        byte[] expected = value.getBytes(StandardCharsets.US_ASCII);
        return offset >= 0 && offset <= bytes.length - expected.length
            && Arrays.equals(bytes, offset, offset + expected.length, expected, 0, expected.length);
    }

    private static int findDspHeader(byte[] source) {
        int offset = 0;
        while (tag(source, offset, "MMM")) {
            if (offset > source.length - 8 || source[offset + 3] != 1) {
                throw new IllegalArgumentException("Invalid GFH record");
            }
            int length = Byte.toUnsignedInt(source[offset + 4])
                | (Byte.toUnsignedInt(source[offset + 5]) << 8);
            if (length < 8 || length > source.length - offset) {
                throw new IllegalArgumentException("Invalid GFH record length");
            }
            offset += length;
        }
        if (offset == 0 || !tag(source, offset, "DSP!") || offset > source.length - 0x48) {
            throw new IllegalArgumentException("Expected GFH followed by DSP! directory");
        }
        return offset;
    }

    private long word(int offset) {
        return Integer.toUnsignedLong(view.getInt(offset));
    }

    private static int checkedInt(long value) {
        if (value > Integer.MAX_VALUE) {
            throw new IllegalArgumentException("DSP extent exceeds supported file size");
        }
        return (int) value;
    }

    private void checkRange(long offset, long length) {
        if (offset < 0 || length < 0 || offset + length > imageLength) {
            throw new IllegalArgumentException("DSP section outside declared image");
        }
    }

    private Section add(String group, int index, String kind, int at, int chunkSize,
            int stride, boolean xorEncoded) {
        int offset = checkedInt(word(at));
        int length = checkedInt(word(at + 4));
        long expected = word(at + 8);
        long dest = word(at + 12);
        if ((length & 3) != 0 || (length == 0 && expected != 0)) {
            throw new IllegalArgumentException("Invalid DSP section length/checksum");
        }
        checkRange(offset, 0);
        List<Chunk> chunks = new ArrayList<>();
        long fileOffset = offset;
        int left = length;
        while (left > 0) {
            int amount = Math.min(left, chunkSize);
            checkRange(fileOffset, amount);
            chunks.add(new Chunk((int) fileOffset, amount));
            left -= amount;
            fileOffset += stride;
        }
        Section section = new Section(group, index, kind, at, length, dest, expected,
            List.copyOf(chunks), xorEncoded);
        if (xor32(source, section.chunks()) != expected) {
            throw new IllegalArgumentException("DSP checksum mismatch: " + group + " section " + index);
        }
        sections.add(section);
        return section;
    }

    private Section contiguous(String group, int index, String kind, int at, boolean encoded) {
        int length = checkedInt(word(at + 4));
        return add(group, index, kind, at, Math.max(length, 4), Math.max(length, 4), encoded);
    }

    private void usip(int base, int end) {
        if (end - base < 0x180) {
            throw new IllegalArgumentException("Truncated USIP table");
        }
        contiguous(USIP, 0, "resident0", base + 0x30, false);
        contiguous(USIP, 1, "resident1", base + 0x40, false);
        for (int i = 0; i < 4; i++) {
            int at = base + 0x50 + i * DESCRIPTOR_BYTES;
            transfers.add(new Transfer(word(at), checkedInt(word(at + 4)), word(at + 8)));
        }
        int brpStride = checkedInt(word(base + 0x90));
        int brpChunk = checkedInt(word(base + 0x94));
        int fecStride = checkedInt(word(base + 0xa0));
        int fecChunk = checkedInt(word(base + 0xa4));
        validateStride(brpStride, brpChunk, word(base + 0x98));
        validateStride(fecStride, fecChunk, word(base + 0xa8));
        for (int i = 0; i < 12; i++) {
            int at = base + 0xb0 + i * DESCRIPTOR_BYTES;
            if (i < 2) {
                add(USIP, i + 2, CODE, at, brpChunk, brpStride, false);
            } else if ((i & 1) == 0) {
                add(USIP, i + 2, CODE, at, fecChunk, fecStride, false);
            } else {
                contiguous(USIP, i + 2, DATA, at, false);
            }
        }
        contiguous(USIP, 14, CODE, base + 0x170, false);
    }

    private static void validateStride(int stride, int chunk, long gap) {
        if (chunk <= 0 || stride < chunk || (chunk & 3) != 0
                || (stride & 3) != 0 || stride - chunk != gap) {
            throw new IllegalArgumentException("Invalid USIP strided layout");
        }
    }

    private void md32(String group, int base, int end, String... kinds) {
        if (end - base < 32 + kinds.length * DESCRIPTOR_BYTES) {
            throw new IllegalArgumentException("Truncated " + group + " table");
        }
        for (int i = 0; i < kinds.length; i++) {
            contiguous(group, i, kinds[i], base + 32 + i * DESCRIPTOR_BYTES,
                CODE.equals(kinds[i]));
        }
    }

    private static long xor32(byte[] source, List<Chunk> chunks) {
        ByteBuffer data = ByteBuffer.wrap(source).order(ByteOrder.LITTLE_ENDIAN);
        int result = 0;
        for (Chunk chunk : chunks) {
            for (int at = chunk.offset(); at < chunk.offset() + chunk.length(); at += 4) {
                result ^= data.getInt(at);
            }
        }
        return Integer.toUnsignedLong(result);
    }

    private static byte[] gather(byte[] source, Section section) {
        byte[] result = new byte[section.length()];
        int offset = 0;
        for (Chunk chunk : section.chunks()) {
            System.arraycopy(source, chunk.offset(), result, offset, chunk.length());
            offset += chunk.length();
        }
        return result;
    }

    private byte[] deriveMask() {
        Section rake = sections.stream().filter(s -> RAKE.equals(s.group()) && s.index() == 0)
            .findFirst().orElseThrow();
        Section scq = sections.stream().filter(s -> SCQ16.equals(s.group()) && s.index() == 0)
            .findFirst().orElseThrow();
        byte[] a = gather(source, rake);
        byte[] b = gather(source, scq);
        if (a.length < VECTOR_BYTES || b.length < VECTOR_BYTES) {
            throw new IllegalArgumentException("Truncated MD32 vector tables");
        }
        byte[] mask = Arrays.copyOfRange(a, XOR_BYTES, 2 * XOR_BYTES);
        if (!Arrays.equals(mask, Arrays.copyOfRange(b, XOR_BYTES, 2 * XOR_BYTES))) {
            throw new IllegalArgumentException("RAKE and SCQ16 vector-derived XOR masks disagree");
        }
        verifyVectors(a, mask);
        verifyVectors(b, mask);
        return mask;
    }

    private static void verifyVectors(byte[] code, byte[] mask) {
        byte[] decoded = Arrays.copyOf(code, VECTOR_BYTES);
        applyMask(decoded, mask);
        ByteBuffer words = ByteBuffer.wrap(decoded).order(ByteOrder.BIG_ENDIAN);
        int nonzero = 0;
        for (int i = 0; i < VECTOR_BYTES; i += 4) {
            long index = Integer.toUnsignedLong(words.getInt(i));
            if (index != 0) {
                if (index * 2 >= code.length || (i >= 16 && i < 60)) {
                    throw new IllegalArgumentException("Invalid decoded MD32 vector table");
                }
                nonzero++;
            }
        }
        if (nonzero < 2 || words.getInt(0) == 0) {
            throw new IllegalArgumentException("Missing MD32 entry vectors");
        }
    }

    private static void applyMask(byte[] bytes, byte[] mask) {
        for (int i = 0; i < bytes.length; i++) {
            bytes[i] ^= mask[i % mask.length];
        }
    }

    /** Parse the observed three-group directory, validate all logical checksums. */
    public static Layout parse(byte[] source) {
        int dsp = findDspHeader(source);
        int imageLength = checkedInt(Integer.toUnsignedLong(ByteBuffer.wrap(source)
            .order(ByteOrder.LITTLE_ENDIAN).getInt(dsp + 12)));
        if (imageLength < dsp + 0x48 || imageLength > source.length) {
            throw new IllegalArgumentException("Invalid DSP declared image length");
        }
        ModemDspFirmware parser = new ModemDspFirmware(source, imageLength);
        parser.parseGroups(dsp);
        byte[] vectorMask = parser.deriveMask();
        byte[] codeMask = vectorMask.clone();
        for (int i = 0; i < codeMask.length; i += 4) {
            codeMask[i] ^= MD32_WORD_XOR;
        }
        return new Layout(dsp, imageLength, List.copyOf(parser.sections),
            List.copyOf(parser.transfers), HexFormat.of().formatHex(vectorMask),
            HexFormat.of().formatHex(codeMask));
    }

    private void parseGroups(int dsp) {
        int first = checkedInt(word(dsp + DSP_DIRECTORY_OFFSET + 4));
        if (first != DSP_DIRECTORY_OFFSET + 3 * DESCRIPTOR_BYTES) {
            throw new IllegalArgumentException("Unsupported DSP! directory layout");
        }
        int[] bases = new int[3];
        for (int i = 0; i < bases.length; i++) {
            int at = dsp + DSP_DIRECTORY_OFFSET + i * DESCRIPTOR_BYTES;
            long rel = word(at + 4);
            checkRange(dsp + rel, 32);
            if (word(at) != i || rel < first || (i > 0 && dsp + rel <= bases[i - 1])) {
                throw new IllegalArgumentException("Invalid DSP! group directory");
            }
            bases[i] = dsp + (int) rel;
        }
        if (!tag(source, bases[0], USIP) || !tag(source, bases[1], RAKE)
                || !tag(source, bases[2], SCQ16)) {
            throw new IllegalArgumentException("Unsupported DSP group tags");
        }
        usip(bases[0], bases[1]);
        md32(RAKE, bases[1], bases[2], CODE, DATA, CODE, DATA, CODE, DATA);
        md32(SCQ16, bases[2], imageLength,
            CODE, "metadata", DATA, CODE, CODE, CODE, CODE);
        long previousEnd = bases[2] + 32L + 7L * DESCRIPTOR_BYTES;
        var chunks = sections.stream().flatMap(s -> s.chunks().stream())
            .sorted(Comparator.comparingInt(Chunk::offset)).toList();
        for (Chunk chunk : chunks) {
            if (chunk.offset() < previousEnd) {
                throw new IllegalArgumentException("Overlapping DSP payload or section tables");
            }
            previousEnd = (long) chunk.offset() + chunk.length();
        }
    }

    /** Extract a compact logical section; optional code decoding removes the verified XOR mask. */
    public static byte[] extract(byte[] source, Layout layout, String group, int index,
            boolean decodeCode) {
        Section section = layout.sections().stream()
            .filter(s -> s.group().equals(group) && s.index() == index)
            .findFirst().orElseThrow(() -> new IllegalArgumentException("Unknown DSP section"));
        for (Chunk chunk : section.chunks()) {
            if (chunk.offset() < 0 || chunk.length() < 0
                    || (long) chunk.offset() + chunk.length() > source.length) {
                throw new IllegalArgumentException("DSP extraction outside source");
            }
        }
        if (xor32(source, section.chunks()) != section.checksum()) {
            throw new IllegalArgumentException("DSP extraction source checksum mismatch");
        }
        byte[] result = gather(source, section);
        if (decodeCode && section.xorEncoded()) {
            byte[] codeMask = HexFormat.of().parseHex(layout.codeXorMask());
            byte[] vectorMask = HexFormat.of().parseHex(layout.vectorXorMask());
            // Only the resident vector table uses the original mask.
            // Instructions (including all overlay code) use the second mask,
            // independent of instruction length and start alignment.
            for (int i = 0; i < result.length; i++) {
                byte[] mask = section.index() == 0 && i < VECTOR_BYTES ? vectorMask : codeMask;
                result[i] ^= mask[i % mask.length];
            }
        }
        return result;
    }

    /** Decode nonempty resident MD32 vectors: big-endian halfword code indices. */
    public static List<Vector> md32Vectors(byte[] resident) {
        if (resident.length < VECTOR_BYTES) {
            throw new IllegalArgumentException("Truncated MD32 vector table");
        }
        ByteBuffer view = ByteBuffer.wrap(resident).order(ByteOrder.BIG_ENDIAN);
        List<Vector> result = new ArrayList<>();
        for (int at = 0; at < VECTOR_BYTES; at += 4) {
            long index = Integer.toUnsignedLong(view.getInt(at));
            if (index != 0) {
                long target = index * 2;
                if (target < VECTOR_BYTES || target >= resident.length) {
                    throw new IllegalArgumentException("MD32 vector points outside resident code");
                }
                result.add(new Vector(at, index, (int) target));
            }
        }
        return List.copyOf(result);
    }

    /**
     * Recover only the verified USIP vector encoding (0x400eXXXX).
     * Other entries, including the reset instruction, remain unresolved.
     */
    public static List<Vector> usipVectors(byte[] resident) {
        if (resident.length < USIP_VECTOR_BYTES) {
            throw new IllegalArgumentException("Truncated USIP vector table");
        }
        ByteBuffer view = ByteBuffer.wrap(resident).order(ByteOrder.BIG_ENDIAN);
        List<Vector> result = new ArrayList<>();
        for (int at = 0; at < USIP_VECTOR_BYTES; at += 4) {
            int word = view.getInt(at);
            if ((word & 0xffff0000) == USIP_BRANCH_PREFIX) {
                int target = at + word - USIP_BRANCH_ZERO;
                if (target >= 0 && target < resident.length && (target & 1) == 0) {
                    result.add(new Vector(at, Integer.toUnsignedLong(word), target));
                }
            }
        }
        return List.copyOf(result);
    }
}
