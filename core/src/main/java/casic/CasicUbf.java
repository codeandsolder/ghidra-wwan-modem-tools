package casic;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.zip.CRC32;

/** CASIC UBF container and URANUS6 startup-layout reconstruction. */
public final class CasicUbf {
    public static final int MIN_HEADER_BYTES = 0xd0;
    public static final long IMAGE_BASE = 0x10000000L;
    private static final int CRC_BYTES = 4;
    private static final byte[] ZERO_TAIL = {
        8, 0x34, 0, 0x22, 0, (byte)0xe0, 0x42, 0x54,
        1, 0x39, (byte)0xfc, (byte)0xd5, 0x70, 0x47, 0, 0
    };

    private CasicUbf() {}

    public record Metadata(String model, String version, String buildPath, String timestamp) {}
    public record Header(int length, long flashOffset, int payloadOffset, int codeType, Metadata metadata) {}
    public record Block(int fileOffset, Header header) {}
    public record ScrambleRegion(int start, int end, int mask) {
        public ScrambleRegion {
            if (start < 0 || end <= start || (start & 3) != 0 || (end & 3) != 0) {
                throw new IllegalArgumentException("Invalid aligned CASIC scramble region");
            }
        }
    }
    public record Startup(long stackTop, long reset, long zeroStart, long zeroLength,
                          long trampoline, ScrambleRegion region) {}
    public record Vector(int index, long address) {}
    public record LocatedImage(int sourceOffset, int length, Optional<Header> containerHeader, Startup startup) {
        public byte[] stored(byte[] source) {
            return Arrays.copyOfRange(source, sourceOffset, sourceOffset + length);
        }

        public byte[] decoded(byte[] source) {
            return transform(stored(source), startup.region());
        }
    }

    private static int word(byte[] data, int offset) {
        return Byte.toUnsignedInt(data[offset]) | Byte.toUnsignedInt(data[offset + 1]) << 8
            | Byte.toUnsignedInt(data[offset + 2]) << 16 | data[offset + 3] << 24;
    }

    private static long unsignedWord(byte[] data, int offset) {
        return Integer.toUnsignedLong(word(data, offset));
    }

    private static String text(byte[] bytes, int start, int end) {
        int stop = start;
        while (stop < end && bytes[stop] != 0) {
            stop++;
        }
        return new String(bytes, start, stop - start, StandardCharsets.US_ASCII);
    }

    /** Parse a documented ATGM UBF header; offsets are relative to its block. */
    private static Header header(byte[] source, int start) {
        if (source.length - start < MIN_HEADER_BYTES + CRC_BYTES
                || source[start] != 0x41 || source[start + 1] != 0x54) {
            throw new IllegalArgumentException("Not a CASIC UBF container");
        }
        long length = unsignedWord(source, start + 2);
        long flashOffset = unsignedWord(source, start + 6);
        long payloadOffset = unsignedWord(source, start + 10);
        int type = Short.toUnsignedInt(ByteBuffer.wrap(source, start + 14, 2)
            .order(ByteOrder.LITTLE_ENDIAN).getShort());
        if (payloadOffset < MIN_HEADER_BYTES || payloadOffset > source.length - start - CRC_BYTES
                || length == 0 || length > source.length - start - payloadOffset - CRC_BYTES
                || (length & 3) != 0 || type == 0) {
            throw new IllegalArgumentException("Malformed CASIC UBF block");
        }
        return new Header((int)length, flashOffset, (int)payloadOffset, type,
            new Metadata(text(source, start + 0x10, start + 0x20),
                text(source, start + 0x20, start + 0x30),
                text(source, start + 0x30, start + 0xb0),
                text(source, start + 0xb0, start + 0xd0)));
    }

    /** Validate all concatenated blocks, including blocks of unrecognized nonzero types. */
    public static List<Block> blocks(byte[] source) {
        List<Block> result = new ArrayList<>();
        int start = 0;
        while (start < source.length) {
            Header h = header(source, start);
            int begin = start + h.payloadOffset();
            int end = begin + h.length();
            int xor = 0;
            for (int i = begin; i < end; i += 4) {
                xor ^= word(source, i);
            }
            if (xor != word(source, end)) {
                throw new IllegalArgumentException("CASIC UBF XOR checksum mismatch");
            }
            result.add(new Block(start, h));
            start = end + CRC_BYTES;
        }
        if (result.isEmpty()) {
            throw new IllegalArgumentException("Empty CASIC UBF");
        }
        return List.copyOf(result);
    }

    public static Header header(byte[] source) {
        return singleBlock(source).header();
    }

    private static Block singleBlock(byte[] source) {
        List<Block> all = blocks(source);
        if (all.size() != 1) {
            throw new IllegalArgumentException("Expected a single CASIC UBF block");
        }
        return all.getFirst();
    }

    public static byte[] payload(byte[] source) {
        return payload(source, singleBlock(source));
    }

    private static byte[] payload(byte[] source, Block b) {
        int begin = b.fileOffset() + b.header().payloadOffset();
        return Arrays.copyOfRange(source, begin, begin + b.header().length());
    }

    /** Select exactly one navigation block, avoiding silent ambiguity in multi-image packages. */
    public static Block navigationBlock(byte[] source) {
        List<Block> candidates = blocks(source).stream()
            .filter(b -> b.header().codeType() == 1).toList();
        if (candidates.size() != 1) {
            throw new IllegalArgumentException("Expected exactly one CASIC navigation block");
        }
        return candidates.getFirst();
    }

    private static boolean navigationCrc(byte[] source, int start, int length) {
        CRC32 crc = new CRC32();
        crc.update(source, start, length);
        return crc.getValue() == 0xffffffffL;
    }

    /** URANUS6 navigation image adds an internal CRC32 residue beyond the UBF XOR. */
    public static byte[] navigationImage(byte[] source) {
        Block block = navigationBlock(source);
        int start = block.fileOffset() + block.header().payloadOffset();
        if (!navigationCrc(source, start, block.header().length())) {
            throw new IllegalArgumentException("URANUS6 image CRC mismatch");
        }
        return payload(source, block);
    }

    /**
     * Locate a checksum-valid navigation image in a vendor package or in a raw GNS/flash dump.
     * Raw flash positions are file offsets, not claimed physical flash addresses. The observed
     * startup epilogue and Cortex-M vector/zero-init constraints apply to every candidate.
     */
    public static LocatedImage locate(byte[] source) {
        if (source.length >= 2 && source[0] == 0x41 && source[1] == 0x54) {
            Block block = navigationBlock(source);
            int start = block.fileOffset() + block.header().payloadOffset();
            int length = block.header().length();
            if (!navigationCrc(source, start, length)) {
                throw new IllegalArgumentException("URANUS6 image CRC mismatch");
            }
            byte[] image = Arrays.copyOfRange(source, start, start + length);
            return new LocatedImage(start, length, Optional.of(block.header()), discoverStartup(image));
        }

        List<Integer> ends = new ArrayList<>();
        int firstTailWord = word(ZERO_TAIL, 0);
        for (int tail = 0x100; tail <= source.length - 20; tail += 4) {
            if (word(source, tail) == firstTailWord
                    && Arrays.equals(source, tail, tail + ZERO_TAIL.length,
                        ZERO_TAIL, 0, ZERO_TAIL.length)) {
                ends.add(tail + 20);
            }
        }
        if (ends.isEmpty()) {
            throw new IllegalArgumentException("No CASIC navigation startup tail");
        }
        LocatedImage found = null;
        for (int start = 0; start <= source.length - 0x114; start += 4) {
            long stack = unsignedWord(source, start);
            long reset = unsignedWord(source, start + 4);
            if (stack <= IMAGE_BASE + 0x114 || stack >= IMAGE_BASE + 0x1000000L
                    || (stack & 7) != 0 || (reset & 1) == 0
                    || reset < IMAGE_BASE || reset >= stack) {
                continue;
            }
            int minimum = start + (int)Math.max(0x114, reset - IMAGE_BASE + CRC_BYTES + 1);
            long maximum = start + stack - IMAGE_BASE - 1;
            for (int end : ends) {
                if (end < minimum) {
                    continue;
                }
                if (end > maximum) {
                    break;
                }
                int length = end - start;
                if (!navigationCrc(source, start, length)) {
                    continue;
                }
                Startup startup;
                try {
                    startup = discoverStartup(Arrays.copyOfRange(source, start, end));
                } catch (IllegalArgumentException ex) {
                    continue;
                }
                if (found != null) {
                    throw new IllegalArgumentException("Multiple CASIC navigation images in raw input");
                }
                found = new LocatedImage(start, length, Optional.empty(), startup);
            }
        }
        if (found == null) {
            throw new IllegalArgumentException("No checksum-valid CASIC navigation image in raw input");
        }
        return found;
    }

    public static Metadata metadata(byte[] source) {
        return navigationBlock(source).header().metadata();
    }

    /** Apply the observed address-index OR-mask XOR transform; also its own inverse. */
    public static byte[] transform(byte[] image, ScrambleRegion region) {
        if (region.end() > image.length - CRC_BYTES) {
            throw new IllegalArgumentException("CASIC scramble region exceeds image");
        }
        byte[] decoded = image.clone();
        ByteBuffer output = ByteBuffer.wrap(decoded).order(ByteOrder.LITTLE_ENDIAN);
        for (int off = region.start(); off < region.end(); off += 4) {
            output.putInt(off, word(image, off) ^ (region.mask() | ((off - region.start()) / 4)));
        }
        return decoded;
    }

    private static boolean thumbInImage(long target, int imageLength) {
        return (target & 1) != 0 && target >= IMAGE_BASE && target - IMAGE_BASE < imageLength - CRC_BYTES;
    }

    /**
     * Recover region using the observed compiler startup zero routine and its inline arguments.
     * This is a structural detector, not a blanket claim that all CASIC chips use this layout.
     * Call transform with an explicitly established region for other specimens.
     */
    public static Startup discoverStartup(byte[] image) {
        int end = image.length - 20;
        if (end < 0x100 || (image.length & 3) != 0
                || !Arrays.equals(image, end, end + ZERO_TAIL.length, ZERO_TAIL, 0, ZERO_TAIL.length)) {
            throw new IllegalArgumentException("Unsupported CASIC startup tail");
        }
        long stack = unsignedWord(image, 0);
        long reset = unsignedWord(image, 4);
        if (!thumbInImage(reset, image.length) || stack <= IMAGE_BASE + image.length
                || stack >= IMAGE_BASE + 0x1000000L || (stack & 7) != 0) {
            throw new IllegalArgumentException("Invalid CASIC Cortex-M vector table");
        }
        int table = end - 20;
        List<Startup> matches = new ArrayList<>();
        for (int start = 0x100; start < table - 12; start += 4) {
            int mask = word(image, start);
            if (word(image, start - 4) != 0 || (mask & 3) != 2 || word(image, start + 4) != (mask | 1)
                    || word(image, start + 8) != (mask | 2)) {
                continue;
            }
            ScrambleRegion region = new ScrambleRegion(start, end, mask);
            if (decodedWord(image, region, table) != (int)(IMAGE_BASE + end - 4 + 1)
                    || decodedWord(image, region, end - 4) != 0x68616820) {
                continue;
            }
            long zeroStart = Integer.toUnsignedLong(decodedWord(image, region, table + 4));
            long zeroLength = Integer.toUnsignedLong(decodedWord(image, region, table + 8));
            long trampoline = Integer.toUnsignedLong(decodedWord(image, region, table + 12));
            if (zeroStart < IMAGE_BASE + image.length || zeroStart >= stack
                    || zeroLength == 0 || zeroLength > stack - zeroStart
                    || !thumbInImage(trampoline, image.length)
                    || reset - IMAGE_BASE < start || reset - IMAGE_BASE >= end) {
                continue;
            }
            matches.add(new Startup(stack, reset, zeroStart, zeroLength, trampoline, region));
        }
        if (matches.size() != 1) {
            throw new IllegalArgumentException("No unique CASIC scramble layout");
        }
        return matches.getFirst();
    }

    private static int decodedWord(byte[] image, ScrambleRegion region, int offset) {
        return word(image, offset) ^ (region.mask() | ((offset - region.start()) / 4));
    }

    public static byte[] decode(byte[] source) {
        return locate(source).decoded(source);
    }

    /** Consecutive Cortex-M vector table ending at the earliest code destination. */
    public static List<Vector> vectors(byte[] image) {
        List<Vector> result = new ArrayList<>();
        if (image.length < 64 || !thumbInImage(unsignedWord(image, 4), image.length)) {
            throw new IllegalArgumentException("Invalid CASIC vectors");
        }
        int end = Math.min(image.length - CRC_BYTES, 0x400);
        for (int i = 1; i * 4 < end; i++) {
            long target = unsignedWord(image, i * 4);
            if (target == 0) {
                continue;
            }
            if (!thumbInImage(target, image.length)) {
                break;
            }
            long addr = target & ~1L;
            end = Math.min(end, (int)(addr - IMAGE_BASE));
            result.add(new Vector(i, addr));
        }
        return List.copyOf(result);
    }
}
