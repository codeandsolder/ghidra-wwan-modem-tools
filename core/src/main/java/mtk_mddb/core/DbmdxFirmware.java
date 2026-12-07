package mtk_mddb.core;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** DSP Group DBMDx boot stream, with separate word-addressed program/data spaces. */
public final class DbmdxFirmware {
    public enum Space { PROGRAM, DATA }
    public record Segment(Space space, long wordAddress, int wordCount, int fileOffset) {
        public long endWordExclusive() {
            return wordAddress + wordCount;
        }
    }
    public record Image(List<Segment> segments, String checksumHex) {
        public Image {
            segments = List.copyOf(segments);
        }
    }
    public record Branch(long sourceWord, long targetWord) {}

    private DbmdxFirmware() {}

    public static Image parse(byte[] source) {
        Image image = parseLayout(source);
        long expected = Integer.toUnsignedLong(ByteBuffer.wrap(source).order(ByteOrder.LITTLE_ENDIAN)
            .getInt(source.length - 4));
        if (checksum(source, image) != expected) {
            throw new IllegalArgumentException("DBMDx boot checksum mismatch");
        }
        return image;
    }

    /** Recompute a boot stream trailer after intentional modifications.
     * The record layout must be valid; the existing checksum may be stale. */
    public static byte[] repairChecksum(byte[] source) {
        Image image = parseLayout(source);
        byte[] result = source.clone();
        ByteBuffer.wrap(result).order(ByteOrder.LITTLE_ENDIAN)
            .putInt(result.length - 4, (int) checksum(source, image));
        return result;
    }

    private static long checksum(byte[] source, Image image) {
        var b = ByteBuffer.wrap(source).order(ByteOrder.LITTLE_ENDIAN);
        // Sum the command bytes, address/count words, and unsigned 16-bit payload.
        // The boot ROM includes the checksum-request command 5a 0e.
        long sum = 0x5a + 0x0e;
        for (Segment s : image.segments()) {
            sum += 0x5a + (s.space() == Space.PROGRAM ? 1 : 2)
                + s.wordAddress() + s.wordCount();
            int end = s.fileOffset() + 2 * s.wordCount();
            for (int offset = s.fileOffset(); offset < end; offset += 2) {
                sum += Short.toUnsignedInt(b.getShort(offset));
            }
        }
        return sum & 0xffffffffL;
    }

    private static Image parseLayout(byte[] source) {
        if (source.length < 16 || (source.length & 1) != 0) {
            throw new IllegalArgumentException("Invalid DBMDx boot stream size");
        }
        var b = ByteBuffer.wrap(source).order(ByteOrder.LITTLE_ENDIAN);
        int limit = source.length - 4;
        List<Segment> segments = new ArrayList<>();
        int cursor = 0;
        while (cursor < limit) {
            if (limit - cursor < 10 || Byte.toUnsignedInt(source[cursor]) != 0x5a) {
                throw new IllegalArgumentException("Invalid DBMDx boot record");
            }
            Space space = switch (source[cursor + 1]) {
                case 1 -> Space.PROGRAM;
                case 2 -> Space.DATA;
                default -> throw new IllegalArgumentException("Unsupported DBMDx record type");
            };
            long words = Integer.toUnsignedLong(b.getInt(cursor + 2));
            long address = Integer.toUnsignedLong(b.getInt(cursor + 6));
            int payload = cursor + 10;
            if (words == 0 || words > (limit - payload) / 2L
                    || address + words > 0x100000000L) {
                throw new IllegalArgumentException("Invalid DBMDx segment extent");
            }
            segments.add(new Segment(space, address, (int) words, payload));
            cursor = payload + 2 * (int) words;
        }
        // A boot stream may contain repeated writes. Preserve order and extents;
        // the loader must reject conflicting overlays instead of flattening them.
        return new Image(segments, java.util.HexFormat.of().formatHex(source, limit, source.length));
    }

    public static byte[] extract(byte[] source, Segment segment) {
        long end = segment.fileOffset() + 2L * segment.wordCount();
        if (segment.fileOffset() < 0 || segment.wordCount() <= 0 || end > source.length - 4L) {
            throw new IllegalArgumentException("Invalid DBMDx source segment");
        }
        return Arrays.copyOfRange(source, segment.fileOffset(), (int) end);
    }

    /** Verify the supported non-overlapping image and common reset-vector encoding.
     * This is a format discriminator, not a checksum or authenticity check. */
    public static long resetTarget(byte[] source, Image image) {
        List<Segment> sorted = image.segments().stream().sorted(
            java.util.Comparator.comparing(Segment::space).thenComparingLong(Segment::wordAddress)).toList();
        Segment previous = null;
        Segment vectors = null;
        for (Segment s : sorted) {
            if (previous != null && previous.space() == s.space()
                    && previous.endWordExclusive() > s.wordAddress()) {
                throw new IllegalArgumentException("Overlapping DBMDx memory writes");
            }
            if (s.space() == Space.PROGRAM && s.wordAddress() == 0) {
                vectors = s;
            }
            previous = s;
        }
        if (vectors == null || vectors.wordCount() < 2) {
            throw new IllegalArgumentException("Missing DBMDx reset vector");
        }
        ByteBuffer b = ByteBuffer.wrap(extract(source, vectors)).order(ByteOrder.LITTLE_ENDIAN);
        if (Short.toUnsignedInt(b.getShort()) != 0x0e00) {
            throw new IllegalArgumentException("Unrecognized DBMDx reset vector");
        }
        long target = Short.toUnsignedInt(b.getShort());
        if (!containsProgram(image, target)) {
            throw new IllegalArgumentException("Unmapped DBMDx reset target");
        }
        return target;
    }

    private static boolean containsProgram(Image image, long word) {
        return image.segments().stream().anyMatch(s -> s.space() == Space.PROGRAM
            && s.wordAddress() <= word && word < s.endWordExclusive());
    }

    /** Candidate absolute branches with the same opcode as the reset vector.
     * Scans word positions, not recovered instruction boundaries. */
    public static List<Branch> branchCandidates(byte[] source, Image image) {
        List<Branch> result = new ArrayList<>();
        for (Segment s : image.segments()) {
            if (s.space() != Space.PROGRAM) {
                continue;
            }
            ByteBuffer b = ByteBuffer.wrap(extract(source, s)).order(ByteOrder.LITTLE_ENDIAN);
            for (int i = 0; i + 1 < s.wordCount(); i++) {
                if (Short.toUnsignedInt(b.getShort(i * 2)) == 0x0e00) {
                    long target = Short.toUnsignedInt(b.getShort(i * 2 + 2));
                    if (containsProgram(image, target)) {
                        result.add(new Branch(s.wordAddress() + i, target));
                    }
                }
            }
        }
        return List.copyOf(result);
    }
}
