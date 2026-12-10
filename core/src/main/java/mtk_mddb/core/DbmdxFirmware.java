package mtk_mddb.core;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;

/** DSP Group DBMDx boot stream, with separate word-addressed program/data spaces. */
public final class DbmdxFirmware {
    public enum Space { PROGRAM, DATA }
    public record Segment(Space space, long wordAddress, int wordCount, int fileOffset) {
        public long endWordExclusive() {
            return wordAddress + wordCount;
        }
    }
    /** Ordered boot writes and a separate address index for static analysis.
     * Raw stream order remains authoritative for checksum calculation. */
    public static final class Image {
        private final List<Segment> segments;
        private final String checksumHex;
        private final List<Segment> program;
        private final List<Segment> data;
        private final boolean disjoint;

        private Image(List<Segment> segments, String checksumHex) {
            this.segments = List.copyOf(segments);
            this.checksumHex = checksumHex;
            program = sorted(Space.PROGRAM);
            data = sorted(Space.DATA);
            disjoint = disjoint(program) && disjoint(data);
        }

        public List<Segment> segments() {
            return segments;
        }

        public String checksumHex() {
            return checksumHex;
        }

        private List<Segment> sorted(Space space) {
            return segments.stream().filter(s -> s.space() == space)
                .sorted(Comparator.comparingLong(Segment::wordAddress)).toList();
        }

        private static boolean disjoint(List<Segment> regions) {
            long end = 0;
            for (Segment region : regions) {
                if (region.wordAddress() < end) {
                    return false;
                }
                end = region.endWordExclusive();
            }
            return true;
        }

        void requireDisjoint() {
            if (!disjoint) {
                throw new IllegalArgumentException("Overlapping DBMDx memory writes");
            }
        }

        /** Find a single mapped region containing the entire requested extent.
         * Adjacent records are not silently joined into an instruction or string. */
        Segment segmentAt(Space space, long address, int words) {
            requireDisjoint();
            if (address < 0 || words <= 0) {
                return null;
            }
            List<Segment> regions = switch (space) {
                case PROGRAM -> program;
                case DATA -> data;
            };
            int lo = 0;
            int hi = regions.size();
            while (lo < hi) {
                int mid = lo + (hi - lo) / 2;
                if (regions.get(mid).wordAddress() <= address) {
                    lo = mid + 1;
                } else {
                    hi = mid;
                }
            }
            if (lo == 0) {
                return null;
            }
            Segment region = regions.get(lo - 1);
            return region.endWordExclusive() - address >= words ? region : null;
        }
    }
    public enum FlowKind { ABSOLUTE, RELATIVE_16, RELATIVE_32 }
    public enum FlowEffect { JUMP, CONDITIONAL_JUMP, CALL }
    public record Branch(long sourceWord, long targetWord, FlowKind kind, int opcode,
                         Integer selector, boolean mapped, FlowEffect effect, int instructionWords,
                         Integer candidateDelayInstructions) {}
    public record Immediate(long sourceWord, int selector, long value, boolean mappedData) {}
    public enum DumpBus { AUDIO, PERIPHERAL }
    public record DiagnosticBank(DumpBus bus, String name, long base, int dumpLimit,
                                 long sourceWord, long nameWord) {}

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
        Segment vectors = image.segmentAt(Space.PROGRAM, 0, 2);
        if (vectors == null) {
            throw new IllegalArgumentException("Missing DBMDx reset vector");
        }
        ByteBuffer b = ByteBuffer.wrap(extract(source, vectors)).order(ByteOrder.LITTLE_ENDIAN);
        int opcode = Short.toUnsignedInt(b.getShort());
        if ((opcode & 0xff3f) != 0x0e00) {
            throw new IllegalArgumentException("Unrecognized DBMDx reset vector");
        }
        long target = absoluteTarget(opcode, Short.toUnsignedInt(b.getShort()));
        if (!containsProgram(image, target)) {
            throw new IllegalArgumentException("Unmapped DBMDx reset target");
        }
        return target;
    }

    private static boolean containsProgram(Image image, long word) {
        return contains(image, Space.PROGRAM, word);
    }

    private static boolean contains(Image image, Space space, long word) {
        return image.segmentAt(space, word, 1) != null;
    }

    private static long absoluteTarget(int opcode, int operand) {
        return ((long) (opcode & 0xc0) << 10) | operand;
    }

    private static int word(ByteBuffer b, int index) {
        return Short.toUnsignedInt(b.getShort(index * 2));
    }

    private static long wideOperand(ByteBuffer b, int index) {
        return ((long) word(b, index) << 16) | word(b, index + 1);
    }

    private static boolean relative16(int opcode) {
        return opcode == 0xd29b || opcode == 0xd69b || opcode == 0xda9b || opcode == 0xde9b;
    }

    private static boolean relative32(int opcode, int selector) {
        return opcode == 0xfc59 && selector == 0x0180
            || opcode == 0xfc5b && (selector & 0x9fff) == 0x0180;
    }

    /** Evidence from relocated code across DBMD8 images. Raw word positions may
     * contain operands or data, so candidates are not recovered instructions.
     * Unmapped candidates are retained, not silently counted as valid edges. */
    public static List<Branch> branchCandidates(byte[] source, Image image) {
        image.requireDisjoint();
        List<Branch> result = new ArrayList<>();
        for (Segment s : image.segments()) {
            if (s.space() != Space.PROGRAM) {
                continue;
            }
            ByteBuffer b = ByteBuffer.wrap(extract(source, s)).order(ByteOrder.LITTLE_ENDIAN);
            for (int i = 0; i + 1 < s.wordCount(); i++) {
                long address = s.wordAddress() + i;
                int opcode = word(b, i);
                int operand = word(b, i + 1);
                long target;
                FlowKind kind;
                FlowEffect effect;
                Integer selector = null;
                Integer delay = null;
                int length = 2;
                if ((opcode & 0xff00) == 0x0e00) {
                    target = absoluteTarget(opcode, operand);
                    kind = FlowKind.ABSOLUTE;
                    effect = (opcode & 0x3f) == 0 ? FlowEffect.JUMP : FlowEffect.CONDITIONAL_JUMP;
                } else if (relative16(opcode)) {
                    target = address + 2 + (short) operand;
                    kind = FlowKind.RELATIVE_16;
                    effect = FlowEffect.CALL;
                    delay = (opcode >>> 10) & 3;
                } else if (opcode == 0xfe19 && i + 2 < s.wordCount() && (operand & 0x9678) == 0) {
                    target = address + 3 + (short) word(b, i + 2);
                    kind = FlowKind.RELATIVE_16;
                    effect = FlowEffect.CONDITIONAL_JUMP;
                    selector = operand;
                    delay = (operand >>> 13) & 3;
                    length = 3;
                } else if (opcode == 0xfc58 && i + 3 < s.wordCount()
                        && (operand & 0x9ff8) == 0x0180 && word(b, i + 2) <= 3) {
                    target = wideOperand(b, i + 2);
                    kind = FlowKind.ABSOLUTE;
                    effect = (operand & 7) == 0 ? FlowEffect.JUMP : FlowEffect.CONDITIONAL_JUMP;
                    selector = operand;
                    delay = (operand >>> 13) & 3;
                    length = 4;
                } else if (i + 3 < s.wordCount() && relative32(opcode, operand)) {
                    target = address + 4 + (int) wideOperand(b, i + 2);
                    kind = FlowKind.RELATIVE_32;
                    selector = operand;
                    effect = opcode == 0xfc59 ? FlowEffect.JUMP : FlowEffect.CALL;
                    delay = (operand >>> 13) & 3;
                    length = 4;
                } else {
                    continue;
                }
                result.add(new Branch(address, target, kind, opcode, selector,
                    containsProgram(image, target), effect, length, delay));
            }
        }
        return List.copyOf(result);
    }

    /** FC48 carries an immediate in high-word, low-word order despite LE16
     * storage. The selector and value are preserved without inventing registers. */
    public static List<Immediate> immediateCandidates(byte[] source, Image image) {
        image.requireDisjoint();
        List<Immediate> result = new ArrayList<>();
        for (Segment s : image.segments()) {
            if (s.space() != Space.PROGRAM) {
                continue;
            }
            ByteBuffer b = ByteBuffer.wrap(extract(source, s)).order(ByteOrder.LITTLE_ENDIAN);
            for (int i = 0; i + 3 < s.wordCount(); i++) {
                if (word(b, i) == 0xfc48) {
                    long value = wideOperand(b, i + 2);
                    result.add(new Immediate(s.wordAddress() + i, word(b, i + 1), value,
                        contains(image, Space.DATA, value)));
                }
            }
        }
        return List.copyOf(result);
    }

    private static String bankName(byte[] source, Image image, long address) {
        Segment s = image.segmentAt(Space.DATA, address, 1);
        if (s == null) {
            return null;
        }
        int start = (int) (address - s.wordAddress());
        ByteBuffer b = ByteBuffer.wrap(source).order(ByteOrder.LITTLE_ENDIAN);
        StringBuilder name = new StringBuilder();
        for (int i = start; i < s.wordCount() && i - start <= 32; i++) {
            int ch = Short.toUnsignedInt(b.getShort(s.fileOffset() + 2 * i));
            if (ch == 0) {
                return name.length() >= 2 ? name.toString() : null;
            }
            if (!(ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '-' || ch == '_')) {
                return null;
            }
            name.append((char) ch);
        }
        return null;
    }

    private record NamePointer(long address, int words) {}

    private static NamePointer namePointer(ByteBuffer b, int i, int count) {
        if (i + 1 >= count) {
            return null;
        }
        int op = word(b, i);
        int next = word(b, i + 1);
        if (op == 0x5e08) {
            return new NamePointer(next, 2);
        }
        if (op == 0xfe0a && next == 0x0988 && i + 2 < count) {
            return new NamePointer(word(b, i + 2), 3);
        }
        if (i + 3 < count && (op == 0xfc48 && next == 0x0188
                || op == 0xfc4a && next == 0x0988)) {
            return new NamePointer(wideOperand(b, i + 2), 4);
        }
        return null;
    }

    private record DumpArgs(DumpBus bus, long base, int limit, int nameIndex) {}

    private static DumpArgs dumpArgs(ByteBuffer b, int i, int count) {
        if (i + 4 >= count) {
            return null;
        }
        int op = word(b, i);
        if (op == 0xfc4e && word(b, i + 1) == 0x0989
                && i + 6 < count && word(b, i + 4) == 0x5e0a) {
            return new DumpArgs(DumpBus.PERIPHERAL, wideOperand(b, i + 2), word(b, i + 5), i + 6);
        }
        if (op == 0x7f60 && word(b, i + 1) == 0x5e0a) {
            return new DumpArgs(DumpBus.PERIPHERAL, 0, word(b, i + 2), i + 3);
        }
        if (op != 0x5e0a) {
            return null;
        }
        int extent = word(b, i + 1);
        if (word(b, i + 2) == 0x5e1d) {
            return new DumpArgs(DumpBus.AUDIO, (long) word(b, i + 3) << 16, extent, i + 4);
        }
        if (i + 6 < count && word(b, i + 2) == 0xfc48 && word(b, i + 3) == 0x0189) {
            return new DumpArgs(DumpBus.AUDIO, wideOperand(b, i + 4), extent, i + 6);
        }
        return null;
    }

    /** Recover named register-bank dump arguments from the stock debug routine.
     * The bus variants have overlapping numeric addresses: do not flatten them.
     * The limit is a firmware argument, not a claimed physical memory size. */
    public static List<DiagnosticBank> diagnosticBanks(byte[] source, Image image) {
        image.requireDisjoint();
        List<DiagnosticBank> result = new ArrayList<>();
        for (Segment s : image.segments()) {
            if (s.space() != Space.PROGRAM) {
                continue;
            }
            ByteBuffer b = ByteBuffer.wrap(extract(source, s)).order(ByteOrder.LITTLE_ENDIAN);
            int count = s.wordCount();
            for (int i = 0; i + 4 < count; i++) {
                DumpArgs args = dumpArgs(b, i, count);
                if (args == null) {
                    continue;
                }
                NamePointer ptr = namePointer(b, args.nameIndex(), count);
                if (ptr == null || args.nameIndex() + ptr.words() > count) {
                    continue;
                }
                String name = bankName(source, image, ptr.address());
                if (name != null) {
                    result.add(new DiagnosticBank(args.bus(), name, args.base(), args.limit(),
                        s.wordAddress() + i, ptr.address()));
                }
            }
        }
        return List.copyOf(result);
    }

}
