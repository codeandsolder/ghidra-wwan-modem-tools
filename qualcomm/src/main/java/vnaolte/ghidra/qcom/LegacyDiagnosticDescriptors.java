package vnaolte.ghidra.qcom;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CancellationException;
import java.util.function.BooleanSupplier;
import java.util.regex.Pattern;

/** Locates embedded legacy Qualcomm message descriptors in mapped 32-bit images. */
public final class LegacyDiagnosticDescriptors {
    private static final long LIMIT = 1L << 32;
    private static final int SIZE = 16;
    private static final Pattern SOURCE = Pattern.compile(
        "[A-Za-z0-9_./\\\\:+ -]+\\.(?:c|cc|cpp|cxx|h|hpp|s|asm)",
        Pattern.CASE_INSENSITIVE);

    public record Region(long start, byte[] bytes, boolean executable) {
        public Region {
            if (start < 0 || start >= LIMIT || bytes.length == 0
                    || bytes.length > LIMIT - start) {
                throw new IllegalArgumentException("Invalid 32-bit region");
            }
        }

        long end() {
            return start + bytes.length;
        }
    }

    /** The upper half of the source word and second word are deliberately raw. */
    public record Descriptor(long address, long sourceWord, long metadata,
            long formatPointer, long sourcePointer, String source, String format,
            boolean adjacentRecord) {
        public int line() {
            return (int) (sourceWord & 0xffff);
        }
    }

    /** A literal pool value and a matching instruction encoding, not a proven code reference. */
    public record LiteralCandidate(long descriptor, long literal, long instruction,
            String encoding) {}

    public record Result(List<Descriptor> descriptors, List<LiteralCandidate> literals) {
        public Result {
            descriptors = List.copyOf(descriptors);
            literals = List.copyOf(literals);
        }
    }

    private record StringKey(long address, int limit) {}

    private final List<Region> regions;
    private final Map<StringKey, String> strings = new HashMap<>();

    private LegacyDiagnosticDescriptors(List<Region> input) {
        regions = input.stream().sorted(Comparator.comparingLong(Region::start)).toList();
        for (int i = 1; i < regions.size(); i++) {
            if (regions.get(i - 1).end() > regions.get(i).start()) {
                throw new IllegalArgumentException("Overlapping mapped regions");
            }
        }
    }

    public static Result scan(List<Region> regions, BooleanSupplier cancelled) {
        return new LegacyDiagnosticDescriptors(regions).scan(cancelled);
    }

    private Result scan(BooleanSupplier cancelled) {
        List<Descriptor> candidates = new ArrayList<>();
        Set<Long> addresses = new HashSet<>();
        for (Region region : regions) {
            byte[] data = region.bytes();
            for (int off = (int) (-region.start() & 3); off < data.length; off += 4) {
                if ((off & 0xffff) < 4 && cancelled.getAsBoolean()) {
                    throw new CancellationException();
                }
                long address = region.start() + off;
                long sourceWord = word(region, off);
                int line = (int) (sourceWord & 0xffff);
                if (sourceWord < 0 || line == 0 || line == 0xffff) {
                    continue;
                }
                long sourcePointer = word(region, off + 12);
                String source = text(sourcePointer, 256);
                if (source == null || !SOURCE.matcher(source).matches()) {
                    continue;
                }
                long formatPointer = word(region, off + 8);
                String format = text(formatPointer, 4096);
                long metadata = word(region, off + 4);
                if (format == null || metadata < 0) {
                    continue;
                }
                candidates.add(new Descriptor(address, sourceWord, metadata, formatPointer,
                    sourcePointer, source, format, false));
                addresses.add(address);
            }
        }

        List<Descriptor> descriptors = candidates.stream().map(d -> new Descriptor(
            d.address(), d.sourceWord(), d.metadata(), d.formatPointer(), d.sourcePointer(),
            d.source(), d.format(), addresses.contains(d.address() - SIZE)
                || addresses.contains(d.address() + SIZE))).toList();

        Map<Long, Long> pool = new HashMap<>();
        for (Region region : regions) {
            for (int off = (int) (-region.start() & 3); off < region.bytes().length; off += 4) {
                if ((off & 0xffff) < 4 && cancelled.getAsBoolean()) {
                    throw new CancellationException();
                }
                long target = word(region, off);
                if (addresses.contains(target)) {
                    pool.put(region.start() + off, target);
                }
            }
        }

        List<LiteralCandidate> literals = new ArrayList<>();
        for (Region region : regions) {
            if (!region.executable()) {
                continue;
            }
            byte[] data = region.bytes();
            for (int off = (int) (-region.start() & 1); off + 1 < data.length; off += 2) {
                if ((off & 0xffff) < 2 && cancelled.getAsBoolean()) {
                    throw new CancellationException();
                }
                long pc = region.start() + off;
                int first = half(data, off);
                if ((first & 0xf800) == 0x4800) {
                    addLiteral(literals, pool, pc, ((pc + 4) & ~3L)
                        + (first & 0xff) * 4L, "thumb16-ldr");
                }
                // Thumb-2 literal LDR, positive or negative displacement.
                if (off + 3 < data.length && (first & 0xff7f) == 0xf85f) {
                    int second = half(data, off + 2);
                    long delta = second & 0xfff;
                    addLiteral(literals, pool, pc, ((pc + 4) & ~3L)
                        + ((first & 0x80) != 0 ? delta : -delta), "thumb32-ldr");
                }
                if ((pc & 3) == 0 && off + 3 < data.length) {
                    long instruction = word(region, off);
                    // ARM A1 LDR (literal), immediate offset, not a byte load.
                    if ((instruction >>> 28) != 0xf
                            && (instruction & 0x0f7f0000L) == 0x051f0000L) {
                        long delta = instruction & 0xfff;
                        addLiteral(literals, pool, pc, pc + 8
                            + ((instruction & 0x00800000) != 0 ? delta : -delta), "arm32-ldr");
                    }
                }
            }
        }
        return new Result(descriptors, literals);
    }

    private static void addLiteral(List<LiteralCandidate> out, Map<Long, Long> pool,
            long instruction, long literal, String encoding) {
        Long target = pool.get(literal);
        if (target != null) {
            out.add(new LiteralCandidate(target, literal, instruction, encoding));
        }
    }

    private static int half(byte[] data, int off) {
        return Byte.toUnsignedInt(data[off]) | Byte.toUnsignedInt(data[off + 1]) << 8;
    }

    private long word(Region region, int off) {
        byte[] data = region.bytes();
        if (off <= data.length - 4) {
            return Integer.toUnsignedLong(half(data, off) | half(data, off + 2) << 16);
        }
        long value = 0;
        for (int i = 0; i < 4; i++) {
            int b = byteAt(region.start() + off + i);
            if (b < 0) {
                return -1;
            }
            value |= (long) b << (8 * i);
        }
        return value;
    }

    private int byteAt(long address) {
        int lo = 0;
        int hi = regions.size();
        while (lo < hi) {
            int mid = (lo + hi) >>> 1;
            Region region = regions.get(mid);
            if (address < region.start()) {
                hi = mid;
            } else if (address >= region.end()) {
                lo = mid + 1;
            } else {
                return Byte.toUnsignedInt(region.bytes()[(int) (address - region.start())]);
            }
        }
        return -1;
    }

    private static boolean printable(int b) {
        return b >= 0x20 && b <= 0x7e || b == 9 || b == 10 || b == 13;
    }

    private String text(long address, int limit) {
        if (address < 0 || address >= LIMIT) {
            return null;
        }
        StringKey key = new StringKey(address, limit);
        // Only cache successful strings; random binary words are mostly invalid pointers.
        String cached = strings.get(key);
        if (cached != null) {
            return cached;
        }
        int first = byteAt(address);
        if (!printable(first)) {
            return null;
        }
        byte[] bytes = new byte[Math.min(64, limit)];
        bytes[0] = (byte) first;
        for (int i = 1; i <= limit; i++) {
            int b = byteAt(address + i);
            if (b == 0) {
                String s = new String(bytes, 0, i, StandardCharsets.US_ASCII);
                strings.put(key, s);
                return s;
            }
            if (i == limit || !printable(b)) {
                break;
            }
            if (i == bytes.length) {
                bytes = java.util.Arrays.copyOf(bytes, Math.min(limit, bytes.length * 2));
            }
            bytes[i] = (byte) b;
        }
        return null;
    }
}
