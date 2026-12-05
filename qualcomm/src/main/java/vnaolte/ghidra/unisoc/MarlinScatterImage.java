package vnaolte.ghidra.unisoc;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.BitSet;
import java.util.TreeSet;
import java.util.List;

/** Marlin2 scatter-loader variant: staged compressed RW, literal/zero/short-distance runs. */
public final class MarlinScatterImage {
    private static final long ADDRESS_LIMIT = 1L << 32;
    private static final int MAX_REGION = 64 * 1024 * 1024;
    public enum Operation { COPY, DECOMPRESS, ZERO }
    public record Region(long source, long destination, int length, Operation operation) {}
    public record Decoded(byte[] bytes, int consumed) {}
    public record Restored(Region region, byte[] bytes) {}
    public record RuntimeRegion(long address, byte[] bytes, Operation operation) {}
    private MarlinScatterImage() {}

    /** Parse the verified startup variant, rejecting other scatter-loader implementations. */
    public static List<Region> parse(byte[] image) throws IOException {
        ByteBuffer data = ByteBuffer.wrap(image).order(ByteOrder.LITTLE_ENDIAN);
        if (image.length < 0x1ec || data.getInt(0x124) != 0xe890a00a ||
                data.getInt(0x158) != 0xf04f440a || data.getInt(0x1b4) != 0xbf243a10 ||
                data.getInt(0x1d0) != 0x24002300) {
            throw new IOException("Unrecognized Marlin scatter startup");
        }
        long start = 0x150L + data.getInt(0x150);
        long end = 0x150L + data.getInt(0x154);
        if (start < 0 || end <= start || end > image.length || (end - start) % 16 != 0) {
            throw new IOException("Invalid Marlin scatter table");
        }
        List<Region> regions = new ArrayList<>();
        for (int p = (int) start; p < end; p += 16) {
            long source = Integer.toUnsignedLong(data.getInt(p));
            long destination = Integer.toUnsignedLong(data.getInt(p + 4));
            long size = Integer.toUnsignedLong(data.getInt(p + 8));
            long handler = Integer.toUnsignedLong(data.getInt(p + 12));
            if ((handler & 1) != 0) {
                handler = (start - 1 - handler) & 0xffffffffL;
            }
            Operation operation = switch ((int) handler) {
                case 0x158 -> Operation.DECOMPRESS;
                case 0x1b4 -> Operation.COPY;
                case 0x1d0 -> Operation.ZERO;
                default -> throw new IOException("Unknown Marlin scatter handler");
            };
            if (size == 0 || size > MAX_REGION || size > ADDRESS_LIMIT - destination) {
                throw new IOException("Invalid Marlin scatter region");
            }
            if (operation != Operation.DECOMPRESS && ((destination | size) & 3) != 0) {
                throw new IOException("Unaligned Marlin scatter word operation");
            }
            if (operation == Operation.COPY && ((source & 3) != 0 ||
                    (source < destination + size && destination < source + size))) {
                throw new IOException("Unaligned or overlapping Marlin scatter copy");
            }
            regions.add(new Region(source, destination, (int) size, operation));
        }
        return List.copyOf(regions);
    }

    /** Replay the ordered operations. A prior COPY may be the source of a later decompression. */
    public static List<Restored> restore(byte[] image) throws IOException {
        List<Restored> restored = new ArrayList<>();
        long total = 0;
        for (Region region : parse(image)) {
            total += region.length();
            if (total > MAX_REGION) {
                throw new IOException("Marlin scatter output limit exceeded");
            }
            byte[] result;
            if (region.operation() == Operation.ZERO) {
                result = new byte[region.length()];
            } else if (region.operation() == Operation.COPY) {
                result = readRange(image, restored, region.source(), region.length());
            } else {
                // The verified variant stages the packed stream in an earlier COPY. Its
                // extent is the input bound, not the output length or rest of the file.
                Restored staged = null;
                for (Restored previous : restored) {
                    if (previous.region().destination() == region.source()) {
                        staged = previous;
                    }
                }
                if (staged == null || staged.region().operation() != Operation.COPY) {
                    throw new IOException("Marlin packed stream is not staged by COPY");
                }
                byte[] packed = readRange(image, restored, region.source(), staged.region().length());
                result = decode(packed, region.length()).bytes();
            }
            restored.add(new Restored(region, result));
        }
        return List.copyOf(restored);
    }

    /** Disjoint final writes; later writes override earlier staging buffers. */
    public static List<RuntimeRegion> runtimeRegions(byte[] image) throws IOException {
        List<Restored> writes = restore(image);
        var boundaries = new TreeSet<Long>();
        for (Restored entry : writes) {
            boundaries.add(entry.region().destination());
            boundaries.add(entry.region().destination() + entry.region().length());
        }
        List<Long> points = List.copyOf(boundaries);
        List<RuntimeRegion> result = new ArrayList<>();
        int p = 0;
        while (p + 1 < points.size()) {
            long start = points.get(p);
            Restored winner = writerAt(writes, start);
            int next = p + 1;
            if (winner != null) {
                while (next + 1 < points.size() && winner.equals(writerAt(writes, points.get(next)))) {
                    next++;
                }
                int from = (int) (start - winner.region().destination());
                int to = (int) (points.get(next) - winner.region().destination());
                result.add(new RuntimeRegion(start, Arrays.copyOfRange(winner.bytes(), from, to),
                        winner.region().operation()));
            }
            p = next;
        }
        return List.copyOf(result);
    }

    private static Restored writerAt(List<Restored> writes, long address) {
        for (int i = writes.size() - 1; i >= 0; i--) {
            Restored entry = writes.get(i);
            long start = entry.region().destination();
            if (address >= start && address - start < entry.region().length()) {
                return entry;
            }
        }
        return null;
    }

    private static byte[] readRange(byte[] image, List<Restored> restored, long source, int length)
            throws IOException {
        if (length > ADDRESS_LIMIT - source) {
            throw new IOException("Marlin source wraps");
        }
        byte[] bytes = new byte[length];
        // Overlay writes in execution order; require that all requested bytes are backed.
        BitSet covered = new BitSet(length);
        overlay(source, bytes, covered, 0, image);
        for (Restored entry : restored) {
            overlay(source, bytes, covered, entry.region().destination(), entry.bytes());
        }
        if (covered.nextClearBit(0) < length) {
            throw new IOException("Unmapped Marlin scatter source");
        }
        return bytes;
    }

    private static void overlay(long start, byte[] destination, BitSet covered,
            long sourceStart, byte[] source) {
        long lo = Math.max(start, sourceStart);
        long hi = Math.min(start + destination.length, sourceStart + source.length);
        if (lo < hi) {
            int offset = (int) (lo - start);
            int length = (int) (hi - lo);
            System.arraycopy(source, (int) (lo - sourceStart), destination, offset, length);
            covered.set(offset, offset + length);
        }
    }

    /** Decode exactly length bytes, including zero runs and overlapping one-byte-distance matches. */
    public static Decoded decode(byte[] input, int length) throws IOException {
        if (length < 0 || length > MAX_REGION || length > (long) input.length * 511) {
            throw new IOException("Invalid Marlin expansion length");
        }
        byte[] out = new byte[length];
        int p = 0;
        int n = 0;
        while (n < length) {
            int tag = read(input, p);
            p++;
            int literals = tag & 7;
            int count = tag >>> 4;
            if (literals == 0) {
                literals = read(input, p);
                p++;
            }
            if (count == 0) {
                count = read(input, p);
                p++;
            }
            if (literals == 0) {
                throw new IOException("Invalid Marlin literal count");
            }
            literals--;
            if (literals > input.length - p || literals > length - n) {
                throw new IOException("Invalid Marlin literal run");
            }
            System.arraycopy(input, p, out, n, literals);
            p += literals;
            n += literals;
            if ((tag & 8) != 0) {
                int distance = read(input, p);
                p++;
                count += 2;
                if (distance == 0 || distance > n || count > length - n) {
                    throw new IOException("Invalid Marlin backreference");
                }
                for (int i = 0; i < count; i++, n++) {
                    out[n] = out[n - distance];
                }
            } else {
                if (count > length - n) {
                    throw new IOException("Invalid Marlin zero run");
                }
                Arrays.fill(out, n, n + count, (byte) 0);
                n += count;
            }
            if (literals == 0 && count == 0) {
                throw new IOException("Empty Marlin token");
            }
        }
        return new Decoded(out, p);
    }

    private static int read(byte[] input, int offset) throws IOException {
        if (offset >= input.length) {
            throw new IOException("Truncated Marlin stream");
        }
        return Byte.toUnsignedInt(input[offset]);
    }
}
