package mtk_mddb.core;

import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** DBMD8 SAR-DDF filter configurations recovered from multiple firmware revisions. */
public final class DbmdxFilters {
    private static final int COEFFICIENT_MASK = 0x3ffff;
    private static final int FIR_SUM_LIMIT = 0x7fffff;
    private static final int NORMALIZATION_BASE = 0x1000000;
    private static final int BIQUAD_WORDS = 40;

    /** Signed 18-bit coefficients, Q16; feedback coefficients are additive. */
    public record Biquad(int b0, int b1, int b2, int a1, int a2) {
        public double dcGain() {
            return (b0 + b1 + b2) / (65536.0 - a1 - a2);
        }
    }

    /** Header values remain available even when a nonstandard filter is encountered. */
    public record Configuration(long descriptorWord, List<Integer> header,
                                long firWord, List<Integer> firHalf,
                                long iirWord, List<Biquad> biquads,
                                Integer sinc5Factor, long storedNormalization,
                                long computedNormalization, Double combinedDcGain) {}

    public record Table(long pointerWord, List<Long> descriptorWords) {}
    public record IirUpload(long sourceWord, long coefficientWord,
                            long audioRegister, List<Biquad> biquads) {}
    public record Report(List<Configuration> configurations, List<Table> tables,
                         List<IirUpload> iirUploads) {}

    private DbmdxFilters() {}

    /**
     * Five equal rectangular moving averages. Hardware images contain the first
     * half of an even-length symmetric FIR. Quantization caps both the peak
     * (18 bits) and the sum of the complete mirrored impulse (23 bits).
     */
    public static List<Integer> generateSinc5Half(int factor) {
        if (factor < 2 || (factor & 1) != 0 || 5L * (factor - 1) + 1 > 0xfffe) {
            throw new IllegalArgumentException("Invalid even-length DBMD8 FIR averaging factor");
        }
        List<BigInteger> response = List.of(BigInteger.ONE);
        for (int stage = 0; stage < 5; stage++) {
            List<BigInteger> next = new ArrayList<>(response.size() + factor - 1);
            BigInteger sum = BigInteger.ZERO;
            for (int i = 0; i < response.size() + factor - 1; i++) {
                if (i < response.size()) {
                    sum = sum.add(response.get(i));
                }
                if (i >= factor) {
                    sum = sum.subtract(response.get(i - factor));
                }
                next.add(sum);
            }
            response = next;
        }
        int half = response.size() / 2;
        BigInteger peak = response.get(half - 1);
        BigInteger total = BigInteger.valueOf(factor).pow(5);
        BigInteger numerator = BigInteger.valueOf(COEFFICIENT_MASK);
        BigInteger denominator = peak;
        BigInteger cap = BigInteger.valueOf(FIR_SUM_LIMIT);
        if (numerator.multiply(total).compareTo(cap.multiply(peak)) > 0) {
            numerator = cap;
            denominator = total;
        }
        List<Integer> result = new ArrayList<>(half);
        for (int i = 0; i < half; i++) {
            // Integer round-to-nearest, ties up, without floating-point drift.
            result.add(response.get(i).multiply(numerator).add(denominator.shiftRight(1))
                .divide(denominator).intValueExact());
        }
        return List.copyOf(result);
    }

    public static long normalization(List<Integer> half) {
        long sum = 0;
        for (int value : half) {
            if (value < 0 || value > COEFFICIENT_MASK) {
                throw new IllegalArgumentException("FIR coefficient exceeds unsigned 18 bits");
            }
            sum += value;
        }
        return NORMALIZATION_BASE - 2 * sum;
    }

    private record Words(long start, int count, ByteBuffer bytes, int offset) {
        boolean contains(long address, int length) {
            return address >= start && length >= 0 && address - start <= count - (long) length;
        }

        int get(long address) {
            return Short.toUnsignedInt(bytes.getShort(offset + 2 * (int) (address - start)));
        }

        long wide(long address) {
            return get(address) | ((long) get(address + 1) << 16);
        }

        long highFirst(long address) {
            return ((long) get(address) << 16) | get(address + 1);
        }
    }

    private static Words containing(List<Words> regions, long address, int length) {
        for (Words region : regions) {
            if (region.contains(address, length)) {
                return region;
            }
        }
        return null;
    }

    private static Integer signed18(long raw) {
        int value = (int) (raw & COEFFICIENT_MASK);
        int signed = (value ^ 0x20000) - 0x20000;
        // Both raw 18-bit and sign-extended 32-bit representations occur.
        return raw == value || raw == Integer.toUnsignedLong(signed) ? signed : null;
    }

    private static List<Biquad> readIir(List<Words> data, long address) {
        Words region = containing(data, address, BIQUAD_WORDS);
        if (region == null) {
            return List.of();
        }
        List<Biquad> result = new ArrayList<>(4);
        for (int section = 0; section < 4; section++) {
            int[] values = new int[5];
            for (int i = 0; i < values.length; i++) {
                Integer coefficient = signed18(region.wide(address + 10L * section + 2L * i));
                if (coefficient == null) {
                    return List.of();
                }
                values[i] = coefficient;
            }
            result.add(new Biquad(values[0], values[1], values[2], values[3], values[4]));
        }
        return List.copyOf(result);
    }

    private static Configuration configuration(List<Words> data, Words region, long address,
                                               Map<Integer, List<Integer>> generated) {
        int count = region.get(address + 4);
        if (count < 2 || (count & 1) != 0) {
            return null;
        }
        long fir = region.wide(address + 6);
        long iir = region.wide(address + 8);
        if (fir + count != iir || iir + BIQUAD_WORDS != address) {
            return null;
        }
        Words firRegion = containing(data, fir, count);
        if (firRegion == null) {
            return null;
        }
        List<Integer> half = new ArrayList<>(count / 2);
        for (int i = 0; i < count; i += 2) {
            long coefficient = firRegion.wide(fir + i);
            if (coefficient > COEFFICIENT_MASK) {
                return null;
            }
            half.add((int) coefficient);
        }
        List<Biquad> biquads = readIir(data, iir);
        if (biquads.isEmpty()) {
            return null;
        }
        long norm = normalization(half);
        long stored = region.wide(address + 2);
        Integer factor = null;
        if ((count - 1) % 5 == 0) {
            int candidate = (count - 1) / 5 + 1;
            if ((candidate & 1) == 0 && half.equals(generated.computeIfAbsent(candidate,
                    DbmdxFilters::generateSinc5Half))) {
                factor = candidate;
            }
        }
        // A structural match alone is insufficient to identify an arbitrary
        // pointer sequence as a filter descriptor. A known shape OR the exact
        // coefficient normalization supplies independent corroboration.
        if (factor == null && (stored != norm || norm == NORMALIZATION_BASE)) {
            return null;
        }
        List<Integer> header = new ArrayList<>(6);
        for (int i = 0; i < 6; i++) {
            header.add(region.get(address + i));
        }
        double gain = (NORMALIZATION_BASE - norm) / (double) (1 << 23);
        for (Biquad biquad : biquads) {
            gain *= biquad.dcGain();
        }
        return new Configuration(address, List.copyOf(header), fir, List.copyOf(half), iir,
            biquads, factor, stored, norm, Double.isFinite(gain) ? gain : null);
    }

    private static List<Table> tables(List<Words> data, Map<Long, Configuration> configs) {
        List<Table> result = new ArrayList<>();
        for (Words region : data) {
            for (long a = region.start(); region.contains(a, 2); a++) {
                if (!configs.containsKey(region.wide(a))
                        || region.contains(a - 2, 2) && configs.containsKey(region.wide(a - 2))) {
                    continue;
                }
                List<Long> pointers = new ArrayList<>();
                long cursor = a;
                while (region.contains(cursor, 2) && configs.containsKey(region.wide(cursor))) {
                    pointers.add(region.wide(cursor));
                    cursor += 2;
                }
                if (pointers.size() > 1) {
                    result.add(new Table(a, List.copyOf(pointers)));
                }
            }
        }
        return List.copyOf(result);
    }

    private static List<IirUpload> uploads(List<Words> code, List<Words> data) {
        List<IirUpload> result = new ArrayList<>();
        for (Words region : code) {
            for (long a = region.start(); region.contains(a, 6); a++) {
                if (region.get(a) != 0xfc48 || region.get(a + 1) != 0x0181
                        || region.highFirst(a + 2) != 0x02800024L) {
                    continue;
                }
                long pointer;
                int length;
                if (region.get(a + 4) == 0xfc48 && region.get(a + 5) == 0x0180
                        && region.contains(a, 8)) {
                    pointer = region.highFirst(a + 6);
                    length = 8;
                } else if (region.get(a + 4) == 0x5e00) {
                    pointer = region.get(a + 5);
                    length = 6;
                } else {
                    continue;
                }
                // The repeated coefficient transfer sequence corroborates the
                // address operands; do not identify arbitrary register writes.
                if (!region.contains(a, length + 6) || region.get(a + length) != 0x5c09
                        || region.get(a + length + 1) != 1
                        || region.get(a + length + 2) != 0x1d08
                        || region.get(a + length + 3) != 0x1909
                        || region.get(a + length + 4) != 0x1d08
                        || region.get(a + length + 5) != 0x1909) {
                    continue;
                }
                List<Biquad> biquads = readIir(data, pointer);
                if (!biquads.isEmpty()) {
                    result.add(new IirUpload(a, pointer, 0x02800024L, biquads));
                }
            }
        }
        return List.copyOf(result);
    }

    public static Report inspect(byte[] source, DbmdxFirmware.Image image) {
        var buffer = ByteBuffer.wrap(source).order(ByteOrder.LITTLE_ENDIAN);
        List<Words> data = new ArrayList<>();
        List<Words> code = new ArrayList<>();
        for (var segment : image.segments()) {
            var words = new Words(segment.wordAddress(), segment.wordCount(), buffer, segment.fileOffset());
            (segment.space() == DbmdxFirmware.Space.DATA ? data : code).add(words);
        }
        Map<Long, Configuration> configs = new LinkedHashMap<>();
        Map<Integer, List<Integer>> generated = new LinkedHashMap<>();
        for (Words region : data) {
            for (long a = region.start(); region.contains(a, 10); a++) {
                Configuration config = configuration(data, region, a, generated);
                if (config != null) {
                    configs.put(a, config);
                }
            }
        }
        return new Report(List.copyOf(configs.values()), tables(data, configs), uploads(code, data));
    }
}
