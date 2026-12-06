package vnaolte.ghidra.unisoc;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.List;

/** Packed rational CQI thresholds in the observed SC9820E WCDMA R5 firmware. */
public final class XdspCqiThresholds {
    public static final int FIRST_DB = -29;
    public static final int LAST_DB = 26;
    public static final int ENTRIES = LAST_DB - FIRST_DB + 1;
    public static final int PAYLOAD_WORDS = 44;
    public static final int TABLE_BYTES = ENTRIES * Integer.BYTES;
    private static final double MAX_ERROR_DB = 0.004;
    private static final int MASK20 = 0xfffff;
    private static final int MASK10 = 0x3ff;
    private static final double[] LOWER = ratioBounds(-MAX_ERROR_DB);
    private static final double[] UPPER = ratioBounds(MAX_ERROR_DB);

    /** A rational power ratio, independently decoded from the packed word. */
    public record Ratio(int nominalDb, int packed) {
        public int numerator() {
            return packed >>> 10;
        }

        public int denominator() {
            return packed & MASK10;
        }

        public double actualDb() {
            return 10 * Math.log10(numerator() / (double) denominator());
        }
    }

    private XdspCqiThresholds() {}

    private static double[] ratioBounds(double delta) {
        double[] bounds = new double[ENTRIES];
        for (int i = 0; i < bounds.length; i++) {
            bounds[i] = Math.pow(10, (FIRST_DB + i + delta) / 10);
        }
        return bounds;
    }

    private static boolean matches(int packed, int index) {
        int numerator = packed >>> 10;
        int denominator = packed & MASK10;
        return numerator > 0 && numerator <= MASK10 && denominator > 0
                && numerator >= LOWER[index] * denominator
                && numerator <= UPPER[index] * denominator;
    }

    /** Find complete word-aligned grids, including noncanonical rational representations. */
    public static List<Integer> find(byte[] bytes) {
        List<Integer> offsets = new ArrayList<>();
        ByteBuffer b = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        for (int offset = 0; offset <= bytes.length - TABLE_BYTES; offset += Integer.BYTES) {
            // Zero dB must have identical, nonzero numerator and denominator.
            int unity = b.getInt(offset - FIRST_DB * Integer.BYTES);
            if ((unity >>> 10) != (unity & MASK10) || unity == 0) {
                continue;
            }
            if (matchesGrid(b, offset)) {
                offsets.add(offset);
            }
        }
        return List.copyOf(offsets);
    }

    private static boolean matchesGrid(ByteBuffer b, int offset) {
        for (int i = 0; i < ENTRIES; i++) {
            if (!matches(b.getInt(offset + Integer.BYTES * i), i)) {
                return false;
            }
        }
        return true;
    }

    public static List<Ratio> read(byte[] bytes, int offset) {
        if (offset < 0 || offset > bytes.length - TABLE_BYTES || (offset & 3) != 0
                || !matchesGrid(ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN), offset)) {
            throw new IllegalArgumentException("Expected a complete aligned CQI threshold grid");
        }
        ByteBuffer b = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        List<Ratio> ratios = new ArrayList<>(ENTRIES);
        for (int i = 0; i < ENTRIES; i++) {
            ratios.add(new Ratio(FIRST_DB + i, b.getInt(offset + Integer.BYTES * i)));
        }
        return List.copyOf(ratios);
    }

    /**
     * Reconstruct the observed R5 command 26/action 3 shadow buffer.
     * The final word's upper twelve bits are retained from the prior shadow.
     * The two boundary words' low twenty bits are zero; their DSP interpretation is unknown.
     */
    public static int[] pack(List<Ratio> ratios, int signedOffset, int previousLastWord) {
        if (signedOffset < -30 || signedOffset > 30 || ratios.size() != ENTRIES) {
            throw new IllegalArgumentException("Invalid CQI offset or table length");
        }
        for (int i = 0; i < ENTRIES; i++) {
            Ratio ratio = ratios.get(i);
            if (ratio.nominalDb() != FIRST_DB + i || !matches(ratio.packed(), i)) {
                throw new IllegalArgumentException("Invalid CQI threshold grid");
            }
        }
        int start = 15 - signedOffset / 2;
        int[] words = new int[PAYLOAD_WORDS];
        for (int i = 1; i < words.length - 1; i++) {
            words[i] = ratios.get(Math.min(start + i - 1, ENTRIES - 1)).packed();
        }
        words[words.length - 1] = previousLastWord & ~MASK20;
        return words;
    }
}
