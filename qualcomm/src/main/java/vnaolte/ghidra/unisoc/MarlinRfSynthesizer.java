package vnaolte.ghidra.unisoc;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.List;

/** Numerically verified 26 MHz-reference Marlin/Marlin2 RF synthesizer table encoding. */
public final class MarlinRfSynthesizer {
    private static final long NUMERATOR = 39_000_000L;
    private static final long DENOMINATOR = 64L * 65536;
    private static final long MAX_FREQUENCY = 4_992_000_000L;
    private static final int WORD = Integer.BYTES;

    /** A run of packed little-endian coarse/fractional pairs at an exact nominal frequency grid. */
    public record Grid(int offset, int entries, long firstHz, long stepHz, double maxErrorHz) {
        public long lastHz() {
            return firstHz + (entries - 1L) * stepHz;
        }
    }

    private MarlinRfSynthesizer() {}

    /** Decode a coarse/fractional pair, not a guarantee of physical oscillator accuracy. */
    public static double frequencyHz(int coarse, int fractional) {
        return scaledFrequency(coarse, fractional) / (double) DENOMINATOR;
    }

    private static long scaledFrequency(int coarse, int fractional) {
        if (coarse < 0 || coarse > 0xffff || (coarse & 7) != 0 ||
                fractional < 0 || fractional > 0xffff) {
            throw new IllegalArgumentException("Invalid Marlin synthesizer pair");
        }
        return (coarse * 8192L + fractional) * NUMERATOR;
    }

    /** Nearest representable frequency, in packed little-endian coarse/fractional word form. */
    public static int encode(long hz) {
        if (hz < 0 || hz >= MAX_FREQUENCY) {
            throw new IllegalArgumentException("Frequency outside encoding range");
        }
        long units = (hz * DENOMINATOR + NUMERATOR / 2) / NUMERATOR;
        if (units >= (8192L << 16)) {
            throw new IllegalArgumentException("Rounded frequency outside encoding range");
        }
        int coarse = (int) (units >>> 16) * 8;
        int fractional = (int) units & 0xffff;
        return coarse | (fractional << 16);
    }

    /**
     * Find maximal ascending, word-aligned runs, using exact integer half-LSB error bounds.
     * Grid spacing determines permitted nominal starting frequencies; step is the distance
     * between adjacent entries. For example, 250 kHz / 1 MHz finds both BT grids.
     * Candidates are numerical evidence only, not claims about the chip's supported RF range.
     */
    public static List<Grid> findPackedGrids(byte[] bytes, long gridHz, long stepHz,
            int minEntries, long minHz, long maxHz) {
        if (gridHz <= 0 || stepHz < gridHz || stepHz > MAX_FREQUENCY || stepHz % gridHz != 0 ||
                minEntries < 2 || minHz < 0 || maxHz < minHz || maxHz >= MAX_FREQUENCY) {
            throw new IllegalArgumentException("Invalid Marlin synthesizer scan bounds");
        }
        var result = new ArrayList<Grid>();
        var data = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        int start = 0;
        int entries = 0;
        long first = 0;
        long previous = 0;
        long maxError = 0;
        long scaledGrid = gridHz * DENOMINATOR;
        for (int offset = 0; offset <= bytes.length - WORD; offset += WORD) {
            int packed = data.getInt(offset);
            int coarse = packed & 0xffff;
            long hz = -1;
            long error = 0;
            if ((coarse & 7) == 0) {
                long scaled = scaledFrequency(coarse, packed >>> 16);
                hz = (scaled + scaledGrid / 2) / scaledGrid * gridHz;
                error = Math.abs(scaled - hz * DENOMINATOR);
                if (error > NUMERATOR / 2 || hz < minHz || hz > maxHz) {
                    hz = -1;
                }
            }
            if (hz < 0 || entries != 0 && hz != previous + stepHz) {
                if (entries >= minEntries) {
                    result.add(new Grid(start, entries, first, stepHz, maxError / (double) DENOMINATOR));
                }
                entries = 0;
            }
            if (hz >= 0) {
                if (entries == 0) {
                    start = offset;
                    first = hz;
                    maxError = 0;
                }
                entries++;
                previous = hz;
                maxError = Math.max(maxError, error);
            }
        }
        if (entries >= minEntries) {
            result.add(new Grid(start, entries, first, stepHz, maxError / (double) DENOMINATOR));
        }
        return List.copyOf(result);
    }
}
