package mtk_mddb.core;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.ShortBuffer;
import java.util.ArrayList;
import java.util.List;

/** Identifies receiver counter aggregation and gain-feedback votes, without assuming ADC bit width. */
public final class GnssFrontendAnalysis {
    /**
     * The sum of the selected counters is compared against center +/- two independent margins.
     * Each inclusive lower bound contributes +1, each inclusive upper bound contributes -1.
     * A complementary sum, when present, gates negative votes. Threshold locations are PAGE-relative.
     */
    public record HistogramVote(int codeWord, List<Integer> counterWords, int centerOffset,
            int firstMarginOffset, int secondMarginOffset, Integer accumulatorOffset,
            List<Integer> complementaryCounterWords, Integer complementaryLimitOffset) {
        public HistogramVote {
            counterWords = List.copyOf(counterWords);
            complementaryCounterWords = List.copyOf(complementaryCounterWords);
        }
    }

    private record CounterSum(List<Integer> counters, int end) {}
    private record Complement(List<Integer> counters, Integer limit) {}

    private GnssFrontendAnalysis() {}

    public static List<HistogramVote> analyze(byte[] decoded, int base) {
        if ((decoded.length & 1) != 0 || base < 0 || base > 0xffff
                || decoded.length / 2 > 0x10000 - base) {
            throw new IllegalArgumentException("Invalid decoded GNSS DSP word extent");
        }
        var words = ByteBuffer.wrap(decoded).order(ByteOrder.LITTLE_ENDIAN).asShortBuffer();
        List<HistogramVote> votes = new ArrayList<>();
        for (int i = 0; i < words.limit(); i++) {
            if (word(words, i) == 0xd4b8) {
                HistogramVote vote = matchVote(words, base, i);
                if (vote != null) {
                    votes.add(vote);
                }
            }
        }
        return List.copyOf(votes);
    }

    private static HistogramVote matchVote(ShortBuffer words, int base, int start) {
        CounterSum sum = counterSum(words, start, 0xd4b8, 0xd4fb);
        if (sum == null || word(words, sum.end()) != 0x581a) {
            return null;
        }
        int init = word(words, sum.end() + 1);
        boolean fresh = init == 0x6760;
        if (!fresh && (init & 0xff00) != 0x7100) {
            return null;
        }
        int p = sum.end() + 2;
        int first = word(words, p) & 0xff;
        int center = word(words, p + 1) & 0xff;
        int second = word(words, p + 4) & 0xff;
        if (first == second || center == first || center == second
                || !matches(words, p, 0x7a00 | first, 0xb500 | center, 0x9fa0,0x67e6,
                    0x7a00 | second, 0xb500 | center, 0x9fa0,0x67e6,
                    0x7a00 | center, 0xb900 | first, 0x9fa0,0x67d4,
                    0x7a00 | center, 0xb900 | second, 0x9fa0,0x67d4)) {
            return null;
        }
        int end = p + 16;
        Integer accumulator = fresh ? null : init & 0xff;
        if (!fresh && word(words, end) != (0x3800 | accumulator)) {
            return null;
        }
        Complement complement = fresh ? complement(words, end, sum.counters()) : new Complement(List.of(), null);
        return new HistogramVote(base + start, sum.counters(), center, first, second, accumulator,
            complement.counters(), complement.limit());
    }

    private static Complement complement(ShortBuffer words, int p, List<Integer> selected) {
        if (!matches(words, p, 0xcc00) || !matches(words, p + 2, 0x5ee2)) {
            return new Complement(List.of(), null);
        }
        int ge = word(words, p + 1);
        int eq = word(words, p + 3);
        // Two observed forms, with or without a subsequent auxiliary-state update.
        if (!((ge == 0x50d4 && eq == 0x50d1) || (ge == 0x5124 && eq == 0x5121))) {
            return new Complement(List.of(), null);
        }
        CounterSum sum = counterSum(words, p + 4, 0xd5b8, 0xd5fb);
        if (sum == null || sum.counters().size() != selected.size()
                || sum.counters().stream().anyMatch(selected::contains)) {
            return new Complement(List.of(), null);
        }
        int cmp = word(words, sum.end());
        if ((cmp & 0xff00) != 0xbf00 || word(words, sum.end() + 1) != 0x6763) {
            return new Complement(List.of(), null);
        }
        return new Complement(sum.counters(), cmp & 0xff);
    }

    private static CounterSum counterSum(ShortBuffer words, int start, int read, int add) {
        if (word(words, start) != read) {
            return null;
        }
        List<Integer> counters = new ArrayList<>();
        int p = start;
        do {
            int address = word(words, p + 1);
            // These are receiver peripheral addresses, not arbitrary software accumulators.
            if (address < 0x5000 || address >= 0x5200 || counters.contains(address)) {
                return null;
            }
            counters.add(address);
            p += 2;
        } while (word(words, p) == add);
        return counters.size() >= 2 ? new CounterSum(counters, p) : null;
    }

    private static int word(ShortBuffer words, int index) {
        return index >= 0 && index < words.limit() ? Short.toUnsignedInt(words.get(index)) : -1;
    }

    private static boolean matches(ShortBuffer words, int index, int... pattern) {
        for (int i = 0; i < pattern.length; i++) {
            if (word(words, index + i) != pattern[i]) {
                return false;
            }
        }
        return true;
    }
}
