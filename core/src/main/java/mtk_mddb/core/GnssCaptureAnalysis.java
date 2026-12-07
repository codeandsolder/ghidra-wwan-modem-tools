package mtk_mddb.core;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.ShortBuffer;
import java.util.ArrayList;
import java.util.List;

/** Static recognition of the oscillator compensation capture filter and calibration curve. */
public final class GnssCaptureAnalysis {
    public record Gain(int coefficient, int exponent) {}

    public record GainPair(Gain measurement, Gain rate) {}

    public record Filter(int codeWord, int gainIndexWord, int gainTableWord, int rawCaptureWord,
            int positionWord, int rateWord, int scratchWord, List<GainPair> gains) {
        public Filter {
            gains = List.copyOf(gains);
        }
    }

    /** All state fields refer to DATA PAGE 0. Physical capture inputs remain unclassified. */
    public record Calibration(int codeWord, int rawCaptureWord, int filteredStateWord,
            int selectionFlagWord, Integer rawThreshold, Integer overrideFlagWord,
            Integer overrideValueWord, int firstKnotWord, int divisionScratchPage,
            int divisionScratchOffset) {}

    public record Result(List<Filter> filters, List<Calibration> calibrations) {
        public Result {
            filters = List.copyOf(filters);
            calibrations = List.copyOf(calibrations);
        }
    }

    private static final int[] GAIN_WORDS = {
        0x40e4, 0xffeb, 0x4082, 0xffed, 0x491c, 0xffea, 0x51bd, 0xffeb,
        0x524e, 0xffe9, 0x677e, 0xffe9, 0x5c9e, 0xffe8, 0x417d, 0xffe8,
        0x6832, 0xffe7, 0x52dd, 0xffe6, 0x3a9b, 0xffe7, 0x68d6, 0xffe4,
        0x41eb, 0xffe6, 0x424f, 0xffe3
    };

    private GnssCaptureAnalysis() {}

    public static Result analyze(byte[] decoded, int loadAddress) {
        if ((decoded.length & 1) != 0 || loadAddress < 0 || loadAddress > 0xffff
                || decoded.length / 2 > 0x10000 - loadAddress) {
            throw new IllegalArgumentException("Invalid decoded GNSS DSP word extent");
        }
        var words = ByteBuffer.wrap(decoded).order(ByteOrder.LITTLE_ENDIAN).asShortBuffer();
        List<Filter> filters = new ArrayList<>();
        List<Calibration> calibrations = new ArrayList<>();
        for (int i = 0; i < words.limit(); i++) {
            if (matches(words, i + 1, 0x9b42, 0x86c0)) {
                var filter = filter(words, loadAddress, i);
                if (filter != null) {
                    filters.add(filter);
                }
            }
            if (matches(words, i, 0x6760)
                    && (word(words, i + 1) & 0xff00) == 0x6500) {
                var calibration = calibration(words, loadAddress, i);
                if (calibration != null) {
                    calibrations.add(calibration);
                }
            }
        }
        return new Result(filters, calibrations);
    }

    private static Filter filter(ShortBuffer words, int base, int start) {
        if (start + 63 > words.limit()) {
            return null;
        }
        int index = word(words, start) & 0xff;
        int table = word(words, start + 3);
        int scratch = word(words, start + 6);
        int raw = word(words, start + 12) & 0xff;
        int position = scratch - 4;
        if (position < 0 || scratch > 252 || raw > 254
                || !matches(words, table - base, GAIN_WORDS)) {
            return null;
        }
        int rate = position + 2;
        if (!matches(words, start,
                0x7200 | index, 0x9b42, 0x86c0, table, 0x581a, 0x5e1a, scratch, 0x583a,
                0x0c03, 0x06a8, 0x583a, 0x7760, 0x7500 | raw, 0xb500 | (raw + 1),
                0x9efe, 0x7600 | rate, 0xb400 | (rate + 1), 0x5e07, 0x4189,
                0x805c, 0x5b2b, 0x815a, 0x5b0b, 0x95bc, 0x9f78, 0x67d8,
                0xb200 | position, 0xb400 | (position + 1), 0xd6f0, 0x8fb8, 0x5ed8, 0x5ef9,
                0x1ce9, 0x8051, 0x5b2b, 0x8153, 0x5b0b, 0x95bc, 0x1fe9, 0x87ff, 0x0010,
                0xdee0, 0x77d8, 0x93b0, 0x95b2, 0x3e00 | position, 0x3c00 | (position + 1),
                0x1ce9, 0x8051, 0x5b2b, 0x8153, 0x5b0b, 0x95bc, 0x1fe9, 0x87ff, 0x0010,
                0xdee0, 0x77d8, 0xb300 | rate, 0xb500 | (rate + 1),
                0x3e00 | rate, 0x3c00 | (rate + 1), 0x4580)) {
            return null;
        }
        List<GainPair> gains = new ArrayList<>();
        for (int i = 0; i < GAIN_WORDS.length; i += 4) {
            int p = table - base + i;
            gains.add(new GainPair(new Gain(word(words, p), (short) word(words, p + 1)),
                new Gain(word(words, p + 2), (short) word(words, p + 3))));
        }
        return new Filter(base + start, index, table, raw, position, rate, scratch, gains);
    }

    private static Calibration calibration(ShortBuffer words, int base, int start) {
        int raw = word(words, start + 1) & 0xff;
        if (raw > 251 || !matches(words, start, 0x6760, 0x6500 | raw, 0xb400 | (raw + 1))) {
            return null;
        }
        int cursor = start + 3;
        Integer overrideFlag = null;
        Integer overrideValue = null;
        if ((word(words, cursor) & 0xff00) == 0x7900) {
            int flag = word(words, cursor) & 0xff;
            int value = word(words, cursor + 2) & 0xff;
            if (value > 254 || !matches(words, cursor, 0x7900 | flag, 0x5021,
                    0x6500 | value, 0xb400 | (value + 1))) {
                return null;
            }
            overrideFlag = flag;
            overrideValue = value;
            cursor += 4;
        }
        Integer threshold = null;
        if (matches(words, cursor, 0x7760, 0x7a00 | raw, 0x5e12)) {
            threshold = word(words, cursor + 3);
            if (!matches(words, cursor + 4, 0x9fb2, 0x5024)) {
                return null;
            }
            cursor += 6;
        }
        int flag = raw + 4;
        int position = word(words, cursor + 3) & 0xff;
        int knots = position + 9;
        if (knots > 244 || !matches(words, cursor, 0x7a00 | flag, 0x5041,
                0x6760, 0x6500 | position, 0xb400 | (position + 1), 0x9b42)) {
            return null;
        }
        cursor += 6;
        int midX = knots + 4;
        int midY = knots + 6;
        int highX = knots + 8;
        int highY = knots + 10;
        int lowY = knots + 2;
        int page = word(words, cursor + 39) & 0xff;
        int slot = word(words, cursor + 42) & 0xff;
        if (!matches(words, cursor,
                0x7760, 0x7500 | midX, 0xb500 | (midX + 1), 0x8eb9, 0x50b5,
                0x5ed8, 0x6760, 0x6500 | highX, 0xb400 | (highX + 1), 0x8eb9,
                0x5ef8, 0x7600 | highY, 0xb400 | (highY + 1), 0xb600 | midY,
                0xb800 | (midY + 1), 0x50a0, 0x5ed8, 0x6760, 0x6500 | knots,
                0xb400 | (knots + 1), 0x8fb8, 0x5ef9, 0x7600 | midY, 0xb400 | (midY + 1),
                0xb600 | lowY, 0xb800 | (lowY + 1), 0x9458, 0xdac0, 0x58fc, 0x5b1f,
                0x9460, 0xd2e0, 0x86bf, 0xce20, 0x6790, 0x585a, 0x805d, 0x5b0b,
                0x6795, 0x0400 | page, 0x9461, 0xd6e0, 0x3e00 | slot, 0x5b3f,
                0xcf10, 0x87a2, 0x5bfb, 0x0c0f, 0x0e00 | slot, 0x0400, 0x5b7a,
                0x5b0b, 0x7795, 0xdec0, 0xb200 | midY, 0xb400 | (midY + 1), 0x4580)) {
            return null;
        }
        return new Calibration(base + start, raw, position, flag, threshold, overrideFlag,
            overrideValue, knots, page, slot);
    }

    private static int word(ShortBuffer words, int index) {
        return index >= 0 && index < words.limit() ? Short.toUnsignedInt(words.get(index)) : -1;
    }

    private static boolean matches(ShortBuffer words, int start, int... pattern) {
        if (start < 0 || pattern.length > words.limit() - start) {
            return false;
        }
        for (int i = 0; i < pattern.length; i++) {
            if (word(words, start + i) != pattern[i]) {
                return false;
            }
        }
        return true;
    }
}
