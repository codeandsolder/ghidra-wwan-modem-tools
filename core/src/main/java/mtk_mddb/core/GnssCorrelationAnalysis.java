package mtk_mddb.core;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.ShortBuffer;
import java.util.ArrayList;
import java.util.List;

/** Identifies code-phase-dependent correlation correction and local peak adjustment. */
public final class GnssCorrelationAnalysis {
    public record Blend(int codeWord, int modeOffset, int modeMask, int signalFlagsOffset,
            int signalMask, int phaseOffset) {}
    public record PeakCorrection(int codeWord, int resultDataWord, int binCount,
            int centerIndexOffset, int backgroundOffset, int thresholdDataWord,
            int phaseStepOffset, int phaseAccumulatorOffset) {}
    public record Result(List<Blend> blends, List<PeakCorrection> peakCorrections) {
        public Result {
            blends = List.copyOf(blends);
            peakCorrections = List.copyOf(peakCorrections);
        }
    }

    private GnssCorrelationAnalysis() {}

    public static Result analyze(byte[] decoded, int base) {
        if ((decoded.length & 1) != 0 || base < 0 || base > 0xffff
                || decoded.length / 2 > 0x10000 - base) {
            throw new IllegalArgumentException("Invalid decoded GNSS DSP word extent");
        }
        var words = ByteBuffer.wrap(decoded).order(ByteOrder.LITTLE_ENDIAN).asShortBuffer();
        List<Blend> blends = new ArrayList<>();
        List<PeakCorrection> peaks = new ArrayList<>();
        for (int i = 0; i < words.limit(); i++) {
            if ((word(words, i) & 0xf000) == 0xf000) {
                var blend = matchBlend(words, base, i);
                if (blend != null) {
                    blends.add(blend);
                }
            }
            if ((word(words, i) & 0xff00) == 0x6000) {
                var peak = matchPeak(words, base, i);
                if (peak != null) {
                    peaks.add(peak);
                }
            }
        }
        return new Result(blends, peaks);
    }

    private static Blend matchBlend(ShortBuffer words, int base, int start) {
        int mode = word(words, start) & 0xff;
        int signal = word(words, start + 8) & 0xff;
        int phase = word(words, start + 13) & 0xff;
        if (!matches(words, start, 0xf700|mode,0x5032,0xdaf0,0x8fa7,0x58fb,
                0x5e1b,0x0400,0x05f6,0xf500|signal,0x5021,0x7700,0x05f7,0x585b,
                0xaf00|phase,0x7795,0x8fa2,0x805b,0x5b2b,0xdee0,0x86b9,0x4580)) {
            return null;
        }
        return new Blend(base + start, mode, 0x80, signal, 0x20, phase);
    }

    private static PeakCorrection matchPeak(ShortBuffer words, int base, int start) {
        int center = word(words, start) & 0xff;
        int buffer = word(words, start + 8);
        int background = word(words, start + 15) & 0xff;
        int threshold = word(words, start + 18);
        int step = word(words, start + 47) & 0xff;
        int phase = word(words, start + 50) & 0xff;
        if (buffer < 0 || buffer > 0xfff9 || threshold < 0
                || !matches(words, start, 0x6000|center,0x87e0,buffer+3,0x5880,0x1ca0,
                0x6760,0x1b40,0x5e00,buffer,0x5c06,base+start+12,0x1f60,0x8668,
                0x18a4,0xdaf0,0xb900|background,0x7765,0x5e00,threshold,0x3f06,0x8120,
                0x8fab,0x4585,0x5b65,0x8fb8,0x7100|center,0x6795,0xcc01,0x5056,
                0x5b45,0x9b7e,0x8db8,0x4583,0x5040,0x5b45,0x9b7f,0x8db8,0x4583,
                0x47da,0x98a4,0x5ed8,0x6795,0xcc02,0x4583,0xcc01,0x5071,
                0x58f2,0xe000|step,0x5b0b,0x6700,0xa600|phase,0x3800|phase,
                0x4580,0x7100|center,0x6795,0xcc03,0x5751,0x008c,0x1f74,0x0094,
                0x998c,0x7795,0x5b45,0x9b7e,0x8db8,0x56c3,0x4580)) {
            return null;
        }
        return new PeakCorrection(base + start,buffer,7,center,background,threshold,step,phase);
    }

    private static int word(ShortBuffer words, int index) {
        return index >= 0 && index < words.limit() ? Short.toUnsignedInt(words.get(index)) : -1;
    }

    private static boolean matches(ShortBuffer words, int index, int... pattern) {
        if (index < 0 || pattern.length > words.limit() - index) {
            return false;
        }
        for (int i = 0; i < pattern.length; i++) {
            if (word(words,index+i) != pattern[i]) {
                return false;
            }
        }
        return true;
    }
}
