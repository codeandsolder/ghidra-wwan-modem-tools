package mtk_mddb.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.Test;

class GnssCorrelationAnalysisTest {
    private static byte[] encode(int... words) {
        var buffer = ByteBuffer.allocate(words.length * 2).order(ByteOrder.LITTLE_ENDIAN);
        for (int word : words) {
            buffer.putShort((short) word);
        }
        return buffer.array();
    }

    @Test
    void recognizesBlendAndExtractsContextLayout() {
        int[] words = {
            0xf724,0x5032,0xdaf0,0x8fa7,0x58fb,0x5e1b,0x0400,0x05f6,0xf504,
            0x5021,0x7700,0x05f7,0x585b,0xaf0c,0x7795,0x8fa2,0x805b,
            0x5b2b,0xdee0,0x86b9,0x4580
        };
        assertEquals(List.of(new GnssCorrelationAnalysis.Blend(0x9000,0x24,0x80,4,0x20,12)),
            GnssCorrelationAnalysis.analyze(encode(words),0x9000).blends());
        assertTrue(GnssCorrelationAnalysis.analyze(encode(Arrays.copyOf(words,20)),0x9000).blends().isEmpty());
        words[11] = 0x05f6;
        assertTrue(GnssCorrelationAnalysis.analyze(encode(words),0x9000).blends().isEmpty());
    }

    @Test
    void recognizesRelocatedPeakBufferAndRejectsBrokenControlFlow() {
        int base = 0x9123;
        int buffer = 0x3aac;
        int[] words = {
            0x6085,0x87e0,buffer+3,0x5880,0x1ca0,0x6760,0x1b40,0x5e00,buffer,
            0x5c06,base+12,0x1f60,0x8668,0x18a4,0xdaf0,0xb98a,0x7765,0x5e00,
            0x55,0x3f06,0x8120,0x8fab,0x4585,0x5b65,0x8fb8,0x7185,0x6795,
            0xcc01,0x5056,0x5b45,0x9b7e,0x8db8,0x4583,0x5040,0x5b45,
            0x9b7f,0x8db8,0x4583,0x47da,0x98a4,0x5ed8,0x6795,0xcc02,0x4583,
            0xcc01,0x5071,0x58f2,0xe012,0x5b0b,0x6700,0xa687,0x3887,0x4580,
            0x7185,0x6795,0xcc03,0x5751,0x008c,0x1f74,0x0094,0x998c,0x7795,
            0x5b45,0x9b7e,0x8db8,0x56c3,0x4580
        };
        assertEquals(List.of(new GnssCorrelationAnalysis.PeakCorrection(base,buffer,7,0x85,0x8a,0x55,0x12,0x87)),
            GnssCorrelationAnalysis.analyze(encode(words),base).peakCorrections());
        assertTrue(GnssCorrelationAnalysis.analyze(encode(words),base+1).peakCorrections().isEmpty());
        words[2]++;
        assertTrue(GnssCorrelationAnalysis.analyze(encode(words),base).peakCorrections().isEmpty());
    }
}
