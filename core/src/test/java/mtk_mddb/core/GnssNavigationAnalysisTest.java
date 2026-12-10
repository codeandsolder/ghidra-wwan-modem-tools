package mtk_mddb.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.Test;

class GnssNavigationAnalysisTest {
    private static byte[] encode(int... words) {
        var buffer = ByteBuffer.allocate(words.length * 2).order(ByteOrder.LITTLE_ENDIAN);
        for (int word : words) {
            buffer.putShort((short) word);
        }
        return buffer.array();
    }

    @Test
    void recognizesTransposeAndCorroboratedResidentDecoderCalls() {
        int base = 0x9000;
        int[] transpose = {
            0x5e1b,0x1eb3,0x3f3c,0xe017,0x87ab,0x581b,0x3700,0x5e1b,0x2147,
            0x3f3c,0xe017,0x87ab,0x585b,0x3300,0x1c22,0xdb87,0xdffc,0x210f,
            0x5ed8,0x5c1d,base+52,0x5860,0x5b45,0x5c07,base+45,0x9bc2,0xcf0c,
            0x5bfb,0x01e3,0x83b2,0x009b,0xc602,0xcc04,0x5025,0x008b,0xce04,
            0x42a4,0x81b3,0x1b62,0x008c,0x8de4,4,0x5025,0x009c,0x008a,
            0x1c22,0x008d,0x8de5,4,0x5025,0x009d,0x0088,0,0x4580
        };
        int[] decoder = {0x5e00,0x2496,0x5e01,0x2559,0x5e02,0x2558,
            0x5e03,0x2498,0x5e04,0x24d8,0x5e05,0x255a,0x41c0,0x1d6f};
        int[] words = Arrays.copyOf(transpose,transpose.length+2*decoder.length);
        System.arraycopy(decoder,0,words,transpose.length,decoder.length);
        System.arraycopy(decoder,0,words,transpose.length+decoder.length,decoder.length);
        var result = GnssNavigationAnalysis.analyze(encode(words),base);
        assertEquals(List.of(new GnssNavigationAnalysis.Deinterleaver(base,0x1eb3,0x2147,0x17,8,30,4,60)),
            result.deinterleavers());
        assertEquals(List.of(
            new GnssNavigationAnalysis.DecoderCall(base+66,0x1d6f,0x2496,0x2498,0x24d8,0x2558,64,128),
            new GnssNavigationAnalysis.DecoderCall(base+80,0x1d6f,0x2496,0x2498,0x24d8,0x2558,64,128)),
            result.inferredDecoderCalls());
        assertTrue(GnssNavigationAnalysis.analyze(encode(Arrays.copyOf(words,68)),base)
            .inferredDecoderCalls().isEmpty());
        words[81] = 0x1d70;
        assertTrue(GnssNavigationAnalysis.analyze(encode(words),base).inferredDecoderCalls().isEmpty());
        words[20]++;
        assertTrue(GnssNavigationAnalysis.analyze(encode(words),base).deinterleavers().isEmpty());
    }
}
