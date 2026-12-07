package mtk_mddb.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.Test;

class GnssFrontendAnalysisTest {
    private static byte[] encode(int... words) {
        var buffer = ByteBuffer.allocate(words.length * 2).order(ByteOrder.LITTLE_ENDIAN);
        for (int word : words) {
            buffer.putShort((short) word);
        }
        return buffer.array();
    }

    @Test
    void identifiesBothCounterGroupsAndRelocatedThresholds() {
        int[] words = {
            0xd4b8,0x50e1,0xd4fb,0x50e2,0xd4fb,0x50e5,0xd4fb,0x50e6,0x581a,0x6760,
            0x7aa7,0xb5a6,0x9fa0,0x67e6,0x7aa8,0xb5a6,0x9fa0,0x67e6,
            0x7aa6,0xb9a7,0x9fa0,0x67d4,0x7aa6,0xb9a8,0x9fa0,0x67d4,
            0xcc00,0x50d4,0x5ee2,0x50d1,0xd5b8,0x50e0,0xd5fb,0x50e3,
            0xd5fb,0x50e4,0xd5fb,0x50e7,0xbfae,0x6763
        };
        for (int base : new int[]{0x8000, 0x9000}) {
            assertEquals(List.of(new GnssFrontendAnalysis.HistogramVote(base,
                List.of(0x50e1,0x50e2,0x50e5,0x50e6),0xa6,0xa7,0xa8,null,
                List.of(0x50e0,0x50e3,0x50e4,0x50e7),0xae)),
                GnssFrontendAnalysis.analyze(encode(words), base));
        }
        words[31] = 0x50e1;
        assertTrue(GnssFrontendAnalysis.analyze(encode(words),0x8000).getFirst()
            .complementaryCounterWords().isEmpty());
        words[23] = 0xb9a9;
        assertTrue(GnssFrontendAnalysis.analyze(encode(words),0x8000).isEmpty());
    }

    @Test
    void identifiesAccumulatedFeedbackWithDifferentCounterCounts() {
        int[] words = {
            0xd4b8,0x50f0,0xd4fb,0x50f1,0x581a,0x7150,
            0x7a4e,0xb54d,0x9fa0,0x67e6,0x7a4f,0xb54d,0x9fa0,0x67e6,
            0x7a4d,0xb94e,0x9fa0,0x67d4,0x7a4d,0xb94f,0x9fa0,0x67d4,0x3850
        };
        assertEquals(List.of(new GnssFrontendAnalysis.HistogramVote(0x8000,
            List.of(0x50f0,0x50f1),0x4d,0x4e,0x4f,0x50,List.of(),null)),
            GnssFrontendAnalysis.analyze(encode(words),0x8000));
        assertTrue(GnssFrontendAnalysis.analyze(encode(Arrays.copyOf(words,22)),0x8000).isEmpty());
        words[22] = 0x3851;
        assertTrue(GnssFrontendAnalysis.analyze(encode(words),0x8000).isEmpty());
        words[22] = 0x3850;
        words[3] = 0x50f0;
        assertTrue(GnssFrontendAnalysis.analyze(encode(words),0x8000).isEmpty());
        assertThrows(IllegalArgumentException.class, () -> GnssFrontendAnalysis.analyze(new byte[1],0x8000));
        assertThrows(IllegalArgumentException.class, () -> GnssFrontendAnalysis.analyze(encode(words),0xffff));
    }
}
