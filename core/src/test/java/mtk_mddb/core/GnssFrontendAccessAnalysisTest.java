package mtk_mddb.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.Test;

class GnssFrontendAccessAnalysisTest {
    private static byte[] encode(int... words) {
        var buffer = ByteBuffer.allocate(words.length * 2).order(ByteOrder.LITTLE_ENDIAN);
        for (int word : words) {
            buffer.putShort((short) word);
        }
        return buffer.array();
    }

    private static int[] bridge(int base, int status, int fault) {
        int wait32 = base + 52;
        int wait16 = wait32 + 4;
        return new int[]{
            0x41c0,wait16,0x5e02,0x4901,0x80c0,0x9500,0x1b4a,0x6760,0x1b4a,
            0x41c0,wait16,0x1c02,0x4580,
            0x41c0,wait16,0x5e01,0x4901,0x80c0,0x8500,0x1b49,0x1801,0x41c0,wait16,0x4580,
            0x41c0,wait32,0x5e02,0x4990,0x80c0,0xb000,0x1b4a,0x008a,0x6760,0x1b4a,
            0x41c0,wait32,0x1c0a,0,0x1c22,0x4580,
            0x41c0,wait32,0x5e02,0x4990,0x80c0,0xa000,0x1b4a,0x180a,0x1822,0x41c0,wait32,0x4580,
            0x5e5b,0x5e1b,1,0x5030,0x5e5b,0x5e1b,16,0x5e41,0x5e5a,0x6760,0x5e01,
            status,0x8b81,0x5082,0x67d0,0x8cc0,5000,0x5785,0x5e01,fault,0x80e1,4,
            0x5e7a,0x5e61,0x5e7b,0x4580
        };
    }

    @Test
    void resolvesRelocatedPortTransactionsAndBusyPolls() {
        for (int base : new int[]{0x8000,0x9000}) {
            int[] words = bridge(base,0x4900,0x63);
            var expected16 = new GnssFrontendAccessAnalysis.IndirectPort(base,base+13,
                new GnssFrontendAccessAnalysis.BusyPoll(base+56,0x4900,16,5000,0x63,4),
                0x4901,0x9500,0x8500,0x4902,List.of(0x4903),List.of(0x4902));
            var expected32 = new GnssFrontendAccessAnalysis.IndirectPort(base+24,base+40,
                new GnssFrontendAccessAnalysis.BusyPoll(base+52,0x4900,1,5000,0x63,4),
                0x4990,0xb000,0xa000,0x4992,List.of(0x4993,0x4994),List.of(0x4991,0x4992));
            assertEquals(List.of(expected16,expected32),
                GnssFrontendAccessAnalysis.analyze(encode(words),base).indirectPorts());
            assertTrue(GnssFrontendAccessAnalysis.analyze(encode(Arrays.copyOf(words,words.length-1)),base)
                .indirectPorts().isEmpty());
            words[10] = base+52;
            assertEquals(List.of(expected32),
                GnssFrontendAccessAnalysis.analyze(encode(words),base).indirectPorts());
        }
    }

    @Test
    void recognizesRemappedSelectorOnlyWithCorroboratedCaller() {
        int base = 0x8200;
        int[] words = {
            0x7203,0xcc04,0x5152,0x5e18,0xc00,0x8de2,2,0x5181,
            0x5e18,0xb00,0x8de2,3,0x5131,0x5e18,0xf00,0x8de2,5,0x50e1,
            0x5e18,0xe00,0x8de2,6,0x5091,
            0x7203,0xce02,0x6766,0x58fa,0x0806,0x5b0b,0x86a2,0xa603,0x9b48,0x4580,
            0x41c0,base,0x4580,
            0x41c0,base+33,0x5e03,0x5050,0x1b43,
            0x41c0,base,0x5e03,0x5050,0x1b43
        };
        assertEquals(List.of(new GnssFrontendAccessAnalysis.Selector(base,3,0x5050,true,List.of(base+36,base+41))),
            GnssFrontendAccessAnalysis.analyze(encode(words),base).selectors());
        assertTrue(GnssFrontendAccessAnalysis.analyze(encode(Arrays.copyOf(words,36)),base).selectors().isEmpty());
        words[44] = 0x5051;
        assertTrue(GnssFrontendAccessAnalysis.analyze(encode(words),base).selectors().isEmpty());
        assertThrows(IllegalArgumentException.class, () -> GnssFrontendAccessAnalysis.analyze(new byte[1],base));
    }

    @Test
    void recognizesPlainSelectorAndRejectsBrokenArithmetic() {
        int[] words = {
            0x7207,0xce02,0x6766,0x58fa,0x0806,0x5b0b,0x86a2,0xa607,0x9b48,0x4580,
            0x41c0,0x8000,0x5e03,0x5050,0x1b43
        };
        assertEquals(List.of(new GnssFrontendAccessAnalysis.Selector(0x8000,7,0x5050,false,List.of(0x800a))),
            GnssFrontendAccessAnalysis.analyze(encode(words),0x8000).selectors());
        words[7] = 0xa606;
        assertTrue(GnssFrontendAccessAnalysis.analyze(encode(words),0x8000).selectors().isEmpty());
    }
}
