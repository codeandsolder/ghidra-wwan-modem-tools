package mtk_mddb.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.Test;

class GnssTimingAnalysisTest {
    private static byte[] encode(int... words) {
        var buffer = ByteBuffer.allocate(words.length * 2).order(ByteOrder.LITTLE_ENDIAN);
        for (int word : words) {
            buffer.putShort((short) word);
        }
        return buffer.array();
    }

    private static int[] migration(int address, int source, int pointer) {
        return new int[]{
            0x5e01,source,0x5e02,pointer,0x1c42,0xd4b8,0x4031,0x5e5a,0x6760,0xd4bc,
            0x4031,0x2101,0xd4bc,0x412c,0x2f03,0x5e1b,0x01ff,0x5d1b,address+20,0x1f49,
            0x1b4a,0x0093,0x57ac,0x6760,0xd4bc,0x412c,0x5e7a,0xd780,0xd4bc,0x4031
        };
    }

    @Test
    void recognizesRelocatedMigrationAndRejectsBrokenLoopOrRestore() {
        for (int base : new int[]{0x8000, 0x9000}) {
            int[] words = migration(base, 0x9400, 0xc3e);
            assertEquals(List.of(new GnssTimingAnalysis.Migration(base, 0x9400, 0xc3e,
                3, 512, 0x4031, 0x412c)), GnssTimingAnalysis.analyze(encode(words), base).migrations());
            assertTrue(GnssTimingAnalysis.analyze(encode(words), base + 1).migrations().isEmpty());
            assertTrue(GnssTimingAnalysis.analyze(encode(Arrays.copyOf(words, 29)), base).migrations().isEmpty());
            words[29] = 0x4032;
            assertTrue(GnssTimingAnalysis.analyze(encode(words), base).migrations().isEmpty());
        }
    }

    @Test
    void recoversVariableContextIndexAndBasePage() {
        var result = GnssTimingAnalysis.analyze(encode(
            0x7110,0x86c0,0x0094,0x83e9,0x00ff,0x86a9,0x593a,0x4580), 0x8000);
        assertEquals(List.of(new GnssTimingAnalysis.PageSelector(0x8000, 0x10, 0x94)),
            result.pageSelectors());
    }

    @Test
    void requiresTwoConsistentCallersBeforeInferringRomRoles() {
        int[] words = {
            0x7107,0xcc00,0x4181,0x16e8,0x41c0,0x16f3,0x41c0,0x171b,0x41c0,0x1727,
            0x41c0,0xcf24,0x41c0,0xcf81,0x41c0,0xcead,0x7220,0xd4fe,0x00e4,0x41c1,0x1730,0x4580,
            0x41c0,0x1437,0x41c0,0x1477,0x41c0,0x16f3,0x41c0,0xf05,0x2100,0x0400,0x4580
        };
        var result = GnssTimingAnalysis.analyze(encode(words), 0x8000);
        assertTrue(result.routines().isEmpty());
        assertEquals(List.of(
            new GnssTimingAnalysis.RomInference(0x8004,0x16f3,GnssTimingAnalysis.Kind.EXPORT_OBSERVATION),
            new GnssTimingAnalysis.RomInference(0x8018,0x1477,GnssTimingAnalysis.Kind.NORMALIZE_CODE_PHASE),
            new GnssTimingAnalysis.RomInference(0x801a,0x16f3,GnssTimingAnalysis.Kind.EXPORT_OBSERVATION)),
            result.inferredRomServices());
        words[27]++;
        assertTrue(GnssTimingAnalysis.analyze(encode(words), 0x8000).inferredRomServices().isEmpty());
        assertTrue(GnssTimingAnalysis.analyze(encode(Arrays.copyOf(words, 22)), 0x8000)
            .inferredRomServices().isEmpty());
        assertThrows(IllegalArgumentException.class, () -> GnssTimingAnalysis.analyze(new byte[1], 0x8000));
    }
}
