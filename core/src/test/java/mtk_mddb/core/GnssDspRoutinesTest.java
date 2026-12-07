package mtk_mddb.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.List;
import org.junit.jupiter.api.Test;

class GnssDspRoutinesTest {
    private static byte[] converter() {
        int[] words = {0x5e07, 0xde83, 0x5e02, 0x431b, 0x8b5c, 0x7760, 0x8d5a,
            0x58e2, 0x8f5a, 0x8a5c, 0x87c0, 0x0800, 0x9ff4, 0x5b0b, 0xd780, 0x9b44, 0x86b9};
        ByteBuffer b = ByteBuffer.allocate(words.length * 2).order(ByteOrder.LITTLE_ENDIAN);
        for (int word : words) {
            b.putShort((short) word);
        }
        return b.array();
    }

    @Test
    void identifiesRelocatedCompleteSequencesAtWordBoundaries() {
        byte[] code = converter();
        byte[] relocated = new byte[code.length * 2 + 6];
        System.arraycopy(code, 0, relocated, 2, code.length);
        System.arraycopy(code, 0, relocated, code.length + 6, code.length);
        assertEquals(List.of(
            new GnssDspRoutines.Match(0x9001, GnssDspRoutines.Kind.HZ_TO_TUNING_WORD),
            new GnssDspRoutines.Match(0x9014, GnssDspRoutines.Kind.HZ_TO_TUNING_WORD)),
            GnssDspRoutines.analyze(relocated, 0x9000).routines());
    }

    @Test
    void requiresAlignmentAndTheReturnSlots() {
        byte[] code = converter();
        byte[] unaligned = new byte[code.length + 2];
        System.arraycopy(code, 0, unaligned, 1, code.length);
        assertTrue(GnssDspRoutines.analyze(unaligned, 0x8000).routines().isEmpty());
        assertTrue(GnssDspRoutines.analyze(java.util.Arrays.copyOf(code, code.length - 2), 0x8000).routines().isEmpty());
        code[code.length - 1] ^= 1;
        assertTrue(GnssDspRoutines.analyze(code, 0x8000).routines().isEmpty());
        assertThrows(IllegalArgumentException.class, () -> GnssDspRoutines.analyze(code, 0xffff));
    }

    private static byte[] phase(int start, int page, int count, boolean alternate, boolean fold) {
        int[] prefix = {
            0x2517, 0x5e01, 0x6a24, 0x5e00, 0x05dc, 0x5e02, 0x01ff, 0x9805,
            0x5071, 0x2507, 0x5e01, 0xcc18, 0x5e00, 0x03e8, 0x5e02, 0x00ff,
            0x94a1, 0x5ef8, 0x0400 | page, 0x5e07, 0x0300, 0x5c00 | (count - 1),
            start + 99 + (alternate ? 1 : 0) + (fold ? 5 : 0),
            0x71a2, 0x8ca5, 0x4182, start + 97 + (alternate ? 1 : 0) + (fold ? 5 : 0),
            0x72a9, 0x8cc0, 0x09c4
        };
        ByteBuffer b = ByteBuffer.allocate(2 * (101 + (alternate ? 1 : 0) + (fold ? 5 : 0)))
            .order(ByteOrder.LITTLE_ENDIAN);
        for (int[] part : new int[][] {
                prefix,
                alternate ? new int[]{0x5035, 0x71a6, 0x82a7, 0x5052}
                    : new int[]{0x5025, 0xf3a7, 0x5051},
                {0x5e18, 0xffff, 0xdc8c, 0xd3c0, 0x4580, 0x43c0, 0x65b0, 0xb4b1,
                 0x79a0, 0x5e5b, 0x79a1, 0x5e5b, 0x4380, 0xd986, 0x583b, 0xd985,
                 0x97bd, 0x9fd0, 0x95a1, 0x8eb9, 0x5024, 0xd6f0, 0x86b9, 0x86a2,
                 0x5e5a, 0x5e5c, 0x41c0, 0x1234,
                 0x5e63, 0x5e7b, 0x93a3, 0xf004, 0x50a1, 0x5e07, 0x01ff, 0x6720,
                 0x815a, 0x8fab, 0x9fa7, 0x5035, 0x99a7, 0x67d0, 0x57b0, 0x5ed8,
                 0x5e7b, 0x5e7a, 0x9b50, 0x94bb, 0xd982, 0x583b, 0xd981, 0x97bd,
                 0x9fd0, 0x95a1, 0x8eb9, 0x8eb2, 0x5024, 0x86a0, 0x57e5, 0x41c0, 0x5678},
                fold ? new int[]{0xf404, 0x5032, 0xcd0a, 0x5015, 0xcf0a} : new int[0],
                {0xdd8c, 0xd3c0, 0x4580, 0x87e9, 0x0001, 0x0000, 0x4580}}) {
            for (int word : part) {
                b.putShort((short) word);
            }
        }
        assertEquals(b.capacity(), b.position());
        return b.array();
    }

    @Test
    void extractsRelocatedBitPhaseLayouts() {
        for (boolean alternate : new boolean[]{false, true}) {
            for (boolean fold : new boolean[]{false, true}) {
                int start = 0x9876;
                byte[] code = phase(start, 0x27, 83, alternate, fold);
                var result = GnssDspRoutines.analyze(code, start);
                assertEquals(List.of(new GnssDspRoutines.Match(start,
                    GnssDspRoutines.Kind.NAVIGATION_BIT_ALIGNMENT)), result.routines());
                assertEquals(List.of(new GnssDspRoutines.BitPhaseLayout(start, 0x27, 83,
                    start + code.length / 2 - 2, 0x1234, 0x5678, alternate, fold)),
                    result.bitPhaseLayouts());
                assertTrue(GnssDspRoutines.analyze(code, start + 1).bitPhaseLayouts().isEmpty());
                assertTrue(GnssDspRoutines.analyze(java.util.Arrays.copyOf(code, code.length - 2),
                    start).bitPhaseLayouts().isEmpty());
            }
        }
        assertTrue(GnssDspRoutines.analyze(phase(0x8000, 250, 10, false, false),
            0x8000).bitPhaseLayouts().isEmpty());
    }
}
