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
            GnssDspRoutines.identify(relocated, 0x9000));
    }

    @Test
    void requiresAlignmentAndTheReturnSlots() {
        byte[] code = converter();
        byte[] unaligned = new byte[code.length + 2];
        System.arraycopy(code, 0, unaligned, 1, code.length);
        assertTrue(GnssDspRoutines.identify(unaligned, 0x8000).isEmpty());
        assertTrue(GnssDspRoutines.identify(java.util.Arrays.copyOf(code, code.length - 2), 0x8000).isEmpty());
        code[code.length - 1] ^= 1;
        assertTrue(GnssDspRoutines.identify(code, 0x8000).isEmpty());
        assertThrows(IllegalArgumentException.class, () -> GnssDspRoutines.identify(code, 0xffff));
    }
}
