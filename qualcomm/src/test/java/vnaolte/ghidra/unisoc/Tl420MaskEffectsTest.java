package vnaolte.ghidra.unisoc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.Test;

class Tl420MaskEffectsTest {
    private static byte[] words(int... words) {
        ByteBuffer b = ByteBuffer.allocate(words.length * 2).order(ByteOrder.LITTLE_ENDIAN);
        for (int word : words) {
            b.putShort((short) word);
        }
        return b.array();
    }

    @Test
    void preservesWideMaskBitsAndDistinguishesSetAndClear() {
        byte[] or = words(0x8014, 0x1915, 0xd308, 0xd7e6, 0, 0x0200, 0x4308, 0xd7e9,
            0x8014, 0x1915, 0xdb08, 0xd7e6);
        byte[] and = words(2, 0xaf, 0xd303, 0xd7e6, 0xc000, 0xfff9, 0x6303, 0xd7e9,
            2, 0xaf, 0xdb03, 0xd7e6);
        assertEquals(List.of(new Tl420MaskEffects.Effect(0, 0x19158014L, 32,
            Tl420MaskEffects.Operation.OR, 0x02000000L, 8, Tl420MaskEffects.Layout.WIDE_CONTIGUOUS)),
            Tl420MaskEffects.scan(or));
        assertEquals(List.of(new Tl420MaskEffects.Effect(0, 0xaf0002L, 32,
            Tl420MaskEffects.Operation.AND, 0xfff9c000L, 3, Tl420MaskEffects.Layout.WIDE_CONTIGUOUS)),
            Tl420MaskEffects.scan(and));
    }

    @Test
    void recoversSameNarrowMaskAcrossDifferentOperandPlacements() {
        byte[] ordered = words(0x813f, 0xb0, 0xc300, 0xd7e6, 0x4000, 0xc48e, 8, 0xd7e9,
            0x813f, 0xb0, 0xc300, 0xd7e6, 0xfff7, 0xffff, 0x6300, 0xd7e6,
            0x813f, 0xb0, 0xcb10, 0xd7e6);
        byte[] shiftedQin = words(0x4000, 0xb0, 0xc300, 0xd7e6, 0x813f, 0xc48e, 8, 0xaee0,
            0x813f, 0xb0, 0xc300, 0xd7e6, 0x4000, 0xffff, 0x6300, 0xd7e9,
            0x813f, 0xb0, 0xcb10, 0xd7e6, 0xfff7);
        byte[] shiftedJio = words(0x4000, 0xc48e, 0xc300, 0xd7e6, 0x813f, 0xb0, 8, 0xaee0,
            0x813f, 0xb0, 0xc300, 0xd7e6, 0x4000, 0xc48e, 0x6300, 0xd7e9,
            0x813f, 0xb0, 0xcb10, 0xd7e6, 0xfff7);
        verifyNarrow(ordered, Tl420MaskEffects.Layout.NARROW_ORDERED);
        verifyNarrow(shiftedQin, Tl420MaskEffects.Layout.NARROW_SHIFTED);
        verifyNarrow(shiftedJio, Tl420MaskEffects.Layout.NARROW_SHIFTED);
    }

    private static void verifyNarrow(byte[] bytes, Tl420MaskEffects.Layout layout) {
        assertEquals(List.of(new Tl420MaskEffects.Effect(0, 0xb0813fL, 16,
            Tl420MaskEffects.Operation.TEST_CLEAR, 0xfff7, 0, layout)), Tl420MaskEffects.scan(bytes));
        assertEquals(0x0161027eL, Tl420MaskEffects.scan(bytes).getFirst().byteAddress());
        assertTrue(Tl420MaskEffects.scan(Arrays.copyOf(bytes, bytes.length - 2)).isEmpty());
    }

    @Test
    void rejectsUnrelatedMasksAndMismatchedReadWriteAddresses() {
        byte[] mismatch = words(0x4000, 0xb0, 0xc300, 0xd7e6, 0x813f, 0xc48e, 8, 0xaee0,
            0x813f, 0xb0, 0xc300, 0xd7e6, 0x4000, 0xffff, 0x6300, 0xd7e9,
            0x813f, 0xb0, 0xcb10, 0xd7e6, 0xfffb);
        assertTrue(Tl420MaskEffects.scan(mismatch).isEmpty());
        byte[] wrongAddress = words(0x8014, 0x1915, 0xd308, 0xd7e6, 0, 0x0200, 0x4308, 0xd7e9,
            0x8016, 0x1915, 0xdb08, 0xd7e6);
        assertTrue(Tl420MaskEffects.scan(wrongAddress).isEmpty());
        byte[] wrongSlot = words(0x8014, 0x1915, 0xd308, 0xd7e6, 0, 0x0200, 0x4307, 0xd7e9,
            0x8014, 0x1915, 0xdb08, 0xd7e6);
        assertTrue(Tl420MaskEffects.scan(wrongSlot).isEmpty());
    }
}
