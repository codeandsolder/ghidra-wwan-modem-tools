package mtk_mddb.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.Test;

class FmAsipFirmwareTest {
    private static byte[] image(int first, int... words) {
        ByteBuffer b = ByteBuffer.allocate(4 + 2 * words.length).order(ByteOrder.LITTLE_ENDIAN);
        b.putShort((short) first).putShort((short) (first + words.length - 1));
        for (int word : words) {
            b.putShort((short) word);
        }
        return b.array();
    }

    @Test
    void inclusiveWordRangesAndUnsignedPayload() {
        var parsed = FmAsipFirmware.parse(image(0xfffe, 0x1234, 0xffff));
        assertEquals(0xfffe, parsed.firstWord());
        assertEquals(0xffff, parsed.lastWord());
        assertEquals(List.of(0x1234, 0xffff), parsed.words());
        byte[] source = image(0x100, 1, 2);
        for (int size : new int[]{0, 4, 6, 7, 9, 10}) {
            assertThrows(IllegalArgumentException.class,
                () -> FmAsipFirmware.parse(Arrays.copyOf(source, size)));
        }
        assertThrows(IllegalArgumentException.class,
            () -> FmAsipFirmware.parse(image(0xffff, 1, 2)));
    }

    @Test
    void preservesDisabledDuplicateAndEmptyHookSlots() {
        int[] words = new int[18];
        words[1] = 0x123;
        words[2] = 0x4010;
        words[3] = 0x123;
        words[4] = 0x4020;
        words[17] = 0x1234;
        var header = FmAsipFirmware.coefficients(FmAsipFirmware.parse(image(0, words)));
        assertEquals(0, header.patchControl());
        assertEquals(0x1234, header.versionField());
        assertEquals(8, header.hooks().size());
        assertEquals(new FmAsipFirmware.Hook(1, 0x123, 0x4020), header.hooks().get(1));
        assertEquals(new FmAsipFirmware.Hook(7, 0, 0), header.hooks().getLast());
        assertThrows(IllegalArgumentException.class,
            () -> FmAsipFirmware.coefficients(FmAsipFirmware.parse(image(0, 1))));
    }

    @Test
    void recognizesBranchesWithoutDecodingTheirOperandsAsInstructions() {
        var p = FmAsipFirmware.analyze(FmAsipFirmware.parse(image(0x2000,
            0xbc02, 0x4004, 0xa200, 0xbc02, 0x8cfb, 0xbc00, 0x4003,
            0xbc01, 0x1234, 0x8d00, 0x8e00)), 0x4000);
        assertEquals(List.of(
            new FmAsipFirmware.Edge(0x4000, FmAsipFirmware.Flow.CALL, 0x4004, FmAsipFirmware.Target.BOUNDARY),
            new FmAsipFirmware.Edge(0x4004, FmAsipFirmware.Flow.RELATIVE_8C, 0x4000, FmAsipFirmware.Target.BOUNDARY),
            new FmAsipFirmware.Edge(0x4005, FmAsipFirmware.Flow.JUMP, 0x4003, FmAsipFirmware.Target.INTERIOR),
            new FmAsipFirmware.Edge(0x4007, FmAsipFirmware.Flow.CONDITIONAL_JUMP, 0x1234, FmAsipFirmware.Target.OUTSIDE),
            new FmAsipFirmware.Edge(0x4009, FmAsipFirmware.Flow.RELATIVE_8D, 0x400a, FmAsipFirmware.Target.BOUNDARY)),
            p.edges());
        assertEquals(7, p.instructions().size());
        assertNull(p.truncatedWord());
    }

    @Test
    void distinguishesBranchToIncompleteInstructionFromInteriorOperand() {
        var p = FmAsipFirmware.analyze(FmAsipFirmware.parse(image(0,
            0xbc00, 0x4002, 0xbc02)), 0x4000);
        assertEquals(List.of(new FmAsipFirmware.Edge(0x4000, FmAsipFirmware.Flow.JUMP,
            0x4002, FmAsipFirmware.Target.TRUNCATED)), p.edges());
        assertEquals(0x4002, p.truncatedWord());
    }

    @Test
    void reportsTruncationAndRejectsWrappingMappedRanges() {
        var i = FmAsipFirmware.parse(image(0, 0x8e00, 0xbc02));
        var p = FmAsipFirmware.analyze(i, 0x4000);
        assertEquals(1, p.instructions().size());
        assertEquals(0x4001, p.truncatedWord());
        assertEquals(List.of(), p.edges());
        assertThrows(IllegalArgumentException.class, () -> FmAsipFirmware.analyze(i, 0xffff));
    }
}
