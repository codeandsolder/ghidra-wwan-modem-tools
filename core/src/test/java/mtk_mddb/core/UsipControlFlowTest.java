package mtk_mddb.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.HexFormat;
import java.util.List;
import org.junit.jupiter.api.Test;

class UsipControlFlowTest {
    @Test
    void resolvesKnownModemAndLibcTargets() {
        assertEquals(new UsipControlFlow.Transfer(0x4f938, 0x407efcb8L,
            UsipControlFlow.Kind.CALL, 0x575f0), UsipControlFlow.decode(0x407efcb8, 0x4f938));
        assertEquals(new UsipControlFlow.Transfer(0x638cc, 0x3ffe7f37L,
            UsipControlFlow.Kind.CALL, 0x63802), UsipControlFlow.decode(0x3ffe7f37, 0x638cc));
        assertEquals(new UsipControlFlow.Transfer(0x60276, 0x403ef28eL,
            UsipControlFlow.Kind.CALL, 0x63504), UsipControlFlow.decode(0x403ef28e, 0x60276));
        assertEquals(new UsipControlFlow.Transfer(0x3e3206, 0x400ef8faL,
            UsipControlFlow.Kind.CALL, 0x3e3b00), UsipControlFlow.decode(0x400ef8fa, 0x3e3206));
        assertEquals(new UsipControlFlow.Transfer(0x638dc, 0x400ee16aL,
            UsipControlFlow.Kind.JUMP, 0x63a46), UsipControlFlow.decode(0x400ee16a, 0x638dc));
        assertEquals(new UsipControlFlow.Transfer(0x4b6a6, 0x3fce667bL,
            UsipControlFlow.Kind.JUMP, 0x47d20), UsipControlFlow.decode(0x3fce667b, 0x4b6a6));
    }

    @Test
    void respectsSignedDisplacementsAndRejectsInconsistentForms() {
        for (int displacement : new int[]{-0x400000, -0x12002, -0x1000, -2, 0, 2, 0xffe,
                0x1000, 0x2da8a, 0x3ffffe}) {
            int page = Math.floorDiv(displacement, 0x1000);
            for (UsipControlFlow.Kind kind : UsipControlFlow.Kind.values()) {
                int opcode = kind == UsipControlFlow.Kind.CALL ? 0xf000 : 0xe000;
                boolean backward = displacement < 0;
                int word = ((page + 0x400) << 20) | 0xe0000
                    | (backward ? opcode & ~0x8000 : opcode)
                    | (displacement & 0xffe) | (backward ? 1 : 0);
                assertEquals(new UsipControlFlow.Transfer(0x200000, Integer.toUnsignedLong(word),
                    kind, 0x200000L + displacement), UsipControlFlow.decode(word, 0x200000));
                assertNull(UsipControlFlow.decode(word ^ 1, 0x200000));
                assertNull(UsipControlFlow.decode(word ^ 0x8000, 0x200000));
                assertNull(UsipControlFlow.decode(word | 0x80000000, 0x200000));
            }
        }
        assertNull(UsipControlFlow.decode(0x400fd7e8, 0));
        assertNull(UsipControlFlow.decode(0x400ef002, 1));
    }

    @Test
    void scansOnlyCompleteHalfwordsInRequestedRange() {
        byte[] code = HexFormat.of().parseHex("400ef00000003ffe7ffd400ee000ff");
        assertEquals(List.of(
            new UsipControlFlow.Transfer(0, 0x400ef000L, UsipControlFlow.Kind.CALL, 0),
            new UsipControlFlow.Transfer(6, 0x3ffe7ffdL, UsipControlFlow.Kind.CALL, 2),
            new UsipControlFlow.Transfer(10, 0x400ee000L, UsipControlFlow.Kind.JUMP, 10)),
            UsipControlFlow.scan(code));
        assertEquals(1, UsipControlFlow.scan(code, 6, 10).size());
        assertTrue(UsipControlFlow.scan(code, 0, 3).isEmpty());
        assertThrows(IllegalArgumentException.class, () -> UsipControlFlow.scan(code, 1, 10));
        assertThrows(IllegalArgumentException.class, () -> UsipControlFlow.scan(code, 0, 16));
    }
}
