package mtk_mddb.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.HexFormat;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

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

    @ParameterizedTest
    @CsvSource({
        "000e7001, CALL, -2097152",
        "000e6001, JUMP, -2097152",
        "3ede7fff, CALL, 2023422",
        "3ede6fff, JUMP, 2023422",
        "3ffe7001, CALL, 2093056",
        "3ffe6001, JUMP, 2093056",
        "3ffe7fff, CALL, 2097150",
        "3ffe6fff, JUMP, 2097150",
        "400ef000, CALL, 2097152",
        "400ee000, JUMP, 2097152",
        "400ef002, CALL, 2097154",
        "400ee002, JUMP, 2097154",
        "400efffe, CALL, 2101246",
        "400eeffe, JUMP, 2101246",
        "401ef000, CALL, 2101248",
        "401ee000, JUMP, 2101248",
        "42defa8a, CALL, 2284170",
        "42deea8a, JUMP, 2284170",
        "7ffefffe, CALL, 6291454",
        "7ffeeffe, JUMP, 6291454"
    })
    void respectsSignedDisplacementsAndRejectsInconsistentForms(String encoded,
            UsipControlFlow.Kind kind, long target) {
        int word = Integer.parseUnsignedInt(encoded, 16);
        assertEquals(new UsipControlFlow.Transfer(0x200000, Integer.toUnsignedLong(word),
            kind, target), UsipControlFlow.decode(word, 0x200000));
        assertNull(UsipControlFlow.decode(word ^ 1, 0x200000));
        assertNull(UsipControlFlow.decode(word ^ 0x8000, 0x200000));
        assertNull(UsipControlFlow.decode(word | 0x80000000, 0x200000));
    }

    @Test
    void rejectsUnrecognizedAndUnalignedForms() {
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
