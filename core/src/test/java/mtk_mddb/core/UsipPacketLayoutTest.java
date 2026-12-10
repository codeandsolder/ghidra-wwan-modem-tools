package mtk_mddb.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.HexFormat;
import java.util.List;

import org.junit.jupiter.api.Test;

class UsipPacketLayoutTest {
    @Test
    void neverInventsSynchronizationAfterMalformedPacketAndResumesAtNextSymbol() {
        byte[] resident = HexFormat.of().parseHex(
            "0000400ef0068000" // packet-interior candidate at 2; next start at 6
            + "400ef00880008000" // true packet-start call to 16
            + "0000".repeat(9) // no close within eight units: unknown suffix
            + "400ef00a8000" // candidate at 34 -> 44, boundary unknown
            + "80008000" // independently known function at 40
            + "80008000");
        List<Integer> starts = List.of(44, 8, 0, 40, 16, 8);
        var layout = UsipPacketLayout.recover(resident, starts);
        assertEquals(new UsipPacketLayout.Summary(7, 3, 1), layout.summary());
        assertEquals(UsipPacketLayout.Boundary.START, layout.classify(0));
        assertEquals(UsipPacketLayout.Boundary.INTERIOR, layout.classify(2));
        assertEquals(UsipPacketLayout.Boundary.INTERIOR, layout.classify(4));
        assertEquals(UsipPacketLayout.Boundary.START, layout.classify(6));
        assertEquals(UsipPacketLayout.Boundary.START, layout.classify(8));
        assertEquals(UsipPacketLayout.Boundary.UNKNOWN, layout.classify(16));
        assertEquals(UsipPacketLayout.Boundary.UNKNOWN, layout.classify(34));
        assertEquals(UsipPacketLayout.Boundary.START, layout.classify(40));
        assertEquals(UsipPacketLayout.Boundary.UNKNOWN, layout.classify(44));
        assertEquals(UsipPacketLayout.Boundary.UNKNOWN, layout.classify(-1));
        assertEquals(UsipPacketLayout.Boundary.UNKNOWN, layout.classify(1));
        assertEquals(UsipPacketLayout.Boundary.UNKNOWN, layout.classify(48));

        var symbols = starts.stream().map(at -> new UsipResidentSymbols.Symbol(at, "f" + at)).toList();
        var correlation = UsipControlFlow.correlate(resident, symbols);
        assertEquals(layout.summary(), correlation.layout());
        assertEquals(1, correlation.rejectedInterior());
        assertEquals(List.of(
            new UsipControlFlow.LocatedTransfer(new UsipControlFlow.Transfer(8, 0x400ef008L,
                UsipControlFlow.Kind.CALL, 16), UsipPacketLayout.Boundary.START),
            new UsipControlFlow.LocatedTransfer(new UsipControlFlow.Transfer(34, 0x400ef00aL,
                UsipControlFlow.Kind.CALL, 44), UsipPacketLayout.Boundary.UNKNOWN)),
            correlation.candidates());
    }

    @Test
    void respectsEightUnitLimitAndNeverCrossesAFunctionBoundary() {
        byte[] resident = HexFormat.of().parseHex("0000".repeat(7) + "8000"
            + "0000".repeat(8) + "80008000");
        var layout = UsipPacketLayout.recover(resident, List.of(0, 16, 32, 34));
        assertEquals(new UsipPacketLayout.Summary(2, 2, 1), layout.summary());
        assertEquals(UsipPacketLayout.Boundary.START, layout.classify(0));
        assertEquals(UsipPacketLayout.Boundary.INTERIOR, layout.classify(14));
        assertEquals(UsipPacketLayout.Boundary.UNKNOWN, layout.classify(30));
        assertEquals(UsipPacketLayout.Boundary.START, layout.classify(32));
        assertThrows(IllegalArgumentException.class, () -> UsipPacketLayout.recover(resident, List.of(1)));
        assertThrows(IllegalArgumentException.class, () -> UsipPacketLayout.recover(resident, List.of(-2)));
        assertThrows(IllegalArgumentException.class, () -> UsipPacketLayout.recover(resident, List.of(36)));
    }
}
