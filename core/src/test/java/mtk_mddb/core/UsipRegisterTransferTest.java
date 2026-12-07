package mtk_mddb.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.HexFormat;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class UsipRegisterTransferTest {
    @ParameterizedTest
    @CsvSource({
        "4230, c030, e13e, 3",
        "4430, cc03, e33e, 3",
        "4020, c2c0, e32e, 2",
        "4020, c5a8, e32e, 2",
        "4220, c9eb, e12e, 2",
        "5400, c048, e50e, 0",
        "4020, c31c, f52e, 2"
    })
    void recognizesLinkedFieldsFromBothCores(String sourceHex, String operandHex,
            String sinkHex, int value) {
        int source = Integer.parseInt(sourceHex, 16);
        int operand = Integer.parseInt(operandHex, 16);
        int sink = Integer.parseInt(sinkHex, 16);
        assertEquals(new UsipDiagnosticForms.RegisterTransfer(2, source, operand, sink, value),
            UsipDiagnosticForms.registerTransfer(source, operand, sink, 2));
        assertNull(UsipDiagnosticForms.registerTransfer(source, operand, sink ^ 0x10, 2));
        assertNull(UsipDiagnosticForms.registerTransfer(source, operand, sink, 1));
    }

    @Test
    void scansAdjacentTransfersAndTruncatedTail() {
        var scan = UsipDiagnosticForms.scan(HexFormat.of().parseHex(
            "00004020c2c0e32e4020c2c4e32e4020c2c8e32e4020c2cc"));
        assertEquals(List.of(
            new UsipDiagnosticForms.RegisterTransfer(2, 0x4020, 0xc2c0, 0xe32e, 2),
            new UsipDiagnosticForms.RegisterTransfer(8, 0x4020, 0xc2c4, 0xe32e, 2),
            new UsipDiagnosticForms.RegisterTransfer(14, 0x4020, 0xc2c8, 0xe32e, 2)),
            scan.registerTransfers());
        assertTrue(scan.ddlQueries().isEmpty());
    }

    @ParameterizedTest
    @CsvSource({"0588c204", "4588c204", "6588c204"})
    void recognizesObservedInlineStartForms(String hex) {
        int word = Integer.parseUnsignedInt(hex, 16);
        assertEquals(new UsipDiagnosticForms.TracePort(0, 1, 0,
            UsipDiagnosticForms.Operation.START, 0xc204),
            UsipDiagnosticForms.tracePort(word, 0));
    }

    @Test
    void doesNotInferUnobservedAlternatePayloadForms() {
        assertNull(UsipDiagnosticForms.tracePort(0x0588c21c, 0));
        assertNull(UsipDiagnosticForms.tracePort(0x4588c22c, 0));
        assertNull(UsipDiagnosticForms.registerTransfer(0x14230, 0xc030, 0xe13e, 0));
        assertNull(UsipDiagnosticForms.registerTransfer(0x4230, 0xd030, 0xe13e, 0));
    }
}
