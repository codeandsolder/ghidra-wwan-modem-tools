package mtk_mddb.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.StringReader;
import java.util.List;
import org.junit.jupiter.api.Test;

class UsipResidentSymbolsTest {
    @Test
    void separatesResidentCoreSymbolsFromOverlaysAndLocalAliases() throws Exception {
        String source = """
            # 0x10 DSP_USIP0 BRP_LTE_ROCODE
            overlay 0x07001020 f
            # 0x20 DSP_USIP0
            local 0x40 f
            later 0x07001100 f
            outside 0x07002000 f
            odd 0x07001011 f
            data 0x07001020 d
            earlier 0x07001020 f
            alias 0x07001020 f
            # 0x30 DSP_USIP1
            other 0x07101020 f
            # 0x40 DSP_USIP1 FEC_TX_LTE_ROCODE
            other_overlay 0x07101030 f
            """;
        assertEquals(List.of(
            new UsipResidentSymbols.Symbol(0x20, "alias"),
            new UsipResidentSymbols.Symbol(0x20, "earlier"),
            new UsipResidentSymbols.Symbol(0x100, "later")),
            UsipResidentSymbols.read(new StringReader(source), 0, 0x200));
        assertEquals(List.of(new UsipResidentSymbols.Symbol(0x20, "other")),
            UsipResidentSymbols.read(new StringReader(source), 1, 0x200));
        assertThrows(IllegalArgumentException.class,
            () -> UsipResidentSymbols.read(new StringReader(source), 2, 0x200));
    }
}
