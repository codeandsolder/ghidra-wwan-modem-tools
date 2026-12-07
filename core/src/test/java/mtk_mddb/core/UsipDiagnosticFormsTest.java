package mtk_mddb.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import org.junit.jupiter.api.Test;

class UsipDiagnosticFormsTest {
    @Test
    void decodesStatusQueryAddressesAcrossBothCores() {
        int[] words = {0x4005305c, 0x4005301c, 0x4005302c, 0x40060470, 0x40060478};
        int[] addresses = {0x1705c, 0x1701c, 0x1702c, 0x18470, 0x18478};
        for (int i = 0; i < words.length; i++) {
            byte[] data = HexFormat.of().parseHex("4024400000004037c0012629a52de0361ef9a226");
            ByteBuffer.wrap(data).putInt(2, words[i]);
            assertEquals(List.of(new UsipDiagnosticForms.DdlQuery(0, addresses[i])),
                UsipDiagnosticForms.scan(data).ddlQueries());
            assertTrue(UsipDiagnosticForms.scan(Arrays.copyOf(data, 19)).ddlQueries().isEmpty());
            data[18] ^= 1;
            assertTrue(UsipDiagnosticForms.scan(data).ddlQueries().isEmpty());
        }
    }

    @Test
    void distinguishesAllTraceChannelsAndOperationWidths() {
        int[] offsets = {4, 0x10, 0x14, 0x1c, 0x20, 0x24, 0x2c};
        var operations = UsipDiagnosticForms.Operation.values();
        for (int core = 0; core < 2; core++) {
            for (int thread = 0; thread < 2; thread++) {
                for (int i = 0; i < offsets.length; i++) {
                    int endpoint = 0xc000 + core * 0x200 + thread * 0x100 + offsets[i];
                    int word = 0x65880000 | endpoint;
                    assertEquals(new UsipDiagnosticForms.TracePort(2, core, thread,
                        operations[i], endpoint), UsipDiagnosticForms.tracePort(word, 2));
                }
            }
        }
        assertNull(UsipDiagnosticForms.tracePort(0x6588c364, 0));
        assertNull(UsipDiagnosticForms.tracePort(0x6588c404, 0));
        assertNull(UsipDiagnosticForms.tracePort(0x6588c204, 1));
        assertNull(UsipDiagnosticForms.tracePort(0x6488c204, 0));
    }
}
