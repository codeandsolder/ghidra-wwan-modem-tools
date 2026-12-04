package vnaolte.ghidra.qcom;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

final class HexagonFramePacketsTest {
    @Test
    void recognizesNormalAndDuplexAllocations() {
        for (int word : new int[] {0xa09dc000, 0xa09dc007, 0xebf41c70,
                0x70563c20, 0x79213c30, 0x63803c00, 0xf0201c30, 0xfc000000}) {
            assertTrue(HexagonFramePackets.hasAllocation(word), Integer.toHexString(word));
        }
    }

    @Test
    void distinguishesDeallocationAndOtherPacketWords() {
        for (int word : new int[] {0x961ec01e, 0x3e041f40, 0x5a6748e8,
                0x78004000, 0x48803fc0, 0x0b055567, 0x00000000}) {
            assertFalse(HexagonFramePackets.hasAllocation(word), Integer.toHexString(word));
        }
        assertTrue(HexagonFramePackets.terminates(0xebf41c70));
        assertTrue(HexagonFramePackets.terminates(0xa09dc007));
        assertFalse(HexagonFramePackets.terminates(0x5a6748e8));
    }
}
