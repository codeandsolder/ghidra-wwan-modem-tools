package vnaolte.ghidra.unisoc;

import java.io.IOException;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class ThumbBranchTableTest {
    @Test void halfwordAlignedPcAndRepeatedTargets() throws IOException {
        assertArrayEquals(new long[]{0x100a, 0x100e, 0x100a},
                ThumbBranchTable.decode(0x1002, 1, new byte[]{2, 4, 2}));
    }

    @Test void unsignedLittleEndianHalfwords() throws IOException {
        assertArrayEquals(new long[]{0x1206, 0x21002},
                ThumbBranchTable.decode(0x1000, 2, new byte[]{1, 1, -1, -1}));
    }

    @Test void rejectsMalformedAndOverlappingTables() {
        assertThrows(IOException.class, () -> ThumbBranchTable.decode(0x1000, 1, new byte[]{0}));
        assertThrows(IOException.class, () -> ThumbBranchTable.decode(0x1001, 1, new byte[]{1}));
        assertThrows(IOException.class, () -> ThumbBranchTable.decode(0x1000, 2, new byte[]{1}));
        assertThrows(IOException.class, () -> ThumbBranchTable.decode(0xfffffffcL, 1, new byte[]{1}));
        assertThrows(IOException.class, () -> ThumbBranchTable.decode(0xfffffff8L, 1, new byte[]{2}));
        assertThrows(IOException.class, () -> ThumbBranchTable.decode(0x1000, 3, new byte[]{1, 2, 3}));
    }
}
