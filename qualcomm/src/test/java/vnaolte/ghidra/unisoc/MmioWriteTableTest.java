package vnaolte.ghidra.unisoc;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.List;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class MmioWriteTableTest {
    private static final List<MmioWriteTable.Range> RANGES = List.of(
            new MmioWriteTable.Range(0x70000000L, 0x70001000L),
            new MmioWriteTable.Range(0xfffff000L, 0x100000000L));

    @Test void bothPhasesAndEndiannesses() {
        for (ByteOrder order : List.of(ByteOrder.LITTLE_ENDIAN, ByteOrder.BIG_ENDIAN)) {
            var data = ByteBuffer.allocate(4 + 5 * 8 + 4 + 3 * 8 + 3).order(order);
            data.putInt(0);
            for (int target : new int[]{0x70000008, 0xfffffffc, 0x70000008, 0x70000004, 0x70000000}) {
                data.putInt(target).putInt(0x12345678);
            }
            data.putInt(0);
            for (int target : new int[]{0x70000000, 0x70000004, 0x70000008}) {
                data.putInt(target).putInt(0);
            }
            assertEquals(List.of(new MmioWriteTable.Candidate(4, 5, 4), new MmioWriteTable.Candidate(48, 3, 3)),
                    MmioWriteTable.find(data.array(), order, RANGES, 4, 3, 3));
        }
    }

    @Test void retainAmbiguousOverlappingCandidatesAndRepeatedStrobes() {
        var data = ByteBuffer.allocate(40).order(ByteOrder.LITTLE_ENDIAN);
        for (int i = 0; i < 10; i++) {
            data.putInt(0x70000000 + i % 3 * 4);
        }
        assertEquals(List.of(new MmioWriteTable.Candidate(0, 5, 3), new MmioWriteTable.Candidate(4, 4, 3)),
                MmioWriteTable.find(data.array(), data.order(), RANGES, 4, 3, 3));
        data.clear();
        for (int i = 0; i < 5; i++) {
            data.putInt(0x70000000).putInt(i);
        }
        assertTrue(MmioWriteTable.find(data.array(), data.order(), RANGES, 4, 3, 2).isEmpty());
        assertEquals(List.of(new MmioWriteTable.Candidate(0, 5, 1)),
                MmioWriteTable.find(data.array(), data.order(), RANGES, 4, 3, 1));
    }

    @Test void respectAlignmentRangesAndIncompleteRecords() {
        var data = ByteBuffer.allocate(28).order(ByteOrder.LITTLE_ENDIAN);
        data.putInt(0x70000001).putInt(0).putInt(0x70001000).putInt(0)
                .putInt(0xfffffffe).putInt(0).putInt(0x70000000);
        assertTrue(MmioWriteTable.find(data.array(), data.order(), RANGES, 4, 1, 1).isEmpty());
        assertEquals(List.of(new MmioWriteTable.Candidate(0, 1, 1), new MmioWriteTable.Candidate(16, 1, 1)),
                MmioWriteTable.find(data.array(), data.order(), RANGES, 1, 1, 1));
        assertThrows(IllegalArgumentException.class, () -> new MmioWriteTable.Range(1, 0));
        assertThrows(IllegalArgumentException.class, () -> new MmioWriteTable.Range(0, 0x100000001L));
        assertThrows(IllegalArgumentException.class, () -> MmioWriteTable.find(data.array(), data.order(), RANGES, 3, 1, 1));
        assertThrows(IllegalArgumentException.class, () -> MmioWriteTable.find(data.array(), data.order(), List.of(), 4, 1, 1));
    }
}
