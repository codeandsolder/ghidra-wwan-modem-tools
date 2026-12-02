package vnaolte.ghidra.qcom;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

import org.junit.jupiter.api.Test;

final class HexagonDiagnosticPacketsTest {
    @Test
    void matchesRealExtenderAcrossChunksAndIncludesPacketPrefix() {
        var scanner = new HexagonDiagnosticPackets.Scanner(Set.of(0xb0538000L));
        var hits = new ArrayList<String>();
        byte[] first = words(0x78004000, 0x0b054e00);
        byte[] second = words(0x7800c400, 0x7800c000);
        scanner.accept(first, first.length, (a, b) -> hits.add(a + ":" + b));
        scanner.accept(second, second.length, (a, b) -> hits.add(a + ":" + b));
        assertEquals(List.of("0:12"), hits);
        assertEquals(0xb0538000L, HexagonDiagnosticPackets.extendedPrefix(0x0b054e00));
    }

    @Test
    void ignoresUnrelatedAndOverlengthPackets() {
        var scanner = new HexagonDiagnosticPackets.Scanner(Set.of(0xb0538000L));
        var hits = new ArrayList<Long>();
        byte[] input = words(0x0b054e01, 0x7800c400, 0x0b054e00,
            0x78004000, 0x78004000, 0x78004000, 0x7800c000, 0x7800c000);
        scanner.accept(input, input.length, (a, b) -> hits.add(a));
        assertEquals(List.of(), hits);
        assertThrows(IllegalArgumentException.class, () -> scanner.accept(input, 3,
            (a, b) -> hits.add(a)));
    }

    private static byte[] words(int... words) {
        ByteBuffer bytes = ByteBuffer.allocate(words.length * 4).order(ByteOrder.LITTLE_ENDIAN);
        for (int word : words) {
            bytes.putInt(word);
        }
        return bytes.array();
    }
}
