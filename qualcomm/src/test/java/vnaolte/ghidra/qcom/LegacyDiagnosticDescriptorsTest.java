package vnaolte.ghidra.qcom;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CancellationException;
import org.junit.jupiter.api.Test;

final class LegacyDiagnosticDescriptorsTest {
    @Test
    void scansMixedCodeAndDataWithMultipleLiteralEncodings() {
        var b = ByteBuffer.allocate(0x200).order(ByteOrder.LITTLE_ENDIAN);
        b.putShort(0, (short) 0x4807); // Thumb LDR r0, [PC, #28] -> 0x1020
        b.putInt(4, 0xe59f0014); // ARM LDR r0, [PC, #20] -> 0x1020
        b.putShort(8, (short) 0xf8df); // Thumb-2 LDR.W r0, [PC, #20]
        b.putShort(10, (short) 0x0014);
        b.putInt(0x20, 0x1040);
        descriptor(b, 0x40, 0x002f0012, 0x80, 0x1100, 0x1140);
        descriptor(b, 0x50, 0x002f0013, 0x80000000, 0x1100, 0x1140);
        descriptor(b, 0x70, 0x002f0014, 0, 0x1100, 0x1140);
        descriptor(b, 0x90, 0x002f0015, 1, 0x1100, 0x1130);
        descriptor(b, 0xa0, 0x002f0000, 1, 0x1100, 0x1140);
        put(b, 0x100, "Frequency: %f\r\n");
        put(b, 0x130, "not-a-source");
        put(b, 0x140, "..\\gps\\mc_clock.c");
        var result = LegacyDiagnosticDescriptors.scan(
            List.of(new LegacyDiagnosticDescriptors.Region(0x1000, b.array(), true)), () -> false);
        assertEquals(3, result.descriptors().size());
        assertEquals(2, result.descriptors().stream().filter(
            LegacyDiagnosticDescriptors.Descriptor::adjacentRecord).count());
        assertEquals(0x80000000L, result.descriptors().get(1).metadata());
        assertEquals("Frequency: %f\r\n", result.descriptors().getFirst().format());
        assertEquals(0x12, result.descriptors().getFirst().line());
        assertEquals(3, result.literals().size());
        assertTrue(result.literals().stream().allMatch(l -> l.descriptor() == 0x1040
            && l.literal() == 0x1020));
    }

    @Test
    void handlesAdjacentRangesAndRejectsUnterminatedStrings() {
        var b = ByteBuffer.allocate(64).order(ByteOrder.LITTLE_ENDIAN);
        descriptor(b, 0, 0x12340001, 4, 0x2000, 0x2010);
        descriptor(b, 16, 0x12340002, 4, 0x2020, 0x2010);
        byte[] strings = new byte[48];
        var sb = ByteBuffer.wrap(strings);
        put(sb, 0, "test");
        put(sb, 16, "test.h");
        java.util.Arrays.fill(strings, 32, strings.length, (byte) 'X');
        var result = LegacyDiagnosticDescriptors.scan(List.of(
            new LegacyDiagnosticDescriptors.Region(0x1000,
                java.util.Arrays.copyOfRange(b.array(), 0, 12), false),
            new LegacyDiagnosticDescriptors.Region(0x100c,
                java.util.Arrays.copyOfRange(b.array(), 12, 64), false),
            new LegacyDiagnosticDescriptors.Region(0x2000, strings, false)), () -> false);
        assertEquals(1, result.descriptors().size());
        assertEquals(0x1000, result.descriptors().getFirst().address());
    }

    @Test
    void cancellationAndOverlapsAreRejected() {
        var region = new LegacyDiagnosticDescriptors.Region(0x1000, new byte[32], false);
        assertThrows(CancellationException.class,
            () -> LegacyDiagnosticDescriptors.scan(List.of(region), () -> true));
        assertThrows(IllegalArgumentException.class,
            () -> LegacyDiagnosticDescriptors.scan(List.of(region, region), () -> false));
    }

    private static void descriptor(ByteBuffer b, int off, int source, int metadata,
            int format, int file) {
        b.putInt(off, source).putInt(off + 4, metadata)
            .putInt(off + 8, format).putInt(off + 12, file);
    }

    private static void put(ByteBuffer b, int off, String s) {
        byte[] data = s.getBytes(StandardCharsets.US_ASCII);
        b.put(off, data);
        b.put(off + data.length, (byte) 0);
    }
}
