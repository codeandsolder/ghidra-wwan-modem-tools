package vnaolte.ghidra.unisoc;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class MarlinRfSynthesizerTest {
    @Test void exactKnownEncodings() {
        assertEquals(0x1a427b20, MarlinRfSynthesizer.encode(2_401_000_000L));
        assertEquals(0x83487b20, MarlinRfSynthesizer.encode(2_401_250_000L));
        assertEquals(0x27627bb0, MarlinRfSynthesizer.encode(2_412_000_000L));
        assertEquals(0x4ec57f60, MarlinRfSynthesizer.encode(2_484_000_000L));
        assertEquals(2_441_000_000L, MarlinRfSynthesizer.frequencyHz(0x7d28, 0xbe5c), 5);
    }

    @Test void allIntegerMegahertzAndQuarterMegahertzRoundTrip() {
        for (long hz = 2_300_000_000L; hz <= 2_600_000_000L; hz += 250_000) {
            int word = MarlinRfSynthesizer.encode(hz);
            assertEquals(hz, MarlinRfSynthesizer.frequencyHz(word & 0xffff, word >>> 16), 4.65);
        }
    }

    @Test void adjacentAndInterruptedGrids() {
        ByteBuffer data = ByteBuffer.allocate((1 + 95 + 93 + 1 + 12) * 4 + 3)
                .order(ByteOrder.LITTLE_ENDIAN);
        data.putInt(0xffffffff);
        for (int i = 0; i < 95; i++) {
            data.putInt(MarlinRfSynthesizer.encode(2_401_000_000L + i * 1_000_000L));
        }
        for (int i = 0; i < 93; i++) {
            data.putInt(MarlinRfSynthesizer.encode(2_401_250_000L + i * 1_000_000L));
        }
        data.putInt(0);
        for (int i = 0; i < 12; i++) {
            data.putInt(MarlinRfSynthesizer.encode(2_412_000_000L + i * 1_000_000L));
        }
        var grids = MarlinRfSynthesizer.findPackedGrids(data.array(), 250_000, 1_000_000, 8,
                2_300_000_000L, 2_600_000_000L);
        assertEquals(3, grids.size());
        assertEquals(4, grids.getFirst().offset());
        assertEquals(95, grids.getFirst().entries());
        assertEquals(2_495_000_000L, grids.getFirst().lastHz());
        assertEquals(384, grids.get(1).offset());
        assertEquals(93, grids.get(1).entries());
        assertEquals(2_493_250_000L, grids.get(1).lastHz());
        assertEquals(12, grids.getLast().entries());
    }

    @Test void rejectCorruptionAndBadBounds() {
        ByteBuffer data = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN);
        for (int i = 0; i < 4; i++) {
            data.putInt(MarlinRfSynthesizer.encode(2_400_000_000L + i * 1_000_000L));
        }
        data.putInt(8, data.getInt(8) ^ 0x10000);
        assertTrue(MarlinRfSynthesizer.findPackedGrids(data.array(), 250_000, 1_000_000, 3,
                2_300_000_000L, 2_600_000_000L).isEmpty());
        assertThrows(IllegalArgumentException.class, () -> MarlinRfSynthesizer.frequencyHz(1, 0));
        assertThrows(IllegalArgumentException.class, () -> MarlinRfSynthesizer.encode(4_992_000_000L));
        assertThrows(IllegalArgumentException.class, () -> MarlinRfSynthesizer.encode(-1));
        assertThrows(IllegalArgumentException.class, () -> MarlinRfSynthesizer.findPackedGrids(
                data.array(), 0, 1, 2, 0, 1));
        assertThrows(IllegalArgumentException.class, () -> MarlinRfSynthesizer.findPackedGrids(
                data.array(), 250_000, 300_000, 2, 0, 1));
    }
}
