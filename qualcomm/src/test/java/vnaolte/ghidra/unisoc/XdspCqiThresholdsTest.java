package vnaolte.ghidra.unisoc;

import static org.junit.jupiter.api.Assertions.*;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.List;
import org.junit.jupiter.api.Test;

class XdspCqiThresholdsTest {
    // Generate independent best rational approximations rather than embedding donor bytes.
    private static byte[] grid() {
        ByteBuffer b = ByteBuffer.allocate(XdspCqiThresholds.TABLE_BYTES).order(ByteOrder.LITTLE_ENDIAN);
        for (int db = -29; db <= 26; db++) {
            double ratio = Math.pow(10, db / 10.0);
            double best = Double.POSITIVE_INFINITY;
            int word = 0;
            for (int denominator = 1; denominator <= 1023; denominator++) {
                int numerator = (int) Math.round(ratio * denominator);
                if (numerator <= 0 || numerator > 1023) {
                    continue;
                }
                double error = Math.abs(numerator / (double) denominator - ratio);
                if (error < best) {
                    best = error;
                    word = numerator << 10 | denominator;
                }
            }
            b.putInt(word);
        }
        return b.array();
    }

    @Test
    void scansNumericalGridAndRejectsBrokenCandidates() {
        byte[] source = grid();
        byte[] bytes = new byte[2 * source.length + 20];
        System.arraycopy(source, 0, bytes, 8, source.length);
        System.arraycopy(source, 0, bytes, source.length + 12, source.length);
        assertEquals(List.of(8, source.length + 12), XdspCqiThresholds.find(bytes));
        var table = XdspCqiThresholds.read(bytes, 8);
        assertEquals(56, table.size());
        for (var ratio : table) {
            assertEquals(ratio.nominalDb(), ratio.actualDb(), 0.004);
        }
        bytes[8 + 4 * 19 + 3] = 1;
        assertEquals(List.of(source.length + 12), XdspCqiThresholds.find(bytes));
        assertThrows(IllegalArgumentException.class, () -> XdspCqiThresholds.read(bytes, 8));
        assertThrows(IllegalArgumentException.class, () -> XdspCqiThresholds.read(bytes, 1));
        assertThrows(IllegalArgumentException.class, () -> XdspCqiThresholds.read(bytes, bytes.length));
        assertTrue(XdspCqiThresholds.find(new byte[223]).isEmpty());
    }

    @Test
    void packsAllOffsetsAndPreservesOnlyLastUpperBits() {
        var ratios = XdspCqiThresholds.read(grid(), 0);
        for (int offset = -30; offset <= 30; offset++) {
            int[] words = XdspCqiThresholds.pack(ratios, offset, 0xabcfedcb);
            assertEquals(44, words.length);
            assertEquals(0, words[0]);
            assertEquals(0xabc00000, words[43]);
            int start = (30 - (offset / 2) * 2) / 2;
            for (int i = 1; i < 43; i++) {
                assertEquals(ratios.get(Math.min(start + i - 1, 55)).packed(), words[i]);
            }
        }
        assertThrows(IllegalArgumentException.class, () -> XdspCqiThresholds.pack(ratios, -31, 0));
        assertThrows(IllegalArgumentException.class, () -> XdspCqiThresholds.pack(ratios, 31, 0));
        assertThrows(IllegalArgumentException.class, () -> XdspCqiThresholds.pack(ratios.subList(1, 56), 0, 0));
    }
}
