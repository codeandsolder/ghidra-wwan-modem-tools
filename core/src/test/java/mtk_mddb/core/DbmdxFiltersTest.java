package mtk_mddb.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

class DbmdxFiltersTest {
    private static final List<Integer> FACTOR_SIX = List.of(
        336, 1680, 5041, 11763, 23526, 42346, 68897,
        102505, 141154, 181484, 218789, 247019, 262143);

    @Test
    void reproducesKnownFilterCoefficientsAndGainLimit() {
        var half = DbmdxFilters.generateSinc5Half(6);
        assertEquals(FACTOR_SIX, half);
        assertEquals(0x00d81f8a, DbmdxFilters.normalization(half));
        var limited = DbmdxFilters.generateSinc5Half(24);
        assertEquals(58, limited.size());
        assertEquals(209414, limited.getLast());
        assertEquals(101799, limited.get(38));
        assertEquals(0x00800006, DbmdxFilters.normalization(limited));
        assertThrows(IllegalArgumentException.class, () -> DbmdxFilters.generateSinc5Half(3));
        assertThrows(IllegalArgumentException.class, () -> DbmdxFilters.normalization(List.of(0x40000)));
    }

    private static void wide(List<Integer> target, int value) {
        target.add(value & 0xffff);
        target.add(value >>> 16);
    }

    private static void filter(List<Integer> data, int firstWord) {
        for (int value : FACTOR_SIX) {
            wide(data, value);
        }
        // Four independent unity-gain filters, including both signed formats.
        for (int section = 0; section < 4; section++) {
            wide(data, 0x10000);
            wide(data, section == 0 ? 0x3c000 : 0xffffc000);
            wide(data, 0x4000);
            wide(data, 0);
            wide(data, 0);
        }
        data.addAll(List.of(0x0300, 0x1461, 0x1f8a, 0x00d8, 26, 4));
        wide(data, firstWord);
        wide(data, firstWord + 26);
    }

    @Test
    void locatesRelocatedTablesAndCoefficientUploads() {
        var out = new ByteArrayOutputStream();
        int base = 0x500100;
        List<Integer> data = new ArrayList<>();
        filter(data, base);
        filter(data, base + 76);
        wide(data, base + 142);
        wide(data, base + 66);
        DbmdxFixture.record(out, 2, base, data.stream().mapToInt(Integer::intValue).toArray());
        DbmdxFixture.record(out, 1, 0x100,
            0xfc48, 0x0181, 0x0280, 0x24, 0xfc48, 0x0180, 0x0050, 0x011a,
            0x5c09, 1, 0x1d08, 0x1909, 0x1d08, 0x1909);
        out.writeBytes(new byte[4]);
        byte[] source = DbmdxFirmware.repairChecksum(out.toByteArray());
        var report = DbmdxFilters.inspect(source, DbmdxFirmware.parse(source));
        assertEquals(2, report.configurations().size());
        var first = report.configurations().getFirst();
        assertEquals(base + 66, first.descriptorWord());
        assertEquals(base, first.firWord());
        assertEquals(6, first.sinc5Factor());
        assertEquals(first.storedNormalization(), first.computedNormalization());
        assertEquals(new DbmdxFilters.Biquad(65536, -16384, 16384, 0, 0),
            first.biquads().getFirst());
        assertEquals(first.biquads().getFirst(), first.biquads().get(1));
        assertEquals(6, first.decimation().firFactor());
        assertEquals(4, first.decimation().iirFactor());
        assertEquals(24, first.decimation().totalFactor());
        assertEquals(12.5, first.decimation().firDelayInputSamples());
        assertTrue(first.decimation().firShapeMatches());
        assertEquals(2 * 1306683 / (double) (1 << 23), first.combinedDcGain(), 1e-12);
        assertEquals(List.of(new DbmdxFilters.Table(base + 152,
            List.of((long) base + 142, (long) base + 66))), report.tables());
        assertEquals(1, report.iirUploads().size());
        assertEquals(base + 26, report.iirUploads().getFirst().coefficientWord());
        assertEquals(first.biquads(), report.iirUploads().getFirst().biquads());
    }

    @Test
    void responseMatchesAnalyticTwoTapAndOnePoleFilters() {
        var half = List.of(1);
        var identity = List.of(new DbmdxFilters.Biquad(65536, 0, 0, 0, 0));
        assertEquals(1, DbmdxFilters.cascadeMagnitude(half, identity, 2, 1, 0), 1e-12);
        assertEquals(Math.sqrt(0.5),
            DbmdxFilters.cascadeMagnitude(half, identity, 2, 1, 0.5), 1e-12);
        // H(z) = 0.5/(1 - 0.5z^-1), unity DC, magnitude 1/3 at Nyquist.
        var pole = List.of(new DbmdxFilters.Biquad(32768, 0, 0, 32768, 0));
        assertEquals(1.0 / 3, pole.getFirst().magnitude(0.5), 1e-12);
        assertEquals(Math.sqrt(0.5) / 3,
            DbmdxFilters.cascadeMagnitude(half, pole, 2, 1, 0.5), 1e-12);
        // With second-stage decimation 2 the biquad sees a quarter cycle
        // and the FIR sees an eighth cycle at the final Nyquist.
        assertEquals(Math.cos(Math.PI / 8) / Math.sqrt(5),
            DbmdxFilters.cascadeMagnitude(half, pole, 2, 2, 0.5), 1e-12);
    }

    @Test
    void ignoresUnmappedOrMalformedFilterPointers() {
        var out = new ByteArrayOutputStream();
        DbmdxFixture.record(out, 2, 0x100, 0x0300, 0x1461, 0x1f8a, 0xd8, 26, 4,
            0x200, 0, 0x300, 0);
        out.writeBytes(new byte[4]);
        byte[] source = DbmdxFirmware.repairChecksum(out.toByteArray());
        var report = DbmdxFilters.inspect(source, DbmdxFirmware.parse(source));
        assertTrue(report.configurations().isEmpty());
        assertTrue(report.tables().isEmpty());
        assertTrue(report.iirUploads().isEmpty());
    }
}
