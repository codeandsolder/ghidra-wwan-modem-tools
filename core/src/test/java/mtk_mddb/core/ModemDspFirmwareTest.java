package mtk_mddb.core;

import static mtk_mddb.core.ModemDspFixture.USIP_NAME;
import static mtk_mddb.core.ModemDspFixture.USIP;
import static mtk_mddb.core.ModemDspFixture.MASK;
import static mtk_mddb.core.ModemDspFixture.code;
import static mtk_mddb.core.ModemDspFixture.encodeCode;
import static mtk_mddb.core.ModemDspFixture.scqCode;
import static mtk_mddb.core.ModemDspFixture.image;
import static mtk_mddb.core.ModemDspFixture.le;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;

import org.junit.jupiter.api.Test;

class ModemDspFirmwareTest {
    @Test
    void parsesStridesAndDecodesSharedMask() {
        byte[] data = image();
        var layout = ModemDspFirmware.parse(data);
        assertEquals(28, layout.sections().size());
        assertEquals(HexFormat.of().formatHex(MASK), layout.vectorXorMask());
        assertEquals("a9b77eb5f018ab2d5673c9065c4acbc8", layout.codeXorMask());
        assertEquals(List.of(new ModemDspFirmware.Vector(0, 0x40, 0x80),
            new ModemDspFirmware.Vector(4, 0x48, 0x90)),
            ModemDspFirmware.md32Vectors(ModemDspFirmware.extract(data, layout, "RAKE", 0, true)));
        byte[] expected = new byte[0x28];
        for (int i = 0; i < expected.length; i++) {
            expected[i] = (byte) (i + 1);
        }
        assertArrayEquals(expected, ModemDspFirmware.extract(data, layout, USIP_NAME, 2, true));
        assertArrayEquals(expected, ModemDspFirmware.extract(data, layout, USIP_NAME, 6, true));
        assertArrayEquals(code(), ModemDspFirmware.extract(data, layout, "RAKE", 0, true));
        assertArrayEquals(encodeCode(scqCode(), true), ModemDspFirmware.extract(data, layout, "SCQ16", 0, false));
        assertArrayEquals(scqCode(), ModemDspFirmware.extract(data, layout, "SCQ16", 0, true));
        assertArrayEquals(code(), ModemDspFirmware.extract(data, layout, "RAKE", 2, true));
        assertEquals(3, layout.sections().get(2).chunks().size());
        assertEquals(4, layout.sections().get(6).chunks().size());
    }

    @Test
    void rejectsMalformedStridesChecksumsAndOverlaps() {
        byte[] corrupted = image();
        corrupted[0x1820] ^= 1;
        assertThrows(IllegalArgumentException.class, () -> ModemDspFirmware.parse(corrupted));
        byte[] invalidStride = image();
        le(invalidStride).putInt(USIP + 0x90, 0x8);
        assertThrows(IllegalArgumentException.class, () -> ModemDspFirmware.parse(invalidStride));
        byte[] overlap = image();
        le(overlap).putInt(USIP + 0x40, 0x800);
        assertThrows(IllegalArgumentException.class, () -> ModemDspFirmware.parse(overlap));
        byte[] truncated = Arrays.copyOf(image(), 0x2200);
        assertThrows(IllegalArgumentException.class, () -> ModemDspFirmware.parse(truncated));
    }

    @Test
    void resolvesOnlyRecognizedVectorEncoding() {
        byte[] data = image();
        var layout = ModemDspFirmware.parse(data);
        var vectors = ModemDspFirmware.usipVectors(
            ModemDspFirmware.extract(data, layout, USIP_NAME, 0, false));
        assertEquals(List.of(new ModemDspFirmware.Vector(0, 0x400ee020L, 0x20),
            new ModemDspFirmware.Vector(4, 0x400ee01cL, 0x20),
            new ModemDspFirmware.Vector(8, 0x400ee000L, 8)), vectors);
        assertTrue(ModemDspFirmware.usipVectors(new byte[0x400]).isEmpty());
    }
}
