package mtk_mddb.core;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;

import org.junit.jupiter.api.Test;

class ModemDspFirmwareTest {
    private static final String USIP_NAME = "USIP";
    private static final int DSP = 8;
    private static final int USIP = DSP + 0x48;
    private static final int RAKE = USIP + 0x240;
    private static final int SCQ = RAKE + 0x1d0;
    private static final byte[] MASK = HexFormat.of().parseHex("b7b77eb5ee18ab2d4873c906424acbc8");

    private static ByteBuffer le(byte[] data) {
        return ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
    }

    private static void tag(byte[] data, int offset, String value) {
        byte[] raw = value.getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(raw, 0, data, offset, raw.length);
    }

    private static int xor32(byte[] data) {
        ByteBuffer view = le(data);
        int checksum = 0;
        while (view.hasRemaining()) {
            checksum ^= view.getInt();
        }
        return checksum;
    }

    private static void descriptor(byte[] image, int at, int offset, byte[] payload,
            int chunk, int stride, int dest) {
        le(image).putInt(at, offset).putInt(at + 4, payload.length)
            .putInt(at + 8, xor32(payload)).putInt(at + 12, dest);
        for (int i = 0; i < payload.length; i += chunk) {
            System.arraycopy(payload, i, image, offset + i / chunk * stride,
                Math.min(chunk, payload.length - i));
        }
    }

    private static byte[] code() {
        byte[] data = new byte[0x100];
        ByteBuffer.wrap(data).order(ByteOrder.BIG_ENDIAN).putInt(0, 0x40).putInt(4, 0x48);
        data[0x80] = 0x12;
        data[0x81] = 0x34;
        return data;
    }

    private static byte[] encodedCode() {
        byte[] data = code();
        for (int i = 0; i < data.length; i++) {
            data[i] ^= MASK[i % MASK.length];
        }
        return data;
    }

    private static byte[] image() {
        byte[] data = new byte[0x2400];
        tag(data, 0, "MMM");
        data[3] = 1;
        data[4] = 8;
        tag(data, DSP, "DSP!");
        ByteBuffer b = le(data);
        b.putInt(DSP + 12, data.length);
        for (int i = 0; i < 3; i++) {
            int at = DSP + 0x18 + i * 16;
            int base = new int[] {USIP, RAKE, SCQ}[i];
            b.putInt(at, i).putInt(at + 4, base - DSP);
        }
        tag(data, USIP, USIP_NAME);
        tag(data, RAKE, "RAKE");
        tag(data, SCQ, "SCQ16");
        b.putInt(USIP + 0x90, 0x20).putInt(USIP + 0x94, 0x10).putInt(USIP + 0x98, 0x10);
        b.putInt(USIP + 0xa0, 0x40).putInt(USIP + 0xa4, 0x0c).putInt(USIP + 0xa8, 0x34);
        byte[] resident = new byte[0x800];
        ByteBuffer.wrap(resident).order(ByteOrder.BIG_ENDIAN).putInt(0, 0x400ee020)
            .putInt(4, 0x400ee01c).putInt(8, 0x400ee000).putInt(12, 0x400fd7e8);
        descriptor(data, USIP + 0x30, 0x800, resident, resident.length, resident.length, 0);
        descriptor(data, USIP + 0x40, 0x1000, resident, resident.length, resident.length, 0);
        byte[] overlay = new byte[0x28];
        for (int i = 0; i < overlay.length; i++) {
            overlay[i] = (byte) (i + 1);
        }
        descriptor(data, USIP + 0xb0, 0x1800, overlay, 0x10, 0x20, 0xadc4);
        descriptor(data, USIP + 0xf0, 0x1900, overlay, 0x0c, 0x40, 0x7440);
        descriptor(data, RAKE + 0x20, 0x2000, encodedCode(), 0x100, 0x100, 0);
        descriptor(data, SCQ + 0x20, 0x2100, encodedCode(), 0x100, 0x100, 0);
        return data;
    }

    @Test
    void parsesStridesAndDecodesSharedMask() {
        byte[] data = image();
        var layout = ModemDspFirmware.parse(data);
        assertEquals(28, layout.sections().size());
        assertEquals(HexFormat.of().formatHex(MASK), layout.codeXorMask());
        byte[] expected = new byte[0x28];
        for (int i = 0; i < expected.length; i++) {
            expected[i] = (byte) (i + 1);
        }
        assertArrayEquals(expected, ModemDspFirmware.extract(data, layout, USIP_NAME, 2, true));
        assertArrayEquals(expected, ModemDspFirmware.extract(data, layout, USIP_NAME, 6, true));
        assertArrayEquals(code(), ModemDspFirmware.extract(data, layout, "RAKE", 0, true));
        assertArrayEquals(encodedCode(), ModemDspFirmware.extract(data, layout, "SCQ16", 0, false));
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
