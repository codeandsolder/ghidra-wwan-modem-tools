package iwlwifi;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class IntelWifiFirmwareTest {
    private static byte[] words(int... values) {
        ByteBuffer buffer = ByteBuffer.allocate(values.length * 4).order(ByteOrder.LITTLE_ENDIAN);
        for (int value : values) {
            buffer.putInt(value);
        }
        return buffer.array();
    }

    private static ByteArrayOutputStream header() {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.writeBytes(words(0, 0x0a4c5749));
        out.writeBytes(new byte[80]);
        return out;
    }

    private static void tlv(ByteArrayOutputStream out, int type, byte[] data) {
        out.writeBytes(words(type, data.length));
        out.writeBytes(data);
        out.writeBytes(new byte[(4 - data.length % 4) % 4]);
    }

    @Test
    void preservesUnknownAndSeparatesImagesAndPaging() {
        var out = header();
        tlv(out, 27, words(2));
        tlv(out, 0x1234, new byte[] {1, 2, 3});
        tlv(out, 19, words(0, 42));
        tlv(out, 19, words(0xffffcccc, 0));
        tlv(out, 20, words(0, 43));
        tlv(out, 24, words(0xc0080000, 44));
        tlv(out, 19, words(0xaaaabbbb, 0));
        tlv(out, 19, words(0, 45));
        var image = IntelWifiFirmware.parse(out.toByteArray());
        assertEquals(2, image.loadCpuCount());
        assertEquals(8, image.tlvs().size());
        assertEquals(3, image.tlvs().get(1).size());
        assertEquals(IntelWifiFirmware.RegionKind.CPU1, image.sections().get(2).region());
        assertEquals(IntelWifiFirmware.RegionKind.CPU2, image.sections().get(3).region());
        assertEquals(0xc0080000L, image.sections().get(3).address());
        assertEquals(IntelWifiFirmware.RegionKind.PAGING, image.sections().get(5).region());
    }

    @Test
    void distinguishesLoadingCpuCountFromNamedDebugRegisters() {
        var out = header();
        tlv(out, 27, words(2));
        ByteBuffer pcs = ByteBuffer.allocate(36 * 3).order(ByteOrder.LITTLE_ENDIAN);
        String[] names = {"UMAC CURRENT PC", "LMAC1 CURRENT PC", "LMAC2 CURRENT PC"};
        for (int i = 0; i < names.length; i++) {
            pcs.position(i * 36);
            pcs.put(names[i].getBytes(StandardCharsets.US_ASCII));
            pcs.putInt(i * 36 + 32, 0x00d05c18 + 4 * i);
        }
        tlv(out, 68, pcs.array());
        var image = IntelWifiFirmware.parse(out.toByteArray());
        assertEquals(2, image.loadCpuCount());
        assertEquals(3, image.pcRegisters().size());
        assertEquals("LMAC2 CURRENT PC", image.pcRegisters().get(2).name());
        assertEquals(0x00d05c20L, image.pcRegisters().get(2).registerAddress());
    }

    @Test
    void rejectsTruncatedAndWrappedRanges() {
        var out = header();
        tlv(out, 19, words(0xfffffffE, 1));
        assertThrows(IllegalArgumentException.class, () -> IntelWifiFirmware.parse(out.toByteArray()));
        var padded = header();
        tlv(padded, 100, new byte[] {1});
        byte[] bytes = padded.toByteArray();
        assertThrows(IllegalArgumentException.class,
            () -> IntelWifiFirmware.parse(Arrays.copyOf(bytes, bytes.length - 1)));
        assertThrows(IllegalArgumentException.class, () -> IntelWifiFirmware.parse(new byte[88]));
    }
}
