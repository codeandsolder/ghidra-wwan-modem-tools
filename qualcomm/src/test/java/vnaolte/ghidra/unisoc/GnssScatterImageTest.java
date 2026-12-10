package vnaolte.ghidra.unisoc;

import static org.junit.jupiter.api.Assertions.*;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.HexFormat;
import org.junit.jupiter.api.Test;

class GnssScatterImageTest {
    private static void hex(byte[] image, int offset, String value) {
        byte[] bytes = HexFormat.of().parseHex(value);
        System.arraycopy(bytes, 0, image, offset, bytes.length);
    }

    private static byte[] image(boolean wide) {
        byte[] bytes = new byte[0x340];
        var data = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        data.putInt(0, 0x18000800).putInt(4, 0x125);
        hex(bytes, 0x120, "dff80cd000f02cf800480047");
        hex(bytes, 0x180, "064c074d06e0e06840f0010394e8070098471034ac42f6d3");
        data.putInt(0x19c, 0x200).putInt(0x1a0, 0x230);
        hex(bytes, 0x1a4, wide ? "70b58d1810f8014b14f0030201d110f8" : "70b58c1810f8015b15f0070301d110f8");
        hex(bytes, 0x1c0, "002001e001c1121f002afbd17047");
        data.position(0x200);
        for (int value : new int[]{0x230, 0x300, 8, 0x1a4, 0x238, 0x308, 32, 0x1c0,
                0x238, 0x18000000, 0x800, 0x1c0}) {
            data.putInt(value);
        }
        hex(bytes, 0x230, wide ? "524101" : "3341421905");
        bytes[0x310] = 77; // Original file data is not runtime BSS.
        return bytes;
    }

    @Test void restoresShortDistanceFirmware() throws IOException {
        verifyRestored(image(false), ArmScatterImage.Codec.SHORT_DISTANCE_ZERO_FILL,
            new byte[]{65,66,0,0,0,65,66,0});
    }

    @Test void restoresWideDistanceFirmware() throws IOException {
        verifyRestored(image(true), ArmScatterImage.Codec.WIDE_DISTANCE,
            new byte[]{65,65,65,65,65,65,65,65});
    }

    private static void verifyRestored(byte[] raw, ArmScatterImage.Codec codec, byte[] expected) throws IOException {
        var layout = GnssScatterImage.restore(raw);
        assertEquals(0x180, layout.dispatcher());
        assertEquals(codec, layout.codec());
        assertEquals(3, layout.regions().size());
        assertEquals(0x300, layout.regions().getFirst().destination());
        assertArrayEquals(expected, layout.regions().getFirst().bytes());
        assertEquals(0x308, layout.regions().get(1).destination());
        assertArrayEquals(new byte[32], layout.regions().get(1).bytes());
        assertEquals(0x18000000, layout.regions().getLast().destination());
        assertArrayEquals(new byte[0x800], layout.regions().getLast().bytes());
        assertEquals(77, raw[0x310]);
    }

    @Test void rejectsInvalidHandlersAndRanges() {
        byte[] raw = image(false);
        var data = ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN);
        data.putInt(0x20c, 0x1a5);
        assertThrows(IOException.class, () -> GnssScatterImage.restore(raw));
        data.putInt(0x20c, 0x1a4).putInt(0x214, 0x304);
        assertThrows(IOException.class, () -> GnssScatterImage.restore(raw));
        data.putInt(0x214, 0x308).putInt(0x210, 0x232);
        assertThrows(IOException.class, () -> GnssScatterImage.restore(raw));
        data.putInt(0x210, 0x238).putInt(0x218, -1);
        assertThrows(IOException.class, () -> GnssScatterImage.restore(raw));
    }

    @Test void rejectsUnrecognizedOrTruncatedStartup() {
        byte[] raw = image(false);
        raw[0x125] = 0;
        assertThrows(IOException.class, () -> GnssScatterImage.restore(raw));
        assertThrows(IOException.class, () -> GnssScatterImage.restore(new byte[0x130]));
    }
}
