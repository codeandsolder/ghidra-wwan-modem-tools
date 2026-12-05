package vnaolte.ghidra.unisoc;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import org.junit.jupiter.api.Test;

class MarlinScatterImageTest {
    @Test void literalThenZero() throws IOException {
        var decoded = MarlinScatterImage.decode(new byte[]{0x23, 65, 66}, 4);
        assertArrayEquals(new byte[]{65, 66, 0, 0}, decoded.bytes());
        assertEquals(3, decoded.consumed());
    }
    @Test void overlapAndExtendedLengths() throws IOException {
        var decoded = MarlinScatterImage.decode(new byte[]{8, 2, 4, 65, 1}, 7);
        assertArrayEquals(new byte[]{65, 65, 65, 65, 65, 65, 65}, decoded.bytes());
    }
    @Test void rejectsMalformed() {
        assertThrows(IOException.class, () -> MarlinScatterImage.decode(new byte[]{0x19, 0}, 3));
        assertThrows(IOException.class, () -> MarlinScatterImage.decode(new byte[]{0x23, 65}, 4));
        assertThrows(IOException.class, () -> MarlinScatterImage.decode(new byte[]{0x21}, 1));
        assertThrows(IOException.class, () -> MarlinScatterImage.decode(new byte[]{1, 0}, 1));
    }
    @Test void orderedStagingAndOverwrite() throws IOException {
        byte[] image = new byte[1024];
        ByteBuffer data = ByteBuffer.wrap(image).order(ByteOrder.LITTLE_ENDIAN);
        data.putInt(0x124, 0xe890a00a).putInt(0x158, 0xf04f440a)
            .putInt(0x1b4, 0xbf243a10).putInt(0x1d0, 0x24002300);
        data.putInt(0x150, 0x200 - 0x150).putInt(0x154, 0x230 - 0x150);
        data.position(0x200);
        data.putInt(0x300).putInt(0x310).putInt(4).putInt(0x1b4);
        data.putInt(0x310).putInt(0x300).putInt(4).putInt(0x158);
        data.putInt(0).putInt(0x310).putInt(16).putInt(0x1d0);
        image[0x300] = 0x23;
        image[0x301] = 65;
        image[0x302] = 66;
        var restored = MarlinScatterImage.restore(image);
        assertArrayEquals(new byte[]{65, 66, 0, 0}, restored.get(1).bytes());
        assertArrayEquals(new byte[16], restored.get(2).bytes());
        var finalRegions = MarlinScatterImage.runtimeRegions(image);
        assertEquals(2, finalRegions.size());
        assertEquals(0x300, finalRegions.get(0).address());
        assertArrayEquals(new byte[16], finalRegions.get(1).bytes());
    }
    private static byte[] legacyImage() {
        byte[] image = new byte[1024];
        ByteBuffer data = ByteBuffer.wrap(image).order(ByteOrder.LITTLE_ENDIAN);
        data.putInt(0, 0xe59ff018).putInt(0x68, 0xe28f002c).putInt(0xa4, 0xe28fc001)
            .putInt(0x100, 0xe2522010).putInt(0x128, 0xe3b03000);
        data.putInt(0x9c, 0x200 - 0x9c).putInt(0xa0, 0x240 - 0x9c);
        data.position(0x200);
        data.putInt(0x300).putInt(0x500).putInt(4).putInt(0xa4);
        data.putInt(0x304).putInt(0x504).putInt(4).putInt(0xa4);
        data.putInt(0x308).putInt(0x508).putInt(4).putInt(0x100);
        data.putInt(0).putInt(0x300).putInt(12).putInt(0x128);
        data.putInt(0x300, 0x00424123).putInt(0x304, 0x00444323).putInt(0x308, 0x12345678);
        return image;
    }
    @Test void legacyDirectStreamsAndSourceZeroing() throws IOException {
        byte[] image = legacyImage();
        assertEquals(MarlinScatterImage.Variant.LEGACY_ARM, MarlinScatterImage.variant(image));
        var restored = MarlinScatterImage.restore(image);
        assertArrayEquals(new byte[]{65, 66, 0, 0}, restored.get(0).bytes());
        assertArrayEquals(new byte[]{67, 68, 0, 0}, restored.get(1).bytes());
        assertArrayEquals(new byte[]{0x78, 0x56, 0x34, 0x12}, restored.get(2).bytes());
        assertArrayEquals(new byte[12], restored.get(3).bytes());
    }
    @Test void legacyRejectsTruncationAtNextSourceAndWrongHandler() {
        byte[] image = legacyImage();
        ByteBuffer data = ByteBuffer.wrap(image).order(ByteOrder.LITTLE_ENDIAN);
        data.putInt(0x200 + 8, 8);
        assertThrows(IOException.class, () -> MarlinScatterImage.restore(image));
        data.putInt(0x200 + 12, 0x158);
        assertThrows(IOException.class, () -> MarlinScatterImage.parse(image));
    }
}
