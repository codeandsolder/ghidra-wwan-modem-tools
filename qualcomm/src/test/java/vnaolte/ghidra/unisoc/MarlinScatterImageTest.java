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
}
