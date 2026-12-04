package mtk_mddb.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;

import org.junit.jupiter.api.Test;

class Rtw89BbmcuImageTest {
    private static byte[] image() {
        var b = ByteBuffer.allocate(0x400).order(ByteOrder.LITTLE_ENDIAN);
        b.putInt(0, 0x52667742);
        b.putInt(4, 0x10010200);
        b.putInt(8, 0x10010200);
        b.putInt(16, 0x10010300);
        b.putInt(20, 0x10024000);
        b.putInt(24, 0x10024080);
        b.putInt(32, 0x10010200);
        return b.array();
    }

    @Test
    void separatesPackedTextAndRuntimeData() {
        var layout = Rtw89BbmcuImage.parse(image());
        assertEquals(0x10010200L, layout.entry());
        assertEquals(0x200, layout.textOffset());
        assertEquals(0x100, layout.textSize());
        assertEquals(0x10024000L, layout.dataAddress());
        assertEquals(0x300, layout.dataOffset());
        assertEquals(0x80, layout.dataSize());
    }

    @Test
    void rejectsMalformedExtentsAndEntries() {
        assertThrows(IllegalArgumentException.class,
            () -> Rtw89BbmcuImage.parse(Arrays.copyOf(image(), 0x37f)));
        var b = ByteBuffer.wrap(image()).order(ByteOrder.LITTLE_ENDIAN);
        b.putInt(32, 0x10010204);
        assertThrows(IllegalArgumentException.class, () -> Rtw89BbmcuImage.parse(b.array()));
        b.putInt(32, 0x10010200);
        b.putInt(20, 0x10010280);
        assertThrows(IllegalArgumentException.class, () -> Rtw89BbmcuImage.parse(b.array()));
    }
}
