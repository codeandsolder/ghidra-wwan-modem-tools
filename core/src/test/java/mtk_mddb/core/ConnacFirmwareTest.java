package mtk_mddb.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;

import org.junit.jupiter.api.Test;

class ConnacFirmwareTest {
    @Test
    void ramTracksEncryptedEntryNonDownloadAndMetadataSeparately() {
        byte[] bytes = new byte[8 + 4 + 80 + 36];
        ByteBuffer b = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        b.putInt(12 + 16, 0x900000).putInt(12 + 20, 4).put(12 + 24, (byte) 0x21);
        b.putInt(52 + 20, 4).put(52 + 24, (byte) 0x40).put(52 + 25, (byte) 2);
        bytes[94] = 2;
        var image = ConnacFirmware.parse(bytes, ConnacFirmware.Format.RAM);
        assertEquals(12, image.tableOffset());
        assertEquals(8, image.metadataOffset());
        assertEquals(4, image.metadataSize());
        var code = image.regions().getFirst();
        assertEquals(ConnacFirmware.Protection.ENCRYPTED, code.protection());
        assertTrue(code.entryPoint());
        var data = image.regions().getLast();
        assertEquals(4, data.fileOffset());
        assertFalse(data.downloadable());
        assertEquals(ConnacFirmware.Protection.PLAIN, data.protection());
        b.putInt(52 + 20, -1);
        assertThrows(IllegalArgumentException.class, () -> ConnacFirmware.parse(bytes, image.format()));
    }

    @Test
    void wifiPatchUsesBigEndian() {
        var image = checkPatch(ConnacFirmware.Format.WIFI_PATCH, ByteOrder.BIG_ENDIAN);
        assertNull(image.regions().getFirst().bluetooth());
    }

    @Test
    void bluetoothPatchUsesLittleEndianAndPreservesMode() {
        var image = checkPatch(ConnacFirmware.Format.BT_PATCH, ByteOrder.LITTLE_ENDIAN);
        assertTrue(image.regions().getFirst().bluetooth().selectedForMt6639Bluetooth());
    }

    private static ConnacFirmware.Image checkPatch(ConnacFirmware.Format format, ByteOrder order) {
        byte[] bytes = new byte[232];
        ByteBuffer b = ByteBuffer.wrap(bytes).order(order);
        b.putInt(44, 2);
        b.putInt(96, 0x30002).putInt(100, 224).putInt(104, 4).putInt(108, 0xe0002800)
            .putInt(112, 4).putInt(116, 0x01000000);
        b.putInt(128, 0x101);
        b.putInt(160, 1).putInt(164, 228).putInt(168, 4);
        var image = ConnacFirmware.parse(bytes, format);
        var code = image.regions().getFirst();
        assertEquals(0xe0002800L, code.address());
        assertEquals(ConnacFirmware.Protection.AES, code.protection());
        assertFalse(image.regions().getLast().downloadable());
        b.putInt(116, -1);
        assertEquals(ConnacFirmware.Protection.UNKNOWN,
            ConnacFirmware.parse(bytes, format).regions().getFirst().protection());
        b.putInt(100, 223);
        assertThrows(IllegalArgumentException.class, () -> ConnacFirmware.parse(bytes, format));
        b.putInt(100, 224).putInt(104, -1);
        assertThrows(IllegalArgumentException.class, () -> ConnacFirmware.parse(bytes, format));
        return image;
    }
}
