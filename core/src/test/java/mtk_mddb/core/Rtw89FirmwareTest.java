package mtk_mddb.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;

import org.junit.jupiter.api.Test;

class Rtw89FirmwareTest {
    private static ByteBuffer littleEndian(byte[] bytes) {
        return ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
    }

    private static byte[] standalone(int headerVersion, boolean dynamic) {
        int fixed = headerVersion == 0 ? 32 : 48;
        int header = fixed + 16 + (dynamic ? 8 : 0);
        byte[] bytes = new byte[header + 4];
        var b = littleEndian(bytes);
        b.put(4, (byte) 1).put(15, (byte) headerVersion).put(25, (byte) 1);
        b.putInt(fixed, 0x20100000).putInt(fixed + 4, 0x02000004);
        if (dynamic) {
            b.put(30, (byte) 1).put(14, (byte) header).putShort(22, (short) header);
            b.putInt(fixed + 16, 8);
        }
        return bytes;
    }

    @Test
    void standaloneHeadersAndDynamicExtent() {
        for (int version = 0; version <= 1; version++) {
            for (boolean dynamic : new boolean[] {false, true}) {
                byte[] bytes = standalone(version, dynamic);
                var suit = Rtw89Firmware.parse(bytes).suits().getFirst();
                assertEquals(version, suit.headerVersion());
                assertEquals(-1, suit.type());
                assertEquals(bytes.length - 4, suit.headerSize());
                assertEquals(0x20100000L, suit.sections().getFirst().address());
                assertTrue(suit.sections().getFirst().executableCandidate());
                assertThrows(IllegalArgumentException.class,
                    () -> Rtw89Firmware.parse(Arrays.copyOf(bytes, bytes.length - 1)));
            }
        }
    }

    @Test
    void multiImageLogSentinelAndAlignedElement() {
        byte[] fw = standalone(0, false);
        byte[] bytes = new byte[176];
        var b = littleEndian(bytes);
        b.put(0, (byte) 255).put(1, (byte) 2);
        b.put(17, (byte) 1).putInt(20, 48).putInt(24, fw.length);
        b.put(33, (byte) 255).putInt(36, 100).putInt(40, 20);
        b.position(48).put(fw);
        b.putInt(104, 2).putInt(108, 42).putInt(112, 0xa5a5a5a5);
        b.put(116, (byte) 'O').put(117, (byte) 'K');
        b.putInt(128, 28).putInt(132, 16);
        var image = Rtw89Firmware.parse(bytes);
        assertEquals(2, image.suits().size());
        var message = image.suits().getLast().messages().getFirst();
        assertEquals(42, message.id());
        assertEquals("OK", message.format());
        assertEquals(1, image.suits().getLast().messages().size());
        assertEquals(28, image.elements().getFirst().id());
        assertEquals("DIAG_MAC", image.elements().getFirst().name());
        assertEquals(0, image.elements().getFirst().aid());
        b.putInt(36, 99);
        assertThrows(IllegalArgumentException.class, () -> Rtw89Firmware.parse(bytes));
    }

    @Test
    void boardEntriesAndEmbeddedBbmcuKeepAbsoluteOffsets() {
        byte[] fw = standalone(1, false);
        byte[] bytes = new byte[48 + 32 + fw.length];
        var b = littleEndian(bytes);
        b.put(0, (byte) 254).putShort(14, (short) 2);
        b.putInt(24, -1).putInt(28, -1);
        b.putInt(40, 48).putInt(44, 32 + fw.length);
        b.putInt(52, fw.length).putShort(60, (short) 0x7102).put(72, (byte) 3);
        b.position(80).put(fw);
        var board = Rtw89Firmware.parseBoards(bytes).getFirst();
        assertEquals(1, board.index());
        var element = board.elements().getFirst();
        assertEquals("BBMCU0", element.name());
        assertEquals(0x7102, element.aid());
        assertEquals(80, element.payloadOffset());
        var suit = element.embeddedSuit().orElseThrow();
        assertEquals(64, suit.type());
        assertEquals(3, suit.cut());
        assertEquals(80, suit.offset());
        assertEquals(bytes.length - 4, suit.sections().getFirst().offset());
        assertThrows(IllegalArgumentException.class,
            () -> Rtw89Firmware.parseBoards(Arrays.copyOf(bytes, bytes.length - 1)));
    }

    @Test
    void checksumAndSignatureTrailerAreNotExecutablePayload() {
        byte[] bytes = new byte[48 + 64 + 8 + 512];
        var b = littleEndian(bytes);
        b.put(25, (byte) 1).putInt(32, 0x20237c00);
        b.putInt(36, 0x19000040).putInt(40, 1);
        var section = Rtw89Firmware.parse(bytes).suits().getFirst().sections().getFirst();
        assertEquals(64, section.size());
        assertEquals(520, section.trailerSize());
        assertThrows(IllegalArgumentException.class,
            () -> Rtw89Firmware.parse(Arrays.copyOf(bytes, bytes.length - 1)));
    }
}
