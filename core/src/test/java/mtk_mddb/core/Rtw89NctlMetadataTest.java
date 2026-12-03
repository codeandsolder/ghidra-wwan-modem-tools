package mtk_mddb.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Optional;

import org.junit.jupiter.api.Test;

class Rtw89NctlMetadataTest {
    private static Rtw89Firmware.Element element(byte[] bytes) {
        return new Rtw89Firmware.Element(0, 8, bytes.length - 32, "fixture", 0, 0,
            Optional.empty());
    }

    private static byte[] image(int control, int window) {
        int[] words = {
            window - 4, 0x1234,
            control + 0x88, 0x110, control, control == 0x8000 ? 8 : 0,
            control + 0x80, 5,
            window, 0x80000008, window + 4, 0x30000001, window + 8, 0x30003000,
            control + 0x80, 4, control + 0x80, 0, control + 0x88, 0
        };
        var b = ByteBuffer.allocate(32 + words.length * 4).order(ByteOrder.LITTLE_ENDIAN);
        b.position(32);
        for (int word : words) {
            b.putInt(word);
        }
        return b.array();
    }

    @Test
    void recognizesBothControlLayoutsAndOddHalfwordFill() {
        for (int control : new int[] {0x8000, 0x38000}) {
            int window = control + 0x600;
            byte[] bytes = image(control, window);
            var programs = Rtw89NctlMetadata.inspect(bytes, element(bytes));
            assertEquals(1, programs.size());
            var program = programs.getFirst();
            assertEquals(64, program.offset());
            assertEquals(window, program.address());
            assertEquals(3, program.words());
            assertEquals(6, program.halfwords());
            assertEquals(3, program.trailingFillHalfwords());
            assertEquals(3, program.nonFillHalfwords());
        }
    }

    @Test
    void rejectsUnclosedAndNonContiguousTransfersWithoutGuessing() {
        byte[] bytes = image(0x8000, 0x8500);
        var b = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        b.putInt(bytes.length - 4, 1);
        assertTrue(Rtw89NctlMetadata.inspect(bytes, element(bytes)).isEmpty());
        b.putInt(bytes.length - 4, 0).putInt(72, 0x8508);
        assertTrue(Rtw89NctlMetadata.inspect(bytes, element(bytes)).isEmpty());
        byte[] truncated = new byte[39];
        assertThrows(IllegalArgumentException.class,
            () -> Rtw89NctlMetadata.inspect(truncated, element(truncated)));
    }
}
