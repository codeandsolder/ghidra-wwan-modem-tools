package mtk_mddb.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Optional;

import org.junit.jupiter.api.Test;

class Rtw89PhyMetadataTest {
    private static Rtw89Firmware.Element element(int type, byte[] bytes) {
        return new Rtw89Firmware.Element(0, type, bytes.length - 32, "fixture", 0, 0,
            Optional.empty());
    }

    @Test
    void summarizesConditionalProfilesAndPreservesRepeatedRecords() {
        int[] words = {
            0xf0010000, 0, 0xf0010001, 1,
            0x00001000, 1,
            0x80010000, 0, 0x40000000, 0,
            0x00001004, 2, 0x00001004, 3,
            0x90010001, 0, 0x40000000, 0,
            0x00001004, 4,
            0xa0000000, 0, 0xb0000000, 0,
            0x00001008, 5
        };
        var b = ByteBuffer.allocate(32 + words.length * 4).order(ByteOrder.LITTLE_ENDIAN);
        b.position(32);
        for (int word : words) {
            b.putInt(word);
        }
        var result = Rtw89PhyMetadata.summarizeTable(b.array(), element(4, b.array()));
        assertEquals(words.length / 2, result.recordCount());
        assertEquals(2, result.profiles().size());
        var first = result.profiles().getFirst();
        var second = result.profiles().getLast();
        assertEquals(1, first.rfe());
        assertEquals(0, first.revision());
        assertEquals(1, second.revision());
        assertEquals(4, first.selectedRecords());
        assertEquals(3, second.selectedRecords());
        assertEquals(3, first.distinctAddresses());
        assertNotEquals(first.sequenceSha256(), second.sequenceSha256());
    }

    @Test
    void validatesUnconditionalTableAndMalformedLength() {
        byte[] bytes = new byte[40];
        var summary = Rtw89PhyMetadata.summarizeTable(bytes, element(8, bytes));
        assertEquals(-1, summary.profiles().getFirst().offset());
        assertEquals(1, summary.profiles().getFirst().selectedRecords());
        assertThrows(IllegalArgumentException.class,
            () -> Rtw89PhyMetadata.summarizeTable(new byte[39], element(8, new byte[39])));
    }

    @Test
    void decodesSparseCalibrationDictionaryAndBounds() {
        byte[] bytes = new byte[44];
        var b = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        b.put(24, (byte) 3).put(28, (byte) 14);
        b.putShort(32, (short) 6).putShort(36, (short) 9);
        b.put(38, (byte) 'A').put(41, (byte) 'B');
        var result = Rtw89PhyMetadata.calibrationDictionary(bytes, element(19, bytes));
        assertEquals(14, result.function());
        assertEquals(3, result.slots());
        assertEquals(2, result.messages().size());
        assertEquals(2, result.messages().getLast().index());
        assertEquals("B", result.messages().getLast().format());
        b.putShort(36, (short) 2);
        assertThrows(IllegalArgumentException.class,
            () -> Rtw89PhyMetadata.calibrationDictionary(bytes, element(19, bytes)));
        b.putShort(36, (short) 11).put(43, (byte) 'Z');
        assertThrows(IllegalArgumentException.class,
            () -> Rtw89PhyMetadata.calibrationDictionary(bytes, element(19, bytes)));
    }
}
