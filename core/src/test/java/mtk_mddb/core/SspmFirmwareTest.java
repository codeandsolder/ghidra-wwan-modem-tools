package mtk_mddb.core;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;
import org.junit.jupiter.api.Test;

class SspmFirmwareTest {
    @Test
    void parsesRawSectionsAndBranchVectors() {
        checkImage(SspmFixture.image(false), 0, 0);
    }

    @Test
    void parsesWrappedSectionsAndBranchVectors() {
        checkImage(SspmFixture.image(true), 512, 3);
    }

    private static void checkImage(byte[] data, int start, int trailer) {
        var image = SspmFirmware.parse(data);
        SspmFirmware.validateMt6761(data, image);
        assertEquals(4, image.sections().size());
        assertEquals(0x90, image.section(SspmFirmware.PM).length());
        assertArrayEquals(new byte[] {1, 2, 3, 4, 5, 6, 7},
            SspmFirmware.extract(data, image.section(SspmFirmware.DM)));
        assertEquals(start + 24, image.section(SspmFirmware.DM).offset());
        assertEquals(data.length - trailer, image.payloadEnd());
        var vectors = SspmFirmware.vectors(
            SspmFirmware.extract(data, image.section(SspmFirmware.PM)));
        assertEquals(32, vectors.size());
        assertEquals(new SspmFirmware.Vector(0, 0x80), vectors.getFirst());
        assertEquals(new SspmFirmware.Vector(0x7c, 0x80), vectors.getLast());
        assertTrue(vectors.stream().allMatch(v -> v.target() == 0x80));
    }

    @Test
    void rejectsMalformedDirectoryAndWrongWrapper() {
        byte[] data = SspmFixture.image(false);
        var image = SspmFirmware.parse(data);
        for (int length : new int[]{0, 23, image.trailerOffset() + 2}) {
            assertThrows(IllegalArgumentException.class,
                () -> SspmFirmware.parse(Arrays.copyOf(data, length)));
        }
        byte[] invalidAlign = data.clone();
        ByteBuffer.wrap(invalidAlign).order(ByteOrder.LITTLE_ENDIAN).putInt(12, 3);
        assertThrows(IllegalArgumentException.class, () -> SspmFirmware.parse(invalidAlign));
        byte[] overflow = data.clone();
        ByteBuffer.wrap(overflow).order(ByteOrder.LITTLE_ENDIAN).putInt(8, -1);
        assertThrows(IllegalArgumentException.class, () -> SspmFirmware.parse(overflow));
        byte[] duplicate = data.clone();
        ByteBuffer.wrap(duplicate).order(ByteOrder.LITTLE_ENDIAN).putInt(32 + 16, 0);
        assertThrows(IllegalArgumentException.class, () -> SspmFirmware.parse(duplicate));
        byte[] badName = SspmFixture.image(true);
        badName[8] ^= 1;
        assertThrows(IllegalArgumentException.class, () -> SspmFirmware.parse(badName));
        byte[] badExtent = SspmFixture.image(true);
        ByteBuffer.wrap(badExtent).order(ByteOrder.LITTLE_ENDIAN).putInt(4, -1);
        assertThrows(IllegalArgumentException.class, () -> SspmFirmware.parse(badExtent));
        assertThrows(IllegalArgumentException.class,
            () -> SspmFirmware.extract(data, new SspmFirmware.Section(0, data.length, 1)));
    }

    @Test
    void distinguishesBranchVectorsFromModemIndexVectorsAndRejectsBadTargets() {
        byte[] data = SspmFixture.image(false);
        var image = SspmFirmware.parse(data);
        int offset = image.section(SspmFirmware.PM).offset();
        for (int word : new int[]{0x00000040, 0x1e000000, 0x1e100000, 0x1e000080}) {
            byte[] bad = data.clone();
            ByteBuffer.wrap(bad).order(ByteOrder.BIG_ENDIAN).putInt(offset, word);
            assertThrows(IllegalArgumentException.class,
                () -> SspmFirmware.validateMt6761(bad, SspmFirmware.parse(bad)));
        }
    }
}
