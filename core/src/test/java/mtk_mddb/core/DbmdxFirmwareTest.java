package mtk_mddb.core;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.Test;

class DbmdxFirmwareTest {
    @Test
    void separatesHarvardSpacesAndPreservesLoadOrder() {
        byte[] source = DbmdxFixture.image();
        var image = DbmdxFirmware.parse(source);
        assertEquals(4, image.segments().size());
        assertEquals("85b30305", image.checksumHex());
        assertEquals(0x0501c000, image.segments().getFirst().wordAddress());
        assertArrayEquals(new byte[] {(byte) 0xef, (byte) 0xbe, (byte) 0xff, (byte) 0xff},
            DbmdxFirmware.extract(source, image.segments().get(2)));
        assertEquals(0x100, DbmdxFirmware.resetTarget(source, image));
        assertEquals(List.of(new DbmdxFirmware.Branch(0x101, 0x100),
            new DbmdxFirmware.Branch(0, 0x100)), DbmdxFirmware.branchCandidates(source, image));
    }

    @Test
    void detectsCorruptionAndRepairsChecksumWithoutMutatingInput() {
        byte[] source = DbmdxFixture.image();
        assertArrayEquals(source, DbmdxFirmware.repairChecksum(source));
        byte[] changed = source.clone();
        changed[10]++;
        assertThrows(IllegalArgumentException.class, () -> DbmdxFirmware.parse(changed));
        byte[] repaired = DbmdxFirmware.repairChecksum(changed);
        assertEquals(0x42, Byte.toUnsignedInt(repaired[10]));
        assertEquals(Byte.toUnsignedInt(source[source.length - 4]) + 1,
            Byte.toUnsignedInt(repaired[repaired.length - 4]));
        assertEquals(source[source.length - 4], changed[changed.length - 4]);
        DbmdxFirmware.parse(repaired);
    }

    @Test
    void rejectsTruncationUnknownTypesAndOverflowingRanges() {
        byte[] source = DbmdxFixture.image();
        assertThrows(IllegalArgumentException.class,
            () -> DbmdxFirmware.parse(Arrays.copyOf(source, source.length - 2)));
        byte[] wrongType = source.clone();
        wrongType[1] = 3;
        assertThrows(IllegalArgumentException.class, () -> DbmdxFirmware.parse(wrongType));
        byte[] huge = source.clone();
        ByteBuffer.wrap(huge).order(ByteOrder.LITTLE_ENDIAN).putInt(2, -1);
        assertThrows(IllegalArgumentException.class, () -> DbmdxFirmware.parse(huge));
        byte[] wrapped = source.clone();
        ByteBuffer.wrap(wrapped).order(ByteOrder.LITTLE_ENDIAN).putInt(6, -1);
        assertThrows(IllegalArgumentException.class, () -> DbmdxFirmware.parse(wrapped));
    }

    @Test
    void rejectsUnmappedVectorsAndOverlapsForStaticMapping() {
        byte[] source = DbmdxFixture.image();
        var b = ByteBuffer.wrap(source).order(ByteOrder.LITTLE_ENDIAN);
        b.putShort(source.length - 6, (short) 0x300);
        byte[] badVector = DbmdxFirmware.repairChecksum(source);
        var wrongVector = DbmdxFirmware.parse(badVector);
        assertThrows(IllegalArgumentException.class, () -> DbmdxFirmware.resetTarget(badVector, wrongVector));
        b.putShort(source.length - 6, (short) 0x100);
        b.putInt(6, 0x100);
        byte[] badOverlap = DbmdxFirmware.repairChecksum(source);
        var overlap = DbmdxFirmware.parse(badOverlap);
        assertThrows(IllegalArgumentException.class, () -> DbmdxFirmware.resetTarget(badOverlap, overlap));
    }
}
