package mtk_mddb.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.Test;

class ScpFirmwareTest {
    @Test
    void importsNonstandardSignedPartitionOffsetsAndThumbVectors() {
        byte[] bytes = ScpFixture.partition(true);
        var image = ScpFirmware.parse(bytes);
        assertEquals(new ScpFirmware.Payload(512, 0x200, 0), image.bootstrap().orElseThrow());
        assertEquals(0x900, image.main().offset());
        assertEquals(List.of(new ScpFirmware.Vector(1, 0x900), new ScpFirmware.Vector(2, 0x920)),
            ScpFirmware.vectors(ScpFirmware.extract(bytes, image.main()), ScpFixture.BASE));
    }

    @Test
    void importsMainOnlyWrapper() {
        var image = ScpFirmware.parse(ScpFixture.partition(false));
        assertTrue(image.bootstrap().isEmpty());
        assertEquals(512, image.main().offset());
    }

    @Test
    void rejectsUnrelatedOrTruncatedPartition() {
        byte[] bytes = ScpFixture.partition(true);
        assertThrows(IllegalArgumentException.class, () -> ScpFirmware.parse(new byte[512]));
        assertThrows(IllegalArgumentException.class,
            () -> ScpFirmware.parse(Arrays.copyOf(bytes, bytes.length - 1)));
        bytes[512 + 4] &= (byte) 0xfe; // reset vector loses Thumb bit
        assertThrows(IllegalArgumentException.class, () -> ScpFirmware.parse(bytes));
    }

    @Test
    void recoversTwoRelocatableSensorOverlaysWithSameExecutionSlot() {
        assertEquals(List.of(
            new ScpFirmware.Overlay("sensor_one", 0, 0x41000, 0x3e000, 0x100, 0x3e010),
            new ScpFirmware.Overlay("sensor_two", 0, 0x41100, 0x3e000, 0x120, 0x3e020)),
            ScpFirmware.overlays(ScpFixture.mainImage()));
    }

    @Test
    void doesNotClaimExecutableMappingForUnexplainedExtendedBytes() {
        byte[] main = ScpFixture.mainImage();
        main[ScpFirmware.TCM_SIZE - ScpFixture.BASE] = 1;
        assertTrue(ScpFirmware.overlays(main).isEmpty());
    }

    @Test
    void requiresResidentFallbackForOverlayExecutionAddress() {
        byte[] main = ScpFixture.mainImage();
        main[0x540 + 8] = 0; // destroy fallback descriptor initializer
        assertTrue(ScpFirmware.overlays(main).isEmpty());
    }

    @Test
    void ordinaryResidentFirmwareHasNoOverlays() {
        byte[] main = Arrays.copyOf(ScpFixture.mainImage(), 0x1000);
        assertFalse(ScpFirmware.vectors(main, ScpFixture.BASE).isEmpty());
        assertTrue(ScpFirmware.overlays(main).isEmpty());
    }
}
