package mtk_mddb.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.ByteOrder;
import java.util.HexFormat;
import java.util.List;
import org.junit.jupiter.api.Test;

class Mips16ReferencesTest {
    private static final ByteOrder LE = ByteOrder.LITTLE_ENDIAN;
    private static final ByteOrder BE = ByteOrder.BIG_ENDIAN;
    private static final Mips16References.Kind JAL = Mips16References.Kind.JAL;
    private static final Mips16References.Kind JALX = Mips16References.Kind.JALX;
    private static final Mips16References.Kind LUI = Mips16References.Kind.LUI;

    private static byte[] bytes(String hex) {
        return HexFormat.of().parseHex(hex);
    }

    @Test
    void findsOriginalCdmaSearchCaptureCallInRelocatedSlice() {
        // TB-8505X md1rom 0x912a9e38: jal 0x901b4028
        // Prefix and truncated tail deliberately resemble instructions.
        byte[] image = bytes("0000c0180ad00000c018");
        assertEquals(List.of(new Mips16References.Reference(2, 0x912a9e38L, JAL, 0x901b4028L)),
            Mips16References.find(image, 2, image.length, 0x912a9e38L, LE, JAL, 0x901b4028L));
        assertTrue(Mips16References.find(image, 2, image.length, 0x912a9e38L, LE, JALX,
            0x901b4028L).isEmpty());
    }

    @Test
    void findsEvdoCallWithBigEndianHalfwordsAndDifferentSegmentBase() {
        // TB-8505X md1rom 0x90ccfdec: jal 0x901b70fc.
        byte[] image = bytes("18c0dc3f");
        assertEquals(List.of(new Mips16References.Reference(0, 0x80ccfdecL, JAL, 0x801b70fcL)),
            Mips16References.find(image, 0, image.length, 0x80ccfdecL, BE, JAL, 0x801b70fcL));
    }

    @Test
    void usesPcPlusFourRegionAtBoundaryAndDistinguishesExchange() {
        // JALX with a zero encoded destination crosses a 256-MiB boundary.
        byte[] image = bytes("001c0000");
        assertEquals(List.of(new Mips16References.Reference(0, 0x9ffffffcL, JALX, 0xa0000000L)),
            Mips16References.find(image, 0, image.length, 0x9ffffffcL, LE, JALX, 0xa0000000L));
        assertTrue(Mips16References.find(image, 0, image.length, 0x9ffffffcL, LE, JAL,
            0xa0000000L).isEmpty());
        assertEquals(List.of(new Mips16References.Reference(0, 0xfffffffcL, JALX, 0)),
            Mips16References.find(image, 0, image.length, 0xfffffffcL, LE, JALX, 0));
    }

    @Test
    void recognizesOriginalRxDumpAndDetectorMuxUpperLoads() {
        // Original instructions: lui v0,0xbb80 at 0x903af610;
        // lui v0,0xa844 at 0x903cb960. The final encoding is ORI, not LUI.
        byte[] image = bytes("97f3206a55f0246a55f0446a");
        assertEquals(List.of(new Mips16References.Reference(0, 0x903af610L, LUI, 0xbb800000L)),
            Mips16References.find(image, 0, image.length, 0x903af610L, LE, LUI, 0xbb800000L));
        assertEquals(List.of(new Mips16References.Reference(4, 0x903cb960L, LUI, 0xa8440000L)),
            Mips16References.find(image, 4, image.length, 0x903cb960L, LE, LUI, 0xa8440000L));
    }

    @Test
    void rejectsImpossibleAddressRangesAndOperands() {
        byte[] image = bytes("c0180ad0");
        assertThrows(IllegalArgumentException.class,
            () -> Mips16References.find(image, 1, image.length, 0, LE, JAL, 0));
        assertThrows(IllegalArgumentException.class,
            () -> Mips16References.find(image, 0, image.length, 0xffffffffL, LE, JAL, 0));
        assertThrows(IllegalArgumentException.class,
            () -> Mips16References.find(image, 0, image.length, 0xfffffffeL, LE, JAL, 0));
        assertThrows(IllegalArgumentException.class,
            () -> Mips16References.find(image, 0, image.length, 0, LE, JAL, 1));
        assertThrows(IllegalArgumentException.class,
            () -> Mips16References.find(image, 0, image.length, 0, LE, LUI, 0xa8440001L));
    }
}
