package vnaolte.ghidra.unisoc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.List;

import ghidra.app.util.bin.ByteArrayProvider;
import ghidra.util.task.TaskMonitor;
import org.junit.jupiter.api.Test;

final class UnisocImageLayoutTest {
    @Test
    void unwrapsUnsignedDhtbAndRecognizesNestedBootImage() throws Exception {
        byte[] image = dhtb(0x20, 0);
        put(image, 0x200, 0x52444e41, 0x2144494f);
        assertTrue(UnisocImageLayout.matches(image));
        assertEquals(List.of("header.bin", "payload.bootimg"), names(image));
        assertCoverage(image);
    }

    @Test
    void preservesPackedPayloadCertificateAndAdditionalBytes() throws Exception {
        byte[] image = dhtb(0x200, 0x294 + 0x3c);
        put(image, 0x34, 1, 0x40);
        put(image, 0x200, 0x31494353);
        put(image, 0x410, 0x40, 0, 0x200, 0, 0x234, 0, 0x460, 0);
        assertEquals(List.of("header.bin", "payload.sci", "signature-header.bin",
            "certificate.bin", "unclaimed-694.bin"), names(image));
        assertCoverage(image);
    }

    @Test
    void unknownTailRemainsOpaque() throws Exception {
        byte[] image = dhtb(0x10, 0x90);
        put(image, 0x220, 0x100, 0, 0x200, 0, 0x200, 0, 0x270, 0);
        assertEquals(List.of("header.bin", "payload.bin", "trailer.bin"), names(image));
        assertCoverage(image);
    }

    @Test
    void rejectsTruncatedAndUnsignedOverflowingSizes() {
        byte[] truncated = dhtb(0x20, 0);
        put(truncated, 0x30, -1);
        assertThrows(java.io.IOException.class, () -> parse(truncated));
        assertThrows(java.io.IOException.class, () -> parse(new byte[8]));
        put(truncated, 4, 2);
        assertFalse(UnisocImageLayout.matches(truncated));
        assertThrows(java.io.IOException.class, () -> parse(truncated));
    }

    @Test
    void sciSeparatesHashAndModemAndPreservesGapsInFileOrder() throws Exception {
        byte[] image = sci();
        assertEquals(List.of("directory.bin", "unclaimed-24.bin",
            "entry-0001-type-01-modem.bin", "unclaimed-50.bin", "entry-0000-type-02.sha1",
            "entry-0000-type-02.bin", "unclaimed-90.bin"), names(image));
        assertCoverage(image);
    }

    @Test
    void sciRejectsOverlapsMissingEndAndShortHash() {
        byte[] image = sci();
        put(image, 28, 0x70);
        assertThrows(java.io.IOException.class, () -> parse(image));
        byte[] noEnd = sci();
        put(noEnd, 24, 1);
        assertThrows(java.io.IOException.class, () -> parse(noEnd));
        byte[] shortHash = sci();
        put(shortHash, 20, 20);
        assertThrows(java.io.IOException.class, () -> parse(shortHash));
        byte[] tableOverlap = sci();
        put(tableOverlap, 16, 0x10);
        assertThrows(java.io.IOException.class, () -> parse(tableOverlap));
    }

    @Test
    void sciHandlesUnknownTypesAndFlagBitsWithoutDiscardingData() throws Exception {
        byte[] image = sci();
        put(image, 24, 0x8107);
        assertTrue(names(image).contains("entry-0001-type-07.bin"));
        assertCoverage(image);
    }

    @Test
    void sprdPreservesFdtPaddingAndExactDuplicateReferences() throws Exception {
        byte[] image = sprd();
        assertEquals(List.of("directory.bin", "unclaimed-34.bin", "dtb-80.dtb",
            "dtb-80.padding.bin", "unclaimed-c0.bin"), names(image));
        assertTrue(parse(image).get(2).description().contains("entry 1:"));
        assertCoverage(image);
    }

    @Test
    void sprdRejectsBadFdtSizeMagicAndDirectoryOverlap() {
        byte[] image = sprd();
        put(image, 0x84, 0x80000000);
        assertThrows(java.io.IOException.class, () -> parse(image));
        byte[] badMagic = sprd();
        put(badMagic, 0x80, 0);
        assertThrows(java.io.IOException.class, () -> parse(badMagic));
        byte[] overlap = sprd();
        put(overlap, 24, 0x20);
        assertThrows(java.io.IOException.class, () -> parse(overlap));
        byte[] badCount = sprd();
        put(badCount, 8, -1);
        assertThrows(java.io.IOException.class, () -> parse(badCount));
    }

    @Test
    void sprdRejectsPartiallyOverlappingEntries() {
        byte[] image = sprd();
        put(image, 44, 0x90, 0x40);
        ByteBuffer.wrap(image).order(ByteOrder.BIG_ENDIAN).putInt(0x90, 0xd00dfeed)
            .putInt(0x94, 40);
        assertThrows(java.io.IOException.class, () -> parse(image));
    }

    private static byte[] sprd() {
        byte[] image = new byte[0xe0];
        put(image, 0, 0x44525053, 1, 2, 0x265c, 1, 0x20000, 0x80, 0x40,
            0x265c, 1, 0x30000, 0x80, 0x40);
        ByteBuffer.wrap(image).order(ByteOrder.BIG_ENDIAN).putInt(0x80, 0xd00dfeed)
            .putInt(0x84, 40);
        return image;
    }

    private static byte[] dhtb(int payload, int trailer) {
        byte[] image = new byte[0x200 + payload + trailer];
        put(image, 0, 0x42544844, 1);
        put(image, 0x30, payload);
        return image;
    }

    private static byte[] sci() {
        byte[] image = new byte[0xa0];
        put(image, 0, 0x31494353, 0, 0, 0x402, 0x60, 0x30, 0x301, 0x40, 0x10);
        return image;
    }

    private static void put(byte[] image, int offset, int... values) {
        ByteBuffer bytes = ByteBuffer.wrap(image).order(ByteOrder.LITTLE_ENDIAN);
        bytes.position(offset);
        for (int value : values) {
            bytes.putInt(value);
        }
    }

    private static List<UnisocImageLayout.Region> parse(byte[] image) throws Exception {
        try (ByteArrayProvider provider = new ByteArrayProvider(image)) {
            return UnisocImageLayout.parse(provider, TaskMonitor.DUMMY);
        }
    }

    private static List<String> names(byte[] image) throws Exception {
        return parse(image).stream().map(UnisocImageLayout.Region::name).toList();
    }

    private static void assertCoverage(byte[] image) throws Exception {
        long offset = 0;
        for (UnisocImageLayout.Region region : parse(image)) {
            assertEquals(offset, region.offset());
            offset += region.size();
        }
        assertEquals(image.length, offset);
    }
}
