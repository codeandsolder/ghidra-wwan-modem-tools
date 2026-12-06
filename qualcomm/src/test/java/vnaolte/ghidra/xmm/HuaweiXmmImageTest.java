package vnaolte.ghidra.xmm;

import static org.junit.jupiter.api.Assertions.*;
import ghidra.app.util.bin.ByteArrayProvider;
import ghidra.util.task.TaskMonitor;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HexFormat;
import org.junit.jupiter.api.Test;
import vnaolte.ghidra.unisoc.ArmScatterImage;

final class HuaweiXmmImageTest {
    private static void put(byte[] dest, int offset, String bytes) {
        byte[] data = HexFormat.of().parseHex(bytes);
        System.arraycopy(data, 0, dest, offset, data.length);
    }

    private static void header(byte[] dest, int offset, int variant, int type, int header, int payload) {
        ByteBuffer b = ByteBuffer.wrap(dest).order(ByteOrder.LITTLE_ENDIAN);
        put(dest, offset, "55aa5aa5");
        b.putInt(offset + 4, header).putInt(offset + 8, 1);
        byte[] board = "HWEW11.1".getBytes(StandardCharsets.US_ASCII);
        byte[] platform = ":XMM6260__1:".getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(board, 0, dest, offset + 12, board.length);
        System.arraycopy(platform, 0, dest, offset + 60, platform.length);
        b.put(offset + 20, (byte) variant);
        b.putShort(offset + 22, (short) type);
        b.putInt(offset + 24, payload);
    }

    @Test void parsesRecordsAndRejectsBrokenBoundaries() throws Exception {
        int first = HuaweiXmmImage.PREFIX_SIZE;
        int second = first + 0x64 + 4;
        byte[] image = new byte[second + 0x68 + 8];
        header(image, first, 0, 0x20, 0x64, 3);
        header(image, second, 6, 0x36, 0x68, 8);
        assertTrue(HuaweiXmmImage.matches(image));
        try (var provider = new ByteArrayProvider(image)) {
            var records = HuaweiXmmImage.parse(provider, TaskMonitor.DUMMY);
            assertEquals(2, records.size());
            assertEquals(second, records.get(0).next());
            assertEquals(6, records.get(1).variant());
            assertEquals(0x36, records.get(1).type());
            assertEquals(image.length, records.get(1).next());
        }
        try (var provider = new ByteArrayProvider(Arrays.copyOf(image, image.length - 1))) {
            assertThrows(IOException.class, () -> HuaweiXmmImage.parse(provider, TaskMonitor.DUMMY));
        }
        image[second + 60] = 0;
        try (var provider = new ByteArrayProvider(image)) {
            assertThrows(IOException.class, () -> HuaweiXmmImage.parse(provider, TaskMonitor.DUMMY));
        }
    }

    private static void entry(ByteBuffer b, int p, int source, int destination, int length, int handler) {
        int base = (int) HuaweiXmmImage.MAIN_BASE;
        b.putInt(p, base + source).putInt(p + 4, destination)
            .putInt(p + 8, length).putInt(p + 12, base + handler);
    }

    private static byte[] scatterFixture() {
        byte[] image = new byte[0x400];
        ByteBuffer b = ByteBuffer.wrap(image).order(ByteOrder.LITTLE_ENDIAN);
        put(image, 0x20, "0f00bae814e04fe2010013e303f04710");
        b.putInt(0x34, 0x300 - 0x34).putInt(0x38, 0x330 - 0x34);
        put(image, 0x80, "01c08fe21cff2fe18a18037801305c07640f01d1047801301d1101d105780130");
        put(image, 0xc0, "102052e27800b0287800a128fbffff8a822eb0e13000b0283000a1280040904500408145");
        put(image, 0x100, "0030a0e30040a0e30050a0e30060a0e3102052e27800a128fcffff8a822eb0e13000a12800308145");
        entry(b, 0x300, 0x350, 0x1000, 5, 0x80);
        entry(b, 0x310, 0x360, 0x2000, 4, 0xc0);
        entry(b, 0x320, 0x364, 0x3000, 8, 0x100);
        return image;
    }

    @Test void findsUniqueVerifiedTable() throws Exception {
        byte[] image = scatterFixture();
        var scatter = HuaweiXmmImage.findScatter(image, TaskMonitor.DUMMY);
        assertEquals(HuaweiXmmImage.MAIN_BASE + 0x34, scatter.anchor());
        assertEquals(3, scatter.regions().size());
        assertEquals(ArmScatterImage.Operation.DECOMPRESS, scatter.regions().getFirst().operation());
        assertEquals(ArmScatterImage.Operation.ZERO, scatter.regions().getLast().operation());
        // Duplicate dispatcher with the same table is ambiguous, not a basis for guessing.
        put(image, 0x180, "0f00bae814e04fe2010013e303f04710");
        ByteBuffer.wrap(image).order(ByteOrder.LITTLE_ENDIAN)
            .putInt(0x194, 0x300 - 0x194).putInt(0x198, 0x330 - 0x194);
        assertThrows(IOException.class, () -> HuaweiXmmImage.findScatter(image, TaskMonitor.DUMMY));
        byte[] invalid = scatterFixture();
        invalid[0x80] = 0;
        assertThrows(IOException.class, () -> HuaweiXmmImage.findScatter(invalid, TaskMonitor.DUMMY));
    }
}
