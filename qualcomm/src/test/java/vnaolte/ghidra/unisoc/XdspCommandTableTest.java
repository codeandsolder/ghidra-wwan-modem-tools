package vnaolte.ghidra.unisoc;

import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import org.junit.jupiter.api.Test;

class XdspCommandTableTest {
    private static final long HOST = 0x60410000L;

    private static XdspProgramImage image(int... words) throws IOException {
        ByteBuffer bytes = ByteBuffer.allocate(words.length * 2).order(ByteOrder.LITTLE_ENDIAN);
        for (int i = 0; i < words.length; i += 2) {
            bytes.putShort((short) words[i + 1]);
            bytes.putShort((short) words[i]);
        }
        return XdspProgramImage.parse(bytes.array());
    }

    private static int[] bootstrap() {
        int[] words = new int[128];
        java.util.Arrays.fill(words, 0, 32, 0xf13f);
        words[32] = 0xf1ff;
        words[33] = 0xf177;
        words[34] = 40;
        return words;
    }

    private static int[] target() {
        int[] words = new int[128];
        for (int i = 0; i < 16; i++) {
            words[2 * i] = 0xf137;
            words[2 * i + 1] = 32;
        }
        for (int i = 0; i < 8; i++) {
            words[32 + 2 * i] = 0xa208 + i;
        }
        words[79] = 0xf1b7;
        words[88] = 0xf237;
        words[89] = 0;
        words[99] = 0xf1f7;
        return words;
    }

    private static byte[] pointers(int... offsets) {
        ByteBuffer bytes = ByteBuffer.allocate(offsets.length * 4).order(ByteOrder.LITTLE_ENDIAN);
        for (int offset : offsets) {
            bytes.putInt((int) HOST + offset * 4);
        }
        return bytes.array();
    }

    @Test
    void matchesCrossImageTargetsAndReportsUnmappedAndMissingCommands() throws IOException {
        int[] src = bootstrap();
        int[] instructions = {
            0xa200, 0x2398, 0xa208, 1, 0x7000, 80, 0xcc06, 0x7000, 90, 0xcc06, 0x7000, 100, 0xcc06,
            0xa200, 0x239b, 0x7000, 80, 0xcc06, 0x7000, 90, 0xcc06, 0x7000, 100, 0xcc06, 0xf1b7
        };
        System.arraycopy(instructions, 0, src, 40, instructions.length);
        var result = XdspCommandTable.recover(image(src), image(target()), pointers(0x2398, 0, 0x239e), HOST);
        assertEquals(6, result.handlers().size());
        assertEquals(new XdspCommandTable.Handler(0, 0, 0x2398, 40, 45, 80,
                XdspCommandTable.Boundary.AFTER_RETURN), result.handlers().getFirst());
        assertEquals(XdspCommandTable.Boundary.AFTER_F237_0000, result.handlers().get(1).boundary());
        assertEquals(XdspCommandTable.Boundary.AFTER_RETURN, result.handlers().get(2).boundary());
        assertEquals(-1, result.handlers().get(3).command());
        assertEquals(java.util.List.of(2), result.missingCommands());
    }

    @Test
    void retainsUnknownAndOutOfImageTargetsAndRejectsBadPointers() throws IOException {
        int[] src = bootstrap();
        int[] instructions = {0xa200, 0x2398, 0x7000, 60, 0xcc06, 0x7000, 128, 0xcc06, 0x7000, 80, 0xcc06};
        System.arraycopy(instructions, 0, src, 40, instructions.length);
        var source = image(src);
        var dest = image(target());
        var result = XdspCommandTable.recover(source, dest, pointers(0x2398, 0x2398), HOST);
        assertEquals(6, result.handlers().size());
        assertEquals(XdspCommandTable.Boundary.UNKNOWN, result.handlers().getFirst().boundary());
        assertEquals(XdspCommandTable.Boundary.OUT_OF_IMAGE, result.handlers().get(1).boundary());
        assertEquals(1, result.handlers().get(3).command());
        assertThrows(IOException.class, () -> XdspCommandTable.recover(source, dest, new byte[3], HOST));
        assertThrows(IOException.class, () -> XdspCommandTable.recover(source, dest, pointers(-1), HOST));
        assertThrows(IOException.class, () -> XdspCommandTable.recover(source, dest, pointers(0xffff), HOST));
    }
}
