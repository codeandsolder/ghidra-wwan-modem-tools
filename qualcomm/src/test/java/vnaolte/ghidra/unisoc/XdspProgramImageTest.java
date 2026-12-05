package vnaolte.ghidra.unisoc;

import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import org.junit.jupiter.api.Test;

class XdspProgramImageTest {
    private static byte[] snapshot(int... words) {
        ByteBuffer bytes = ByteBuffer.allocate(words.length * 2).order(ByteOrder.LITTLE_ENDIAN);
        for (int i = 0; i < words.length; i += 2) {
            bytes.putShort((short) words[i + 1]);
            bytes.putShort((short) words[i]);
        }
        return bytes.array();
    }

    private static int[] vectors() {
        int[] words = new int[96];
        for (int i = 0; i < 16; i++) {
            words[2 * i] = 0xf137;
            words[2 * i + 1] = 33;
        }
        for (int i = 0; i < 8; i++) {
            words[33 + 2 * i] = 0xa208 + i;
        }
        words[51] = 0xf177;
        words[52] = 75;
        return words;
    }

    @Test
    void normalizesOddWordVectorAndCall() throws IOException {
        XdspProgramImage image = XdspProgramImage.parse(snapshot(vectors()));
        assertEquals(XdspProgramImage.Layout.VECTOR_TABLE, image.layout());
        assertEquals(17, image.transfers().size());
        assertEquals(new XdspProgramImage.Transfer(0, 0xf137, 33, true), image.transfers().getFirst());
        assertEquals(new XdspProgramImage.Transfer(51, 0xf177, 75, false), image.transfers().getLast());
        assertEquals((byte) 0x37, image.normalizedBytes()[0]);
        assertEquals((byte) 0xf1, image.normalizedBytes()[1]);
        assertEquals((byte) 0x21, image.normalizedBytes()[2]);
    }

    @Test
    void rejectsWrongExtentAndCorruptPrologue() {
        assertThrows(IOException.class, () -> XdspProgramImage.parse(new byte[71]));
        assertThrows(IOException.class, () -> XdspProgramImage.parse(new byte[131076]));
        int[] words = vectors();
        words[1] = 95;
        assertThrows(IOException.class, () -> XdspProgramImage.parse(snapshot(words)));
        words[1] = 33;
        words[33] = 0xa209;
        assertThrows(IOException.class, () -> XdspProgramImage.parse(snapshot(words)));
    }

    @Test
    void recognizesBootstrapWithoutInventingVectors() throws IOException {
        int[] words = new int[96];
        java.util.Arrays.fill(words, 0, 32, 0xf13f);
        words[32] = 0xf1ff;
        words[33] = 0xf177;
        words[34] = 61;
        XdspProgramImage image = XdspProgramImage.parse(snapshot(words));
        assertEquals(XdspProgramImage.Layout.BOOTSTRAP, image.layout());
        assertEquals(new XdspProgramImage.Transfer(33, 0xf177, 61, false), image.transfers().getFirst());
        words[34] = 96;
        assertThrows(IOException.class, () -> XdspProgramImage.parse(snapshot(words)));
    }

    @Test
    void recognizesTransferFamiliesWithoutAssigningUnverifiedSemantics() throws IOException {
        int[] words = vectors();
        int[] opcodes = {0xf007, 0xf017, 0xf03f, 0xf107, 0xf13f, 0xf147, 0xf157,
                0xf177, 0xf1b7, 0xf1f7, 0xf237};
        for (int i = 0; i < opcodes.length; i++) {
            words[53 + 2 * i] = opcodes[i];
            words[54 + 2 * i] = 80;
        }
        XdspProgramImage image = XdspProgramImage.parse(snapshot(words));
        assertEquals(24, image.transfers().size());
        assertEquals("overlapping_opcode_candidate", image.transfers().get(18).evidence());
        assertEquals("family_candidate", image.transfers().get(19).evidence());
        assertEquals("relocation_supported_opcode", image.transfers().get(21).evidence());
        assertFalse(XdspProgramImage.isTransferCandidate(-1));
        assertFalse(XdspProgramImage.isTransferCandidate(0x1f137));
    }

    @Test
    void excludesOutOfRangeCandidates() throws IOException {
        int[] words = vectors();
        words[52] = 96;
        assertEquals(16, XdspProgramImage.parse(snapshot(words)).transfers().size());
    }
}
