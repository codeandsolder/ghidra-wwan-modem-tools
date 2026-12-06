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
        int[] instructions = {0xf007, 80, 0xf017, 80, 0xf03f, 80, 0xf107, 80,
                0xf13f, 80, 0xf147, 80, 0xf157, 80, 0xf177, 80,
                0xf1b7, 80, 0xf1f7, 80, 0xf237, 80};
        System.arraycopy(instructions, 0, words, 53, instructions.length);
        XdspProgramImage image = XdspProgramImage.parse(snapshot(words));
        assertEquals(21, image.transfers().size());
        assertEquals(3, image.repeatBlocks().size());
        assertEquals("context_supported_opcode", image.transfers().get(19).evidence());
        assertEquals("relocation_supported_opcode", image.transfers().get(18).evidence());
        assertEquals("repeat_register_candidate", image.repeatBlocks().getFirst().evidence());
        assertEquals(2, image.repeatBlocks().get(1).countField());
        assertTrue(image.repeatBlocks().get(1).registerCount());
        assertFalse(XdspProgramImage.isTransferCandidate(-1));
        assertFalse(XdspProgramImage.isTransferCandidate(0x1f137));
    }

    @Test
    void preservesRepeatOperandFlagAndRejectsBackwardOrOutOfRangeEnd() throws IOException {
        int[] words = vectors();
        int[] instructions = {0xd0a0, 0x8037, 0xf13f, 0xd001, 60, 0xf13f,
                0xd002, 55, 0xd003, 96, 0xd100, 80};
        System.arraycopy(instructions, 0, words, 53, instructions.length);
        XdspProgramImage image = XdspProgramImage.parse(snapshot(words));
        assertEquals(2, image.repeatBlocks().size());
        var first = image.repeatBlocks().getFirst();
        assertEquals(53, first.siteWord());
        assertEquals(55, first.endWord());
        assertEquals(0x8037, first.operandWord());
        assertEquals(0xa0, first.countField());
        assertTrue(first.flag());
        assertEquals(60, image.repeatBlocks().getLast().endWord());
        assertFalse(image.repeatBlocks().getLast().flag());
    }

    @Test
    void skipsExtensionWordsBeforeClassifyingTransfers() throws IOException {
        int[] words = vectors();
        int[] instructions = {0xa07e, 0xf017, 80, 0x7000, 0xe024, 0xf237, 0x81ff,
                0xf007, 70, 0xd001, 0x8048};
        System.arraycopy(instructions, 0, words, 53, instructions.length);
        var image = XdspProgramImage.parse(snapshot(words));
        assertEquals(17, image.transfers().size());
        assertEquals(2, image.repeatBlocks().size());
        assertEquals(60, image.repeatBlocks().getFirst().siteWord());
        assertEquals(70, image.repeatBlocks().getFirst().endWord());
        var layout = XdspInstructionLayout.infer(image);
        assertTrue(layout.isOperand(54));
        assertTrue(layout.isOperand(57));
        assertTrue(layout.isOperand(59));
        assertTrue(layout.relativeTransfers().isEmpty());
    }

    @Test
    void excludesOutOfRangeCandidates() throws IOException {
        int[] words = vectors();
        words[52] = 96;
        assertEquals(16, XdspProgramImage.parse(snapshot(words)).transfers().size());
    }
}
