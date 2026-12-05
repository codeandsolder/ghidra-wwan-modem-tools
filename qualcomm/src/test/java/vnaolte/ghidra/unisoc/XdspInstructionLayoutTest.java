package vnaolte.ghidra.unisoc;

import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import org.junit.jupiter.api.Test;

class XdspInstructionLayoutTest {
    private static XdspProgramImage image(int... words) throws IOException {
        ByteBuffer bytes = ByteBuffer.allocate(words.length * 2).order(ByteOrder.LITTLE_ENDIAN);
        for (int i = 0; i < words.length; i += 2) {
            bytes.putShort((short) words[i + 1]);
            bytes.putShort((short) words[i]);
        }
        return XdspProgramImage.parse(bytes.array());
    }

    private static int[] bootstrap() {
        int[] words = new int[96];
        java.util.Arrays.fill(words, 0, 32, 0xf13f);
        words[32] = 0xf1ff;
        words[33] = 0xf177;
        words[34] = 40;
        return words;
    }

    @Test
    void decodesSignedWordDisplacementsFromSourceAndSkipsExtensionWords() throws IOException {
        int[] words = bootstrap();
        int[] code = {0xa200, 0xe084, 0x7000, 0xe000, 0x2a80, 0xe000,
                0xe024, 0xf13f, 0xf13f, 0xf13f, 0xefe9, 0xf1b7};
        System.arraycopy(code, 0, words, 40, code.length);
        XdspInstructionLayout layout = XdspInstructionLayout.infer(image(words));
        assertEquals(2, layout.relativeTransfers().size());
        assertEquals(new XdspInstructionLayout.RelativeTransfer(46, 0xe024, 4, 4, 50,
                XdspInstructionLayout.TargetEvidence.IN_IMAGE), layout.relativeTransfers().getFirst());
        assertEquals(new XdspInstructionLayout.RelativeTransfer(50, 0xefe9, -3, 1, 47,
                XdspInstructionLayout.TargetEvidence.IN_IMAGE), layout.relativeTransfers().getLast());
        assertTrue(layout.isOperand(41));
        assertTrue(layout.isOperand(43));
        assertTrue(layout.isOperand(45));
        assertTrue(layout.isOperand(34));
        assertFalse(layout.isOperand(46));
    }

    @Test
    void reportsConflictsAndBoundsInsteadOfInventingReferences() throws IOException {
        int[] words = bootstrap();
        words[40] = 0xe014;
        words[41] = 0xa000;
        words[42] = 0x1234;
        words[43] = 0xe801;
        var result = XdspInstructionLayout.infer(image(words)).relativeTransfers();
        assertEquals(2, result.size());
        assertEquals(XdspInstructionLayout.TargetEvidence.OPERAND_CONFLICT, result.getFirst().evidence());
        assertEquals(XdspInstructionLayout.TargetEvidence.OUT_OF_IMAGE, result.getLast().evidence());
        assertEquals(-256, result.getLast().displacement());
    }
}
