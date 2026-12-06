package vnaolte.ghidra.unisoc;

import java.util.ArrayList;
import java.util.BitSet;
import java.util.List;

/** Evidence-based word-layout and relative-flow candidates for observed XDSP images. */
public final class XdspInstructionLayout {
    public enum TargetEvidence {
        IN_IMAGE,
        OPERAND_CONFLICT,
        OUT_OF_IMAGE
    }

    /** Relative displacement is signed nine-bit, in program words, from the source word. */
    public record RelativeTransfer(int siteWord, int opcode, int displacement,
            int condition, int targetWord, TargetEvidence evidence) {}

    private final BitSet operands;
    private final List<RelativeTransfer> relatives;

    private XdspInstructionLayout(BitSet operands, List<RelativeTransfer> relatives) {
        this.operands = (BitSet) operands.clone();
        this.relatives = List.copyOf(relatives);
    }

    /**
     * Infer operand words using a sequential layout of transfer/repeat operands and the empirically
     * corroborated A000-A3FF, 7000-707F and 2A80-2AFF two-word encoding families.
     * Unknown opcodes are not assigned executable semantics.
     */
    public static XdspInstructionLayout infer(XdspProgramImage image) {
        byte[] bytes = image.normalizedBytes();
        int count = bytes.length / 2;
        BitSet operands = new BitSet(count);
        int cursor = 0;
        while (cursor + 1 < count) {
            int words = XdspProgramImage.instructionWords(word(bytes, cursor));
            if (words == 2) {
                operands.set(cursor + 1);
            }
            cursor += words;
        }
        List<RelativeTransfer> relatives = new ArrayList<>();
        for (int site = 32; site < count; site++) {
            int opcode = word(bytes, site);
            if (operands.get(site) || (opcode & 0xf000) != 0xe000) {
                continue;
            }
            int displacement = ((opcode & 0xfff) >>> 3) - ((opcode & 0x800) != 0 ? 512 : 0);
            int target = site + displacement;
            TargetEvidence evidence;
            if (target < 32 || target >= count) {
                evidence = TargetEvidence.OUT_OF_IMAGE;
            } else if (operands.get(target)) {
                evidence = TargetEvidence.OPERAND_CONFLICT;
            } else {
                evidence = TargetEvidence.IN_IMAGE;
            }
            relatives.add(new RelativeTransfer(site, opcode, displacement, opcode & 7, target, evidence));
        }
        return new XdspInstructionLayout(operands, relatives);
    }

    private static int word(byte[] bytes, int index) {
        return Byte.toUnsignedInt(bytes[index * 2]) | Byte.toUnsignedInt(bytes[index * 2 + 1]) << 8;
    }

    public boolean isOperand(int programWord) {
        return programWord >= 0 && operands.get(programWord);
    }

    public int operandCount() {
        return operands.cardinality();
    }

    public List<RelativeTransfer> relativeTransfers() {
        return relatives;
    }
}
