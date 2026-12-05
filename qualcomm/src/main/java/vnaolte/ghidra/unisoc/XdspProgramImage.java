package vnaolte.ghidra.unisoc;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

/** Normalize observed SC9820E XDSP instruction RAM snapshots, not a general ISA decoder. */
public final class XdspProgramImage {
    public static final int VECTOR_COUNT = 16;
    public static final int JUMP_CANDIDATE = 0xf137;
    public static final int CALL_CANDIDATE = 0xf177;
    public enum Layout { VECTOR_TABLE, BOOTSTRAP }
    public record Transfer(int siteWord, int opcode, int targetWord, boolean vector) {
        /** Evidence applies to the encoding, not to an independently decoded instruction boundary. */
        public String evidence() {
            if (vector) {
                return "vector";
            }
            if (opcode == 0xf017) {
                return "overlapping_opcode_candidate";
            }
            return opcode == 0xf157 ? "context_supported_opcode" : "relocation_supported_opcode";
        }
    }

    /** Observed direct-transfer encoding families; these can also occur in extension words. */
    public static boolean isTransferCandidate(int word) {
        if (word < 0 || word > 0xffff || (word & 7) != 7 || word == 0xf13f) {
            return false;
        }
        int group = word & 0xffc0;
        return group == 0xf000 || group == 0xf100 || group == 0xf140;
    }

    /** D0xx block-repeat candidate: low byte is a count field, operand bit 15 a separate flag. */
    public record RepeatBlock(int siteWord, int opcode, int operandWord) {
        public int endWord() {
            return operandWord & 0x7fff;
        }

        public int countField() {
            return opcode & 0xff;
        }

        public boolean flag() {
            return (operandWord & 0x8000) != 0;
        }
    }

    private final byte[] bytes;
    private final Layout layout;
    private final List<Transfer> transfers;
    private final List<RepeatBlock> repeatBlocks;

    private XdspProgramImage(byte[] bytes, Layout layout, List<Transfer> transfers,
            List<RepeatBlock> repeatBlocks) {
        this.bytes = bytes;
        this.layout = layout;
        this.transfers = List.copyOf(transfers);
        this.repeatBlocks = List.copyOf(repeatBlocks);
    }

    /** Input is the little-endian byte representation of consecutive R5 32-bit writes. */
    public static XdspProgramImage parse(byte[] snapshot) throws IOException {
        if (snapshot.length < 72 || snapshot.length % 4 != 0 || snapshot.length > 131072) {
            throw new IOException("Invalid XDSP instruction RAM extent");
        }
        byte[] bytes = new byte[snapshot.length];
        for (int i = 0; i < snapshot.length; i += 4) {
            System.arraycopy(snapshot, i + 2, bytes, i, 2);
            System.arraycopy(snapshot, i, bytes, i + 2, 2);
        }
        int count = bytes.length / 2;
        boolean vectors = true;
        boolean bootstrap = true;
        for (int i = 0; i < VECTOR_COUNT; i++) {
            int target = word(bytes, 2 * i + 1);
            vectors &= word(bytes, 2 * i) == JUMP_CANDIDATE
                    && target >= 2 * VECTOR_COUNT && target <= count - 16
                    && hasPrologue(bytes, target);
            bootstrap &= word(bytes, 2 * i) == 0xf13f && target == 0xf13f;
        }
        bootstrap &= word(bytes, 32) == 0xf1ff && word(bytes, 33) == CALL_CANDIDATE
                && word(bytes, 34) >= 32 && word(bytes, 34) < count;
        if (!vectors && !bootstrap) {
            throw new IOException("Unrecognized XDSP vector or bootstrap layout");
        }
        List<Transfer> transfers = new ArrayList<>();
        List<RepeatBlock> repeatBlocks = new ArrayList<>();
        int i = 0;
        while (i < count - 1) {
            int opcode = word(bytes, i);
            int target = word(bytes, i + 1);
            if (isTransferCandidate(opcode)
                    && target >= 32 && target < count) {
                transfers.add(new Transfer(i, opcode, target, vectors && i < 32 && i % 2 == 0));
                i += 2;
            } else if ((opcode & 0xff00) == 0xd000 && (target & 0x7fff) >= i + 2
                    && (target & 0x7fff) < count) {
                repeatBlocks.add(new RepeatBlock(i, opcode, target));
                i += 2;
            } else {
                i++;
            }
        }
        return new XdspProgramImage(bytes, vectors ? Layout.VECTOR_TABLE : Layout.BOOTSTRAP,
                transfers, repeatBlocks);
    }

    private static boolean hasPrologue(byte[] bytes, int start) {
        for (int i = 0; i < 8; i++) {
            if (word(bytes, start + 2 * i) != 0xa208 + i || word(bytes, start + 2 * i + 1) != 0) {
                return false;
            }
        }
        return true;
    }

    private static int word(byte[] bytes, int index) {
        return Byte.toUnsignedInt(bytes[2 * index]) | Byte.toUnsignedInt(bytes[2 * index + 1]) << 8;
    }

    public byte[] normalizedBytes() {
        return bytes.clone();
    }

    public Layout layout() {
        return layout;
    }

    public List<Transfer> transfers() {
        return transfers;
    }

    public List<RepeatBlock> repeatBlocks() {
        return repeatBlocks;
    }
}
