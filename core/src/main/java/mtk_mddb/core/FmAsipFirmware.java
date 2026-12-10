package mtk_mddb.core;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/** Word-addressed MediaTek FM ASIP images and provisional static control-flow evidence. */
public final class FmAsipFirmware {
    public enum Flow { JUMP, CONDITIONAL_JUMP, CALL, RELATIVE_8C, RELATIVE_8D }
    public enum Target { BOUNDARY, INTERIOR, TRUNCATED, OUTSIDE }
    public record Image(int firstWord, int lastWord, List<Integer> words) {
        public Image {
            words = List.copyOf(words);
            if (firstWord < 0 || lastWord > 0xffff || firstWord > lastWord
                    || words.size() != lastWord - firstWord + 1
                    || words.stream().anyMatch(w -> w < 0 || w > 0xffff)) {
                throw new IllegalArgumentException("Invalid FM ASIP word range");
            }
        }
    }
    public record Hook(int slot, int romWord, int patchWord) {}
    public record Coefficients(int patchControl, int versionField, List<Hook> hooks) {}
    public record Instruction(int address, int opcode, Integer operand) {}
    public record Edge(int source, Flow flow, int target, Target targetStatus) {}
    public record Program(int storageFirstWord, int storageLastWord, int executionBase, List<Instruction> instructions,
                          List<Edge> edges, Integer truncatedWord) {}

    private FmAsipFirmware() {}

    public static Image parse(byte[] source) {
        if (source.length < 6 || (source.length & 1) != 0) {
            throw new IllegalArgumentException("Invalid FM ASIP image size");
        }
        ByteBuffer b = ByteBuffer.wrap(source).order(ByteOrder.LITTLE_ENDIAN);
        int start = Short.toUnsignedInt(b.getShort());
        int end = Short.toUnsignedInt(b.getShort());
        if (end < start || source.length != 4 + 2 * (end - start + 1)) {
            throw new IllegalArgumentException("FM ASIP header does not match payload extent");
        }
        List<Integer> words = new ArrayList<>();
        while (b.hasRemaining()) {
            words.add(Short.toUnsignedInt(b.getShort()));
        }
        return new Image(start, end, words);
    }

    /** Legacy eight-slot coefficient layout, including inactive and duplicate entries. */
    public static Coefficients coefficients(Image image) {
        if (image.firstWord() != 0 || image.words().size() < 18) {
            throw new IllegalArgumentException("Missing legacy FM ASIP coefficient header");
        }
        var words = image.words();
        List<Hook> hooks = new ArrayList<>();
        for (int slot = 0; slot < 8; slot++) {
            hooks.add(new Hook(slot, words.get(1 + 2 * slot), words.get(2 + 2 * slot)));
        }
        return new Coefficients(words.getFirst(), words.get(17), List.copyOf(hooks));
    }

    /** Empirical lengths corroborated by the MT6628 ROM and MT6627/30/31 patches.
     * Other encodings and variants are not claimed to be fully decoded. */
    public static int candidateWords(int opcode) {
        return switch (opcode >>> 8) {
            case 0xa2, 0xa3, 0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5,
                 0xbc, 0xbd, 0xbe, 0xbf -> 2;
            default -> 1;
        };
    }

    /** Linear-sweep evidence, not a reachable-code disassembly or ISA emulator.
     * Execution addresses are explicitly supplied; storage headers are not VMAs. */
    public static Program analyze(Image image, int executionBase) {
        if (executionBase < 0 || executionBase > 0xffff
                || image.words().size() > 0x10000 - executionBase) {
            throw new IllegalArgumentException("Invalid FM ASIP execution range");
        }
        List<Instruction> instructions = new ArrayList<>();
        Set<Integer> boundaries = new HashSet<>();
        Integer truncated = null;
        var words = image.words();
        int i = 0;
        while (i < words.size()) {
            int opcode = words.get(i);
            int length = candidateWords(opcode);
            int address = executionBase + i;
            if (length > words.size() - i) {
                truncated = address;
                break;
            }
            Integer operand = length == 2 ? words.get(i + 1) : null;
            instructions.add(new Instruction(address, opcode, operand));
            boundaries.add(address);
            i += length;
        }
        List<Edge> edges = new ArrayList<>();
        for (Instruction instruction : instructions) {
            Flow flow = switch (instruction.opcode()) {
                case 0xbc00 -> Flow.JUMP;
                case 0xbc01 -> Flow.CONDITIONAL_JUMP;
                case 0xbc02 -> Flow.CALL;
                default -> switch (instruction.opcode() >>> 8) {
                    case 0x8c -> Flow.RELATIVE_8C;
                    case 0x8d -> Flow.RELATIVE_8D;
                    default -> null;
                };
            };
            if (flow != null) {
                int target = instruction.operand() != null ? instruction.operand()
                    : (instruction.address() + 1 + (byte) instruction.opcode()) & 0xffff;
                Target status = boundaries.contains(target) ? Target.BOUNDARY
                    : truncated != null && target == truncated ? Target.TRUNCATED
                    : target >= executionBase && target < executionBase + words.size()
                        ? Target.INTERIOR : Target.OUTSIDE;
                edges.add(new Edge(instruction.address(), flow, target, status));
            }
        }
        return new Program(image.firstWord(), image.lastWord(), executionBase,
            List.copyOf(instructions), List.copyOf(edges), truncated);
    }
}
