package vnaolte.ghidra.unisoc;

import java.io.IOException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;

/** Evidence-indexed byte views for the SC9820E main TL420 DSPs, not an instruction decoder. */
public final class Tl420Image {
    public enum Core {
        GDSP(0x89620000L, 0x80, 0x4e800, 0x20000, 0x1e0000),
        LDSP(0x89880000L, 0x400, 0x2400, 0x70000, 0xa10000);

        public final long ddrBase;
        public final int entryOffset;
        public final int localOffset;
        public final int localLength;
        private final int capacity;

        Core(long ddrBase, int entryOffset, int localOffset, int localLength, int capacity) {
            this.ddrBase = ddrBase;
            this.entryOffset = entryOffset;
            this.localOffset = localOffset;
            this.localLength = localLength;
            this.capacity = capacity;
        }

        public boolean isLocal(int offset) {
            return offset >= localOffset && offset - localOffset < localLength;
        }

        public long executionByte(int offset) {
            return isLocal(offset) ? offset - localOffset : ddrBase + offset;
        }
    }

    public enum Kind { DIRECT_READ, DIRECT_WRITE, BYTE_POINTER, WORD_POINTER, INDIRECT_SEQUENCE, RELATIVE_TARGET, MASK_EFFECT, ABSOLUTE_TARGET, VECTOR_TARGET }

    /** Values are raw operands or candidate byte addresses, never executable flow. */
    public record Candidate(int fileOffset, Kind kind, int opcode, long operand, long targetByte,
            Long immediate, String evidence) {}

    private record Range(long first, long end, String label) {}

    private static final List<Range> MMIO = List.of(
        new Range(0x01400000L, 0x01400040L, "LTE_LOCAL_STATUS_CANDIDATE"),
        new Range(0x01480000L, 0x01480040L, "TG_LOCAL_STATUS_CANDIDATE"),
        new Range(0x0150d000L, 0x0150d200L, "WTLCP_SLEEP_CANDIDATE"),
        new Range(0x01580000L, 0x01582100L, "LTE_DMA"),
        new Range(0x01590000L, 0x01592100L, "TG_DMA"),
        new Range(0x015c0000L, 0x015c2000L, "MDAR"),
        new Range(0x015c2000L, 0x015c4000L, "RFSPI"),
        new Range(0x015c4000L, 0x015ce000L, "RF_CONTROL_CANDIDATE"),
        new Range(0x015d0000L, 0x015e0000L, "UNKNOWN_015D"),
        new Range(0x015e0000L, 0x015e3000L, "WTLCP_AHB"),
        new Range(0x015f0000L, 0x01600000L, "UNKNOWN_015F"),
        new Range(0x30000000L, 0x30005000L, "SHARED_SRAM"),
        new Range(0x32040000L, 0x32050000L, "FRT"),
        new Range(0x32070000L, 0x32080000L, "RFTI"),
        new Range(0x322a0000L, 0x322a1000L, "PINMUX"),
        new Range(0x322b0000L, 0x322b3000L, "PMU"),
        new Range(0x322e0000L, 0x322e3000L, "AON_APB"),
        new Range(0x324c0000L, 0x324c0040L, "PUBCP_INTC_CANDIDATE"),
        new Range(0x324d0000L, 0x324d0040L, "WTLCP_INTC_CANDIDATE"),
        new Range(0x324e0000L, 0x324e0040L, "TG_INTC_CANDIDATE"),
        new Range(0x324f0000L, 0x324f0040L, "LTE_INTC_CANDIDATE"));
    private static final byte[] GDSP_ENTRY = HexFormat.of().parseHex("0200021908d3e6d7d813b04408dbe6d72801171908d3e6d7");
    private static final byte[] LDSP_ENTRY = HexFormat.of().parseHex("00000000c86c0059");
    private static final byte[] LDSP_VECTOR = HexFormat.of().parseHex("0002c44400732401171900dbe6d7");

    private Tl420Image() {}

    /** Reject unknown layouts instead of blindly applying donor-specific relocation. */
    public static void validate(byte[] bytes, Core core) throws IOException {
        if ((bytes.length & 1) != 0 || bytes.length < core.localOffset + core.localLength
                || bytes.length > core.capacity) {
            throw new IOException("Invalid TL420 payload extent");
        }
        if (core == Core.GDSP) {
            if (!matches(bytes, core.entryOffset, GDSP_ENTRY)
                    || !hasWord(bytes, 0, 0x400, core.ddrBase + core.localOffset)
                    || !hasWord(bytes, 0, 0x400, core.localLength)
                    || !hasWord(bytes, 0, 0x400, 0x01300000L)
                    || !hasWord(bytes, 0, 0x400, 0x00ac88c0L)) {
                throw new IOException("Unrecognized SC9820E GDSP bootstrap/relocation anchors");
            }
        }
        else if (!matches(bytes, core.entryOffset, LDSP_ENTRY)
                || count(bytes, LDSP_VECTOR) != 1 || !hasLteLayout(bytes, core)) {
            throw new IOException("Unrecognized SC9820E LDSP bootstrap/relocation anchors");
        }
    }

    private static boolean hasLteLayout(byte[] bytes, Core core) {
        long source = core.ddrBase + core.localOffset;
        int found = 0;
        for (int o = 0; o <= bytes.length - 32; o += 2) {
            if (u32(bytes, o) == source + core.localLength && u32(bytes, o + 4) == source
                    && u32(bytes, o + 12) == source && u32(bytes, o + 16) == 0x01000000L
                    && u32(bytes, o + 20) == 0x01100000L && u32(bytes, o + 28) == core.localLength) {
                found++;
            }
        }
        return found == 1;
    }

    private static boolean hasWord(byte[] bytes, int start, int end, long value) {
        for (int o = start; o <= Math.min(end, bytes.length) - 4; o += 2) {
            if (u32(bytes, o) == value) {
                return true;
            }
        }
        return false;
    }

    private static boolean matches(byte[] bytes, int offset, byte[] pattern) {
        if (offset < 0 || offset > bytes.length - pattern.length) {
            return false;
        }
        for (int i = 0; i < pattern.length; i++) {
            if (bytes[offset + i] != pattern[i]) {
                return false;
            }
        }
        return true;
    }

    private static int count(byte[] bytes, byte[] pattern) {
        int result = 0;
        for (int o = 0; o <= bytes.length - pattern.length; o += 2) {
            if (matches(bytes, o, pattern)) {
                result++;
            }
        }
        return result;
    }

    public static List<Candidate> scan(byte[] bytes, Core core) throws IOException {
        validate(bytes, core);
        List<Candidate> result = new ArrayList<>();
        for (int o = 0; o <= bytes.length - 8; o += 2) {
            int opcode = u16(bytes, o + 4);
            int extension = u16(bytes, o + 6);
            long operand = u32(bytes, o);
            if (extension == 0xd7e6) {
                scanMemory(bytes, o, opcode, operand, result);
            }
            else if (extension == 0xd7e7 && (opcode & 0xfff0) == 0xd300) {
                long target = operand * 2;
                String region = region(target);
                if (region != null) {
                    result.add(new Candidate(o, Kind.DIRECT_READ, opcode, operand, target, null,
                        region + ":d7e7_word_operand_candidate"));
                }
            }
            else if (extension == 0xd7ea && isRelative(opcode)) {
                long word = (core.executionByte(o) / 2 + (int) operand) & 0xffffffffL;
                long target = 2 * word;
                long fileTarget = target < core.localLength ? core.localOffset + target : target - core.ddrBase;
                if (fileTarget >= 0 && fileTarget <= bytes.length - 16
                        && (target < core.localLength || target >= core.ddrBase)
                        && nontrivial(bytes, (int) fileTarget)) {
                    result.add(new Candidate(o, Kind.RELATIVE_TARGET, opcode, operand, target, null,
                        "signed_halfword_relative_anchor_origin_unresolved"));
                }
            }
        }
        scanAbsolute(bytes, core, result);
        for (var effect : Tl420MaskEffects.scan(bytes)) {
            int opcode = effect.operation() == Tl420MaskEffects.Operation.OR ? 0x4300 : 0x6300;
            String region = region(effect.byteAddress());
            String evidence = (region == null ? "UNASSIGNED_ADDRESS" : region) + ":candidate_"
                + effect.operation() + ":width=" + effect.width() + ":" + effect.layout();
            result.add(new Candidate(effect.fileOffset(), Kind.MASK_EFFECT, opcode | effect.slot(),
                effect.wordAddress(), effect.byteAddress(), effect.mask(), evidence));
        }
        result.sort(java.util.Comparator.comparingInt(Candidate::fileOffset));
        return List.copyOf(result);
    }

    /** Exact unconditional-looking A7 forms: opcode bits 7:6 are word-address bits 17:16.
     * Condition/packet semantics are not established; do not extend to other low opcode bits.
     */
    private static void scanAbsolute(byte[] bytes, Core core, List<Candidate> result) {
        int tableEnd = core == Core.GDSP ? 0x110 : 0x118;
        for (int local = 0; local <= core.localLength - 4; local += 2) {
            int o = core.localOffset + local;
            int opcode = u16(bytes, o + 2);
            if ((opcode & 0xff3f) != 0xa700) {
                continue;
            }
            int operand = u16(bytes, o);
            int target = 2 * (operand | ((opcode & 0xc0) << 10));
            if (target < tableEnd || target >= core.localLength) {
                continue;
            }
            boolean vector = local < tableEnd && (local & 3) == 0;
            if (!vector && (local < tableEnd || target > core.localLength - 18
                    || (target < local + 4 && target + 18 > local)
                    || !nontrivial(bytes, core.localOffset + target + 2))) {
                continue;
            }
            result.add(new Candidate(o, vector ? Kind.VECTOR_TARGET : Kind.ABSOLUTE_TARGET,
                opcode, operand, target, null, vector ? "local_vector_slot=" + (local / 4)
                    : "absolute_18bit_word_address_candidate"));
        }
    }

    private static void scanMemory(byte[] bytes, int offset, int opcode, long operand,
            List<Candidate> result) {
        int family = opcode & 0xfff0;
        long wordByte = operand * 2;
        String wordRegion = region(wordByte);
        if (family == 0xd300 || family == 0xdb00) {
            if (wordRegion != null && (operand & 1) == 0) {
                Long immediate = family == 0xdb00 ? precedingImmediate(bytes, offset, opcode & 15) : null;
                result.add(new Candidate(offset, family == 0xd300 ? Kind.DIRECT_READ : Kind.DIRECT_WRITE,
                    opcode, operand, wordByte, immediate, wordRegion + ":direct_word_operand_candidate"));
            }
        }
        else if (family == 0x7300) {
            String byteRegion = region(operand);
            if (byteRegion != null) {
                result.add(new Candidate(offset, Kind.BYTE_POINTER, opcode, operand, operand, null,
                    byteRegion + ":byte_immediate_candidate"));
                scanIndirect(bytes, offset, opcode, operand, byteRegion, result);
            }
            if (wordRegion != null && (operand & 1) == 0) {
                result.add(new Candidate(offset, Kind.WORD_POINTER, opcode, operand, wordByte, null,
                    wordRegion + ":word_immediate_candidate"));
            }
        }
    }

    private static void scanIndirect(byte[] bytes, int offset, int opcode, long operand, String region,
            List<Candidate> result) {
        if (opcode != 0x7308 || offset > bytes.length - 16 || u16(bytes, offset + 10) != 0xc4ce
                || u16(bytes, offset + 14) != 0x20e2) {
            return;
        }
        int access = u16(bytes, offset + 8);
        if (access == 0x3fe8 || access == 0x7fe8) {
            result.add(new Candidate(offset + 8, Kind.INDIRECT_SEQUENCE, access, operand, operand, null,
                region + ":byte_pointer_then_indirect_sequence_direction_unresolved"));
        }
    }

    private static boolean nontrivial(byte[] bytes, int offset) {
        boolean[] seen = new boolean[256];
        int count = 0;
        for (int i = offset; i < offset + 16; i++) {
            int b = Byte.toUnsignedInt(bytes[i]);
            if (!seen[b]) {
                seen[b] = true;
                count++;
            }
        }
        return count > 4;
    }

    private static Long precedingImmediate(byte[] bytes, int o, int slot) {
        if (o >= 8 && u16(bytes, o - 4) == (0x7300 | slot) && u16(bytes, o - 2) == 0xd7e6) {
            return u32(bytes, o - 8);
        }
        if (o >= 6 && u16(bytes, o - 2) == (0x7300 | slot)) {
            return u32(bytes, o - 6);
        }
        return null;
    }

    private static String region(long address) {
        if ((address & 3) != 0) {
            return null;
        }
        for (Range r : MMIO) {
            if (address >= r.first() && address < r.end()) {
                return r.label();
            }
        }
        return null;
    }

    private static boolean isRelative(int opcode) {
        return switch (opcode) {
            case 0x3360, 0x7360, 0xb360, 0xf360, 0x3160 -> true;
            default -> false;
        };
    }

    static int u16(byte[] b, int o) {
        return Byte.toUnsignedInt(b[o]) | Byte.toUnsignedInt(b[o + 1]) << 8;
    }

    static long u32(byte[] b, int o) {
        return Integer.toUnsignedLong(u16(b, o) | u16(b, o + 2) << 16);
    }
}
