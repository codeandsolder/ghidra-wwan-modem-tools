package vnaolte.ghidra.unisoc;

import static vnaolte.ghidra.unisoc.Tl420Image.u16;
import static vnaolte.ghidra.unisoc.Tl420Image.u32;

import java.util.ArrayList;
import java.util.List;

/** Composite mask-effect candidates supported by SC9820E cross-donor instruction sequences. */
public final class Tl420MaskEffects {
    public enum Operation { AND, OR, TEST_CLEAR }
    public enum Layout { WIDE_CONTIGUOUS, NARROW_ORDERED, NARROW_SHIFTED }

    /**
     * Sequence-level evidence, not decoded packet boundaries or executable P-code.
     * The mask has the candidate access width (16 or 32 bits). TEST_CLEAR does
     * not establish the branch polarity or whether the store is reached.
     */
    public record Effect(int fileOffset, long wordAddress, int width, Operation operation,
            long mask, int slot, Layout layout) {
        public long byteAddress() {
            return 2 * wordAddress;
        }
    }

    private Tl420MaskEffects() {}

    public static List<Effect> scan(byte[] bytes) {
        List<Effect> effects = new ArrayList<>();
        for (int o = 0; o <= bytes.length - 8; o += 2) {
            if (u16(bytes, o + 6) != 0xd7e6) {
                continue;
            }
            int opcode = u16(bytes, o + 4);
            if ((opcode & 0xfff0) == 0xd300 && o <= bytes.length - 24) {
                Effect effect = wide(bytes, o, opcode & 15);
                if (effect != null) {
                    effects.add(effect);
                }
            }
            else if (opcode == 0xc300 && o <= bytes.length - 40) {
                Effect effect = ordered(bytes, o);
                if (effect == null && o <= bytes.length - 42) {
                    effect = shifted(bytes, o);
                }
                if (effect != null) {
                    effects.add(effect);
                }
            }
        }
        return List.copyOf(effects);
    }

    private static Effect wide(byte[] b, int o, int slot) {
        long address = u32(b, o);
        int logic = u16(b, o + 12);
        if (address >= 0x80000000L || (address & 1) != 0 || u32(b, o + 16) != address
                || u16(b, o + 20) != (0xdb00 | slot) || u16(b, o + 22) != 0xd7e6
                || u16(b, o + 14) != 0xd7e9 || (logic & 15) != slot) {
            return null;
        }
        Operation operation = switch (logic & 0xfff0) {
            case 0x4300 -> Operation.OR;
            case 0x6300 -> Operation.AND;
            default -> null;
        };
        return operation == null ? null : new Effect(o, address, 32, operation, u32(b, o + 8), slot,
            Layout.WIDE_CONTIGUOUS);
    }

    private static boolean narrowTail(byte[] b, int o) {
        return u16(b, o + 20) == 0xc300 && u16(b, o + 22) == 0xd7e6
            && u32(b, o + 16) == u32(b, o + 32) && u16(b, o + 28) == 0x6300
            && u16(b, o + 36) == 0xcb10 && u32(b, o + 16) < 0x80000000L;
    }

    private static boolean complementary(int bit, int mask) {
        return Integer.bitCount(bit) == 1 && (bit ^ mask) == 0xffff;
    }

    private static Effect ordered(byte[] b, int o) {
        // Both explicit reads and the write refer to the same word address.
        int bit = u16(b, o + 12);
        int mask = u16(b, o + 24);
        int testExtension = u16(b, o + 14);
        int andExtension = u16(b, o + 30);
        int storeExtension = u16(b, o + 38);
        if (!narrowTail(b, o) || u32(b, o) != u32(b, o + 16)
                || u16(b, o + 8) != 0x4000 || u16(b, o + 10) != 0xc48e
                || (testExtension != 0xd7e6 && testExtension != 0xd7e9)
                || u16(b, o + 26) != 0xffff || !complementary(bit, mask)
                || (andExtension != 0xd7e6 && andExtension != 0xed83)
                || (storeExtension != 0xd7e6 && storeExtension != 0xc26f && storeExtension != 0x4400)) {
            return null;
        }
        return new Effect(o, u32(b, o + 16), 16, Operation.TEST_CLEAR, mask, 0, Layout.NARROW_ORDERED);
    }

    private static Effect shifted(byte[] b, int o) {
        // Qin/Jio move the complement beyond the store-shaped words; the
        // intervening 0x4000 is not the mask. Verify the repeated address and
        // the independently observed one-hot test/complement relationship.
        int bit = u16(b, o + 12);
        int mask = u16(b, o + 40);
        int high = u16(b, o + 10);
        int intervening = u16(b, o + 26);
        boolean qinForm = high == 0xc48e && intervening == 0xffff;
        boolean jioForm = high == u16(b, o + 18) && intervening == 0xc48e;
        if (!narrowTail(b, o) || u16(b, o + 8) != u16(b, o + 16)
                || (!qinForm && !jioForm) || u16(b, o + 14) != 0xaee0
                || u16(b, o + 24) != 0x4000 || u16(b, o + 30) != 0xd7e9
                || u16(b, o + 38) != 0xd7e6 || !complementary(bit, mask)) {
            return null;
        }
        return new Effect(o, u32(b, o + 16), 16, Operation.TEST_CLEAR, mask, 0, Layout.NARROW_SHIFTED);
    }

}
