package vnaolte.ghidra.qcom;

/** Raw Hexagon stack-frame allocation patterns, used only to seed native decoding. */
public final class HexagonFramePackets {
    private HexagonFramePackets() {}

    public static boolean terminates(int word) {
        int parse = word >>> 14 & 3;
        return parse == 0 || parse == 3;
    }

    /**
     * Match normal allocframe or either duplex slot's allocframe.
     * The processor decoder must still corroborate a complete packet.
     */
    public static boolean hasAllocation(int word) {
        if ((word & 0xc000) != 0) {
            return (word & 0xffe03800) == 0xa0800000;
        }
        // Duplex high slot: class 15, op2527=6, op1619=0, op13=0.
        if ((word & 0xfe0f2000) == 0xfc000000) {
            return true;
        }
        // Duplex low slot: classes 6/7, 10/11, 12/13 and 14/15.
        int duplexClass = word >>> 29;
        return switch (duplexClass) {
            case 3, 5 -> (word & 0x3e0f) == 0x3c00;
            case 6 -> (word & 0x1e0f) == 0x1c00;
            case 7 -> (word & 0x3e0f) == 0x1c00;
            default -> false;
        };
    }
}
