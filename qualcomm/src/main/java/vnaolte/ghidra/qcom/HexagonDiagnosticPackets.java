package vnaolte.ghidra.qcom;

import java.util.Set;
import java.util.function.BiConsumer;

/**
 * Identify candidate Hexagon packets containing an immediate extender whose
 * upper 26 bits overlap a known diagnostic address. This is a seed generator,
 * not a decoder: the instruction and its operand must be verified by Ghidra.
 */
public final class HexagonDiagnosticPackets {
    private static final int WORD_BYTES = 4;
    private static final int MAX_PACKET_WORDS = 4;

    private HexagonDiagnosticPackets() {}

    public static long extendedPrefix(int word) {
        return Integer.toUnsignedLong(((word & 0x0fff0000) >>> 2
            | word & 0x3fff) << 6);
    }

    /** Streaming packet boundaries; chunks must contain complete LE words. */
    public static final class Scanner {
        private final Set<Long> prefixes;
        private long offset;
        private long start;
        private int words;
        private boolean candidate;

        public Scanner(Set<Long> prefixes) {
            this.prefixes = Set.copyOf(prefixes);
        }

        public void accept(byte[] bytes, int length, BiConsumer<Long, Long> packets) {
            if (length < 0 || length > bytes.length || length % WORD_BYTES != 0) {
                throw new IllegalArgumentException("Expected complete Hexagon words");
            }
            for (int i = 0; i < length; i += WORD_BYTES) {
                int word = Byte.toUnsignedInt(bytes[i])
                    | Byte.toUnsignedInt(bytes[i + 1]) << 8
                    | Byte.toUnsignedInt(bytes[i + 2]) << 16
                    | Byte.toUnsignedInt(bytes[i + 3]) << 24;
                int parse = word >>> 14 & 3;
                words++;
                if (words < MAX_PACKET_WORDS && word >>> 28 == 0
                        && (parse == 1 || parse == 2)
                        && prefixes.contains(extendedPrefix(word))) {
                    candidate = true;
                }
                offset += WORD_BYTES;
                if (parse == 0 || parse == 3) {
                    if (candidate && words <= MAX_PACKET_WORDS) {
                        packets.accept(start, offset);
                    }
                    start = offset;
                    words = 0;
                    candidate = false;
                }
            }
        }
    }
}
