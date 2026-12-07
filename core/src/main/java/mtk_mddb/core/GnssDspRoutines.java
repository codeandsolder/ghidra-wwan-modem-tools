package mtk_mddb.core;

import java.util.ArrayList;
import java.util.List;

/** Position-independent signatures of recovered GNSS DSP routines. */
public final class GnssDspRoutines {
    public enum Kind {
        HZ_TO_TUNING_WORD,
        COMMON_FREQUENCY_CORRECTION,
        NAVIGATION_BIT_ALIGNMENT,
        DIVMOD_1023,
        DIVMOD_20
    }

    public record Match(int wordAddress, Kind kind) {}

    /** Firmware-visible logical contexts; not a claim about physical correlators. */
    public record BitPhaseLayout(int wordAddress, int firstPage, int contextCount,
            int loopEndWord, int chipDivmodTarget, int epochDivmodTarget,
            boolean alternateValidityCheck, boolean foldTenMillisecondPhase) {}

    public record Analysis(List<Match> routines, List<BitPhaseLayout> bitPhaseLayouts) {
        public Analysis {
            routines = List.copyOf(routines);
            bitPhaseLayouts = List.copyOf(bitPhaseLayouts);
        }
    }

    private record Signature(Kind kind, int[] words) {}

    private static final List<Signature> SIGNATURES = List.of(
        // Signed/unsigned partial products by round(2^50/10^6), final shift/add in RETD slots.
        new Signature(Kind.HZ_TO_TUNING_WORD, new int[]{
            0x5e07, 0xde83, 0x5e02, 0x431b, 0x8b5c, 0x7760, 0x8d5a, 0x58e2,
            0x8f5a, 0x8a5c, 0x87c0, 0x0800, 0x9ff4, 0x5b0b, 0xd780, 0x9b44, 0x86b9
        }),
        new Signature(Kind.DIVMOD_1023, new int[]{
            0xdaf0, 0x8fc0, 0x03ff, 0x5ed9, 0x9b7f, 0x9bf6, 0x86b9, 0x9bec,
            0x86b9, 0x9b77, 0x9bca, 0x8fb8, 0x4980, 0x8eb9, 0x5045, 0x4980,
            0x67d0, 0xd2f0, 0x4580, 0x4980, 0xd2f0, 0x87c0, 0x03ff, 0x4580
        }),
        new Signature(Kind.DIVMOD_20, new int[]{
            0xdaf0, 0xcf14, 0x5ed9, 0x9bfe, 0x8eb9, 0x9bfc, 0x86b9, 0x9bf8,
            0x86b9, 0x9bf0, 0x86b9, 0x9b7c, 0xd2f0, 0x9b42, 0x8fb8, 0x9b42,
            0x8fb8, 0x9b7c, 0xcd00, 0x5024, 0xc714, 0x4580, 0x67d0, 0x4580
        }),
        // Mode-dependent Q16 input, rounded correction stored in DATA 50bb/50bc.
        new Signature(Kind.COMMON_FREQUENCY_CORRECTION, new int[]{
            0x5e07, 0x8638, 0x05f6, 0xd4b8, 0x00f8, 0x8cc0, 0x0000, 0x5091,
            0x05f6, 0x8cc0, 0x0003, 0x5051, 0x05f6, 0x8cc0, 0x0004, 0x5011,
            0x05f8, 0x7693, 0xb494, 0x7a95, 0x9b4d, 0x9ffd, 0x86b9, 0x8b5c,
            0x7760, 0x8d5a, 0x5b0b, 0x95bc, 0x96bc, 0x92bb, 0x99bb, 0x95bc,
            0xdee0, 0x77d8, 0x5e00, 0x50bb, 0x6760, 0x8eb9, 0x1b88, 0x1b40, 0x4580
        })
    );

    private static final int[] BIT_PHASE_PREFIX = {
        0x2517, 0x5e01, 0x6a24, 0x5e00, 0x05dc, 0x5e02, 0x01ff, 0x9805,
        0x5071, 0x2507, 0x5e01, 0xcc18, 0x5e00, 0x03e8, 0x5e02, 0x00ff,
        0x94a1, 0x5ef8
    };

    private GnssDspRoutines() {}

    /**
     * Match complete aligned instruction sequences in decoded little-endian words.
     * Results are static signatures, not proof of runtime execution or a physical clock.
     */
    public static Analysis analyze(byte[] decoded, int loadAddress) {
        if ((decoded.length & 1) != 0 || loadAddress < 0 || loadAddress > 0xffff
                || decoded.length / 2 > 0x10000 - loadAddress) {
            throw new IllegalArgumentException("Invalid decoded GNSS DSP word extent");
        }
        List<Match> matches = new ArrayList<>();
        List<BitPhaseLayout> layouts = new ArrayList<>();
        int count = decoded.length / 2;
        for (int i = 0; i < count; i++) {
            for (Signature signature : SIGNATURES) {
                if (matchesAt(decoded, i, signature.words())) {
                    matches.add(new Match(loadAddress + i, signature.kind()));
                }
            }
            if (matchesAt(decoded, i, BIT_PHASE_PREFIX)) {
                var layout = bitPhase(decoded, loadAddress, i);
                if (layout != null) {
                    matches.add(new Match(layout.wordAddress(), Kind.NAVIGATION_BIT_ALIGNMENT));
                    layouts.add(layout);
                }
            }
        }
        return new Analysis(matches, layouts);
    }

    private static BitPhaseLayout bitPhase(byte[] decoded, int base, int start) {
        // The entire function is checked. Capture the page, repeat count, intra-function
        // relocations and the two arithmetic service destinations instead of hardcoding them.
        var cursor = new Cursor(decoded, start + BIT_PHASE_PREFIX.length);
        int page = cursor.read();
        if (page < 0 || (page & 0xff00) != 0x0400 || !cursor.consume(0x5e07, 0x0300)) {
            return null;
        }
        int repeat = cursor.read();
        int loopEnd = cursor.read();
        if (repeat < 0 || (repeat & 0xff00) != 0x5c00
                || (page & 0xff) + (repeat & 0xff) + 1 > 256
                || !cursor.consume(0x71a2, 0x8ca5, 0x4182)) {
            return null;
        }
        int advance = cursor.read();
        if (!cursor.consume(0x72a9, 0x8cc0, 0x09c4)) {
            return null;
        }
        boolean alternateValidity = cursor.consume(0x5035, 0x71a6, 0x82a7, 0x5052);
        if (!alternateValidity && !cursor.consume(0x5025, 0xf3a7, 0x5051)) {
            return null;
        }
        if (!cursor.consume(
                0x5e18, 0xffff, 0xdc8c, 0xd3c0, 0x4580, 0x43c0, 0x65b0, 0xb4b1,
                0x79a0, 0x5e5b, 0x79a1, 0x5e5b, 0x4380, 0xd986, 0x583b, 0xd985,
                0x97bd, 0x9fd0, 0x95a1, 0x8eb9, 0x5024, 0xd6f0, 0x86b9, 0x86a2,
                0x5e5a, 0x5e5c, 0x41c0)) {
            return null;
        }
        int chipDivmod = cursor.read();
        if (!cursor.consume(
                0x5e63, 0x5e7b, 0x93a3, 0xf004, 0x50a1, 0x5e07, 0x01ff, 0x6720,
                0x815a, 0x8fab, 0x9fa7, 0x5035, 0x99a7, 0x67d0, 0x57b0, 0x5ed8,
                0x5e7b, 0x5e7a, 0x9b50, 0x94bb, 0xd982, 0x583b, 0xd981, 0x97bd,
                0x9fd0, 0x95a1, 0x8eb9, 0x8eb2, 0x5024, 0x86a0, 0x57e5, 0x41c0)) {
            return null;
        }
        int epochDivmod = cursor.read();
        boolean foldTen = cursor.consume(0xf404, 0x5032, 0xcd0a, 0x5015, 0xcf0a);
        if (!cursor.consume(0xdd8c, 0xd3c0, 0x4580)) {
            return null;
        }
        int advanceAddress = base + cursor.position();
        if (!cursor.consume(0x87e9, 0x0001, 0x0000, 0x4580)
                || advance != advanceAddress || loopEnd != advanceAddress + 2
                || chipDivmod < 0 || epochDivmod < 0) {
            return null;
        }
        return new BitPhaseLayout(base + start, page & 0xff, (repeat & 0xff) + 1,
            loopEnd, chipDivmod, epochDivmod, alternateValidity, foldTen);
    }

    private static final class Cursor {
        private final java.nio.ByteBuffer decoded;
        private int index;

        Cursor(byte[] decoded, int index) {
            this.decoded = java.nio.ByteBuffer.wrap(decoded).order(java.nio.ByteOrder.LITTLE_ENDIAN).asReadOnlyBuffer().order(java.nio.ByteOrder.LITTLE_ENDIAN);
            this.index = index;
        }

        int read() {
            if (index >= decoded.limit() / 2) {
                return -1;
            }
            int value = Short.toUnsignedInt(decoded.getShort(2 * index));
            index++;
            return value;
        }

        int position() {
            return index;
        }

        boolean consume(int... words) {
            if (words.length > decoded.limit() / 2 - index) {
                return false;
            }
            for (int i = 0; i < words.length; i++) {
                if (Short.toUnsignedInt(decoded.getShort(2 * (index + i))) != words[i]) {
                    return false;
                }
            }
            index += words.length;
            return true;
        }
    }

    private static int word(byte[] decoded, int index) {
        int offset = 2 * index;
        return Byte.toUnsignedInt(decoded[offset]) | (Byte.toUnsignedInt(decoded[offset + 1]) << 8);
    }

    private static boolean matchesAt(byte[] decoded, int index, int... words) {
        if (words.length > decoded.length / 2 - index) {
            return false;
        }
        for (int i = 0; i < words.length; i++) {
            if (word(decoded, index + i) != words[i]) {
                return false;
            }
        }
        return true;
    }
}
