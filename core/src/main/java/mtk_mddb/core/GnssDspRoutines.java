package mtk_mddb.core;

import java.util.ArrayList;
import java.util.List;

/** Position-independent signatures of recovered GNSS DSP routines. */
public final class GnssDspRoutines {
    public enum Kind {
        HZ_TO_TUNING_WORD
    }

    public record Match(int wordAddress, Kind kind) {}

    private record Signature(Kind kind, int[] words) {}

    // Signed/unsigned partial products by round(2^50/10^6), final shift/add in RETD slots.
    // The full sequence is relocation-independent and occurs in multiple CONNAC builds.
    private static final List<Signature> SIGNATURES = List.of(
        new Signature(Kind.HZ_TO_TUNING_WORD, new int[]{
            0x5e07, 0xde83, 0x5e02, 0x431b, 0x8b5c, 0x7760, 0x8d5a, 0x58e2,
            0x8f5a, 0x8a5c, 0x87c0, 0x0800, 0x9ff4, 0x5b0b, 0xd780, 0x9b44, 0x86b9
        })
    );

    private GnssDspRoutines() {}

    /**
     * Match complete aligned instruction sequences in decoded little-endian words.
     * Results are static signatures, not proof of runtime execution or a physical clock.
     */
    public static List<Match> identify(byte[] decoded, int loadAddress) {
        if ((decoded.length & 1) != 0 || loadAddress < 0 || loadAddress > 0xffff
                || decoded.length / 2 > 0x10000 - loadAddress) {
            throw new IllegalArgumentException("Invalid decoded GNSS DSP word extent");
        }
        List<Match> matches = new ArrayList<>();
        int count = decoded.length / 2;
        for (int i = 0; i < count; i++) {
            for (Signature signature : SIGNATURES) {
                if (matchesAt(decoded, i, signature.words())) {
                    matches.add(new Match(loadAddress + i, signature.kind()));
                }
            }
        }
        return List.copyOf(matches);
    }

    private static boolean matchesAt(byte[] decoded, int index, int... words) {
        if (words.length > decoded.length / 2 - index) {
            return false;
        }
        for (int i = 0; i < words.length; i++) {
            int offset = 2 * (index + i);
            int word = Byte.toUnsignedInt(decoded[offset]) | (Byte.toUnsignedInt(decoded[offset + 1]) << 8);
            if (word != words[i]) {
                return false;
            }
        }
        return true;
    }
}
