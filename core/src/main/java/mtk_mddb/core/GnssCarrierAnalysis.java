package mtk_mddb.core;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.ShortBuffer;
import java.util.ArrayList;
import java.util.List;

/** Carrier tracking and code Doppler arithmetic recovered from decoded GNSS DSP images. */
public final class GnssCarrierAnalysis {
    public enum Kind {
        CARRIER_NCO_CONVERSION, CARRIER_PHASE_INTEGRATION, CODE_DOPPLER_CORRECTION
    }

    public record Routine(int codeWord, Kind kind) {}
    public record Discriminator(int codeWord, int iOffset, int qOffset, int angleOffset,
            int deltaOffset, int tableCodeWord, int tableDataWord) {}
    public record RomInference(int callWord, int romWord, String role) {}
    public record Result(List<Routine> routines, List<Discriminator> discriminators,
            List<RomInference> inferredRomServices) {
        public Result {
            routines = List.copyOf(routines);
            discriminators = List.copyOf(discriminators);
            inferredRomServices = List.copyOf(inferredRomServices);
        }
    }

    private static final int ANY = -1;
    private static final int[] TUNE = {
        0x5e07,0x6686,0x5e00,0x01fc,0xf404,0x5042,0x5e07,0xd32b,0x5e00,0x00e5,
        0x8b5c,0x7760,0x8d5a,0x58e0,0x8f5a,0x8a5c,0x77a0,0x9ff0,0xd780,0x87ab,0x9f48
    };
    private static final int[] INTEGRATE = {
        0xfd29,0x5032,0x41c0,ANY,0x4580,0xd890,0x9b50,0xd991,0x94bb,0x6790,
        0x7c2f,0x0821,0xf404,0x5012,0x0849,0x5b2b,0x58fb,0x815a,0x5b2b,0x805c,
        0x5b0b,0xb516,0x3c16,0x94bd,0xb415,0x3815,0x9b70,0xb414,0xb213,0x3a13,
        0x3814,0x4580
    };
    private static final int[] RESET = {
        0x6760,0x3813,0x3814,0x3815,0x3816,0xdc9c,0xe329,0x2000,0x4580
    };
    private static final int[] DOPPLER = {
        0x58fb,0x5e00,0x00c8,0x1fa8,0x9588,0x9fcd,0x9b7d,0x8eb9,0x8b5c,0x7760,
        0x8d5a,0x5b0b,0x95bc,0x96bc,0x92bb,0x9459,0xdee0,0xdac0,0x99bb,0x95bc,
        0x5e00,0xae4f,0x9401,0x5062,0x5e1a,ANY,0xb403,0x67e0,0x0000,0x0040,
        0x9501,0x5022,0x5e00,0xafe8,0x58fb,0x8540,0x5b0b,0x58fd,0x8140,0x5b7c,
        0x87ab,0x5b1f,0xc601,0x9501,0x67e1,0x6790,0x5bfa,0xd780,0xdec0,0x67d8
    };
    private static final int[] FDMA = {
        0x55d5,0x55ce,0x55c6,0x55be,0x55b6,0x55af,0x55a7,0x559f,0x5598,0x5590,
        0x5588,0x5581,0x5579,0x5571
    };
    private static final int[] ATAN = {
        1716,5158,8628,12146,15734,19413,23208,27146,31259,35583,40161,45042,
        50288,55973,62191
    };

    private GnssCarrierAnalysis() {}

    public static Result analyze(byte[] decoded, int base) {
        if ((decoded.length & 1) != 0 || base < 0 || base > 0xffff
                || decoded.length / 2 > 0x10000 - base) {
            throw new IllegalArgumentException("Invalid decoded GNSS DSP word extent");
        }
        var words = ByteBuffer.wrap(decoded).order(ByteOrder.LITTLE_ENDIAN).asShortBuffer();
        List<Routine> routines = new ArrayList<>();
        List<Discriminator> discriminators = new ArrayList<>();
        List<RomInference> inferred = new ArrayList<>();
        for (int i = 0; i < words.limit(); i++) {
            if (matches(words, i, TUNE)) {
                routines.add(new Routine(base + i, Kind.CARRIER_NCO_CONVERSION));
            }
            if (matches(words, i, INTEGRATE) && validReset(words, base, word(words, i + 3))) {
                routines.add(new Routine(base + i, Kind.CARRIER_PHASE_INTEGRATION));
            }
            if (matches(words, i, DOPPLER)
                    && matches(words, word(words, i + 25) - base, FDMA)) {
                routines.add(new Routine(base + i, Kind.CODE_DOPPLER_CORRECTION));
            }
            if (word(words, i) == 0x3100) {
                var discriminator = discriminator(words, base, i);
                if (discriminator != null) {
                    discriminators.add(discriminator);
                }
            }
        }
        // Corroboration: a publisher and its update caller independently establish the
        // ROM export/normalization pair. The two surrounding calls carry the other roles.
        for (var call : GnssTimingAnalysis.analyze(decoded, base).inferredRomServices()) {
            if (call.kind() == GnssTimingAnalysis.Kind.NORMALIZE_CODE_PHASE) {
                int update = call.callWord() - base - 2;
                inferred.add(new RomInference(base + update, word(words, update + 1), "APPLY_CODE_DOPPLER"));
                inferred.add(new RomInference(base + update + 6, word(words, update + 7), "PROGRAM_CARRIER_NCO"));
            }
        }
        return new Result(routines, discriminators, inferred.stream().distinct().toList());
    }

    private static boolean validReset(ShortBuffer words, int base, int address) {
        int reset = address - base;
        if (matches(words, reset, 0x41c0, ANY, 0x4580)) {
            reset = word(words, reset + 1) - base;
        }
        return matches(words, reset, RESET);
    }

    private static Discriminator discriminator(ShortBuffer words, int base, int offset) {
        int i = word(words, offset + 1) & 0xff;
        int q = i + 1;
        int scratch = word(words, offset + 20) & 0xff;
        int angle = word(words, offset + 63) & 0xff;
        int table = word(words, offset + 34);
        if (q > 255 || angle > 253 || !matches(words, offset,
                0x3100,0x7100|i,0x5014,0xc101,0x7100|q,0x5014,0xc102,0x589b,0x7100|i,0x6795,
                0x7900|q,0x7795,0x5ed9,0x2f00,0x9eb2,0x5024,0x2f01,0x4980,0x9458,0xdac0,
                0x3a00|scratch,0x5b1f,0xd2f0,0x9459,0xdee0,0x7700,0x8ebf,0x67d0,0x5bfa,0x0c0f,
                0x0f00|scratch,0x5b5b,0xdac0,0x5e01,table,0x2300,0x5e80,0x2301,0x5c0e,base+offset+41,
                0x1f69,0x8768,0x5e02,0x0d67,0x47c7,0x8142,0x5b0b,0x9b7d,0x5e13,0xc910,
                0x9003,0x5032,0x97fe,0x8eb9,0x6790,0x5ed8,0x5b64,0x83c0,0x0003,0xcd01,
                0x6791,0xcd02,0x6791,0x6800|angle,0x3800|angle,0xd2d0,0x9004,0x5032,0x97ff,0x8eb9,
                0x6790,0x9104,0x6791,0x7000|(angle+2),0x3800|(angle+2),0x7100|angle,
                0x8ea2,0x9005,0x50c1,0x7100|(angle+2),
                0x8ea4,0xdaf0,0x7795,0x967f,0x9fb2,0x5025,0x99b3,0x57c0,0xcc00,0x7795,
                0xded0,0x3800|(angle+1),0x9105,0x4582)) {
            return null;
        }
        // Link the DATA lookup to its actual initialized CODE table, not a coincidental literal.
        for (int init = 0; init < words.limit(); init++) {
            if (matches(words, init, 0x5e00, table, 0x5e01, ANY, 0x0c0e, 0x0689)) {
                int source = word(words, init + 3);
                if (matches(words, source - base, ATAN)) {
                    return new Discriminator(base + offset, i, q, angle, angle + 1, source, table);
                }
            }
        }
        return null;
    }

    private static int word(ShortBuffer words, int index) {
        return index >= 0 && index < words.limit() ? Short.toUnsignedInt(words.get(index)) : -1;
    }

    private static boolean matches(ShortBuffer words, int index, int... pattern) {
        if (index < 0 || pattern.length > words.limit() - index) {
            return false;
        }
        int cursor = index;
        for (int value : pattern) {
            if (value != ANY && word(words, cursor) != value) {
                return false;
            }
            cursor++;
        }
        return true;
    }
}
