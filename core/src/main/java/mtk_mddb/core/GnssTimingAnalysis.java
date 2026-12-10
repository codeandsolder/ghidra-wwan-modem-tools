package mtk_mddb.core;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.ShortBuffer;
import java.util.ArrayList;
import java.util.List;

/** Recognizes software timing state, context migration and receiver timing register programming. */
public final class GnssTimingAnalysis {
    public enum Kind {
        SELECT_CONTEXT_PAGE, NORMALIZE_CODE_PHASE, EXPORT_OBSERVATION,
        QUANTIZE_CODE_PHASE, SELECT_EPOCH_PERIOD, NORMALIZE_COARSE_TIME
    }

    public record Routine(int codeWord, Kind kind) {}
    public record PageSelector(int codeWord, int contextIndexOffset, int firstPage) {}
    public record Migration(int codeWord, int sourceDataWord, int destinationPointerWord,
            int blockCount, int wordsPerBlock, int savedControlWord, int migrationControlWord) {}
    /** Names inferred from homologous call chains; the ROM body is not present. */
    public record RomInference(int callWord, int romWord, Kind kind) {}
    public enum TimingClock { RELOAD_DIV4, RELOAD_DIV2, FIXED_52000, FIXED_49104 }
    /** DATA addresses are word addresses; the external signal and physical clock are unverified. */
    public record TimingOutput(int codeWord, int firstEpochDataWord, int secondEpochDataWord,
            int widthCodeDataWord, int modeDataWord, int firstPhaseDataWord, int secondPhaseDataWord,
            TimingClock clock, boolean roundLowProduct) {}
    public record Result(List<Routine> routines, List<PageSelector> pageSelectors,
            List<Migration> migrations, List<RomInference> inferredRomServices, List<TimingOutput> timingOutputs) {
        public Result {
            routines = List.copyOf(routines);
            pageSelectors = List.copyOf(pageSelectors);
            migrations = List.copyOf(migrations);
            inferredRomServices = List.copyOf(inferredRomServices);
            timingOutputs = List.copyOf(timingOutputs);
        }
    }

    private static final int ANY = -1;
    private static final int[] EXPORT = {
        0x7605,0xb406,0x3aa0,0x38a1,0x7e09,0xb50a,0x3eae,0x3caf,0x710b,0x9b4a,
        0xf404,0x6701,0xf504,0x5022,0x6720,0xae0b,0xae0b,0xa60c,0x3ab0,0x38b1,
        0x710d,0x38b2,0x760f,0xb410,0xed07,0x0005,0x5042,0xf627,0x5022,0x766b,
        0xb46c,0x3ab3,0x38b4,0x7113,0x38b5,0x7214,0x38b6,0xd780,0x7215,0x38b7
    };
    private static final int[] QUANTIZE = {
        0x7205,0x3874,0x7206,0x3875,0x7109,0x3871,0x710a,0x3872,0x720b,0x3873,
        0x760c,0xb40d,0x5e20,0x8000,0x5e13,0x4000,0xd5b8,0x0011,0x901b,0x5061,
        0x6f00,0x7f00,0x911b,0x5021,0x6f00,0x7f00,0x94b3,0xd2f0,0x82b9,0xd780,
        0x3a1b,0x381c
    };
    private static final int[] NORMALIZE = {
        0x710c,0x7760,0x5e12,0x03ff,0xf404,0x6f01,0xf504,0x6f21,0xcc00,0x5034,
        0x86b2,0x77e0,0x57b0,0x8cb2,0x5035,0x8eb2,0x77d0,0x57b0,0x380c,0xf204,
        0x50f2,0x710e,0x86b9,0x2304,0xf604,0x5012,0x2308,0xcc00,0x5024,0x86a0,
        0x57c0,0x8ca0,0x5025,0x8ea0,0x57c0,0x380e,0x710b,0x86b9,0x41c0,ANY,
        0x7760,0xcc00,0x5034,0x86a0,0x77e0,0x57b0,0x8ca0,0x5035,0x8ea0,0x77d0,
        0x57b0,0x380b,0x7609,0xb40a,0x86b9,0x6404,0x41c0,ANY,0x3a09,0x380a,0x4580
    };
    private static final int[] PERIOD = {
        0x5e00,0x05dc,0xf004,0x4581,0x5e00,0x03e8,0xf504,0x4582,0xd5b8,0x00f5,0x581b,0x4580
    };
    private static final int[] COARSE = {
        0x5e1d,0x0006,0x5e04,0x2700,0x9001,0x50d1,0x5e1d,0x0009,0x5e04,0x3a80,
        0x9401,0x5042,0x5e1d,0x0001,0x5e04,0x5180,0x9501,0x41c1,ANY,0x95a4,
        0xcc00,0x5024,0x86b9,0x57c0,0x8cb9,0x5025,0x8eb9,0x57c0,0x4580
    };
    private static final int[] MIGRATION = {
        0x5e01,ANY,0x5e02,ANY,0x1c42,0xd4b8,0x4031,0x5e5a,0x6760,0xd4bc,
        0x4031,0x2101,0xd4bc,0x412c,0x2f03,0x5e1b,0x01ff,0x5d1b,ANY,0x1f49,
        0x1b4a,0x0093,0x57ac,0x6760,0xd4bc,0x412c,0x5e7a,0xd780,0xd4bc,0x4031
    };
    private static final int[] ROM_PUBLISH_CALLER = {
        0x7107,0xcc00,0x4181,ANY,0x41c0,ANY,0x41c0,ANY,0x41c0,ANY,
        0x41c0,ANY,0x41c0,ANY,0x41c0,ANY,0x7220,0xd4fe,0x00e4,0x41c1,ANY,0x4580
    };
    private static final int[] ROM_UPDATE_CALLER = {
        0x41c0,ANY,0x41c0,ANY,0x41c0,ANY,0x41c0,ANY,0x2100,0x0400,0x4580
    };

    private GnssTimingAnalysis() {}

    public static Result analyze(byte[] decoded, int base) {
        if ((decoded.length & 1) != 0 || base < 0 || base > 0xffff
                || decoded.length / 2 > 0x10000 - base) {
            throw new IllegalArgumentException("Invalid decoded GNSS DSP word extent");
        }
        var words = ByteBuffer.wrap(decoded).order(ByteOrder.LITTLE_ENDIAN).asShortBuffer();
        List<Routine> routines = new ArrayList<>();
        List<PageSelector> pages = new ArrayList<>();
        List<Migration> migrations = new ArrayList<>();
        List<TimingOutput> outputs = new ArrayList<>();
        List<Integer> publishers = new ArrayList<>();
        List<Integer> updates = new ArrayList<>();
        for (int i = 0; i < words.limit(); i++) {
            int address = base + i;
            int first = word(words, i);
            if ((first & 0xff00) == 0x7100 && matches(words, i + 1,
                    0x86c0, ANY, 0x83e9, 0x00ff, 0x86a9, 0x593a, 0x4580)
                    && word(words, i + 2) <= 0xff) {
                pages.add(new PageSelector(address, first & 0xff, word(words, i + 2)));
                routines.add(new Routine(address, Kind.SELECT_CONTEXT_PAGE));
            }
            if (matches(words, i, EXPORT)) {
                routines.add(new Routine(address, Kind.EXPORT_OBSERVATION));
            }
            if (matches(words, i, QUANTIZE)) {
                routines.add(new Routine(address, Kind.QUANTIZE_CODE_PHASE));
            }
            if (matches(words, i, NORMALIZE)
                    && matches(words, word(words, i + 39) - base, PERIOD)
                    && validCoarse(words, base, word(words, i + 57) - base)) {
                routines.add(new Routine(address, Kind.NORMALIZE_CODE_PHASE));
            }
            if (matches(words, i, PERIOD)) {
                routines.add(new Routine(address, Kind.SELECT_EPOCH_PERIOD));
            }
            if (validCoarse(words, base, i)) {
                routines.add(new Routine(address, Kind.NORMALIZE_COARSE_TIME));
            }
            if (matches(words, i, MIGRATION) && word(words, i + 18) == address + 20
                    && word(words, i + 1) <= 0xfa00) {
                migrations.add(new Migration(address, word(words, i + 1), word(words, i + 3),
                    3, 512, 0x4031, 0x412c));
            }
            if ((first & 0xff00) == 0x0400) {
                TimingOutput output = matchTimingOutput(words, base, i);
                if (output != null) {
                    outputs.add(output);
                }
            }
            if (matches(words, i, ROM_PUBLISH_CALLER)) {
                publishers.add(i);
            }
            if (matches(words, i, ROM_UPDATE_CALLER)) {
                updates.add(i);
            }
        }
        List<RomInference> inferred = new ArrayList<>();
        // Independent homologous callers must agree on the exported observation service.
        for (int publisher : publishers) {
            int export = word(words, publisher + 5);
            if (!outsideImage(export, base)) {
                continue;
            }
            for (int update : updates) {
                int normalize = word(words, update + 3);
                if (word(words, update + 5) == export && outsideImage(normalize, base)
                        && normalize != export && outsideImage(word(words, update + 1), base)
                        && outsideImage(word(words, update + 7), base)) {
                    inferred.add(new RomInference(base + publisher + 4, export, Kind.EXPORT_OBSERVATION));
                    inferred.add(new RomInference(base + update + 2, normalize, Kind.NORMALIZE_CODE_PHASE));
                    inferred.add(new RomInference(base + update + 4, export, Kind.EXPORT_OBSERVATION));
                }
            }
        }
        return new Result(routines, pages, migrations, inferred.stream().distinct().toList(), outputs);
    }

    private record ClockPrefix(TimingClock clock, int widthIndex) {}
    private record PhaseProduct(int end, boolean roundLowProduct) {}

    private static ClockPrefix clockPrefix(ShortBuffer words, int start) {
        int p = start + 1;
        if (matches(words, p, 0xd4b8,0x5026,0x67d0,0x9bc1,0x86b9,0x5ed8,ANY,0x67d8,0x5ef8)) {
            return switch (word(words, p + 6)) {
                case 0x9b7e -> new ClockPrefix(TimingClock.RELOAD_DIV4, p + 9);
                case 0x9b7f -> new ClockPrefix(TimingClock.RELOAD_DIV2, p + 9);
                default -> null;
            };
        }
        if (matches(words, p, 0x5e1a,0xcb20,0x5ed8,0x9b7f,0x67d8,0x5ef8)) {
            return new ClockPrefix(TimingClock.FIXED_52000, p + 6);
        }
        if (word(words, p) == 0) {
            return new ClockPrefix(TimingClock.FIXED_49104, p + 1);
        }
        return null;
    }

    private static PhaseProduct phaseProduct(ShortBuffer words, int p, TimingClock clock) {
        if (clock == TimingClock.FIXED_49104) {
            return matches(words, p, 0x5e07,0x0bfd,0x815a,0x5b0b,0x9b73,0x815b,0x5b2b,0x9fc3,0x87b8)
                ? new PhaseProduct(p + 9, false) : null;
        }
        boolean div4 = clock == TimingClock.RELOAD_DIV4;
        if (!matches(words, p, 0x58f3,0x815a,0x5b0b,div4 ? 0x9b71 : 0x9b70)) {
            return null;
        }
        int tail = p + 4;
        boolean rounded = word(words, tail) == 0x67d8;
        if (rounded) {
            tail++;
        }
        if (div4) {
            return matches(words, tail, 0x815b,0x5b2b,0x9fc1,0x87b8)
                ? new PhaseProduct(tail + 4, rounded) : null;
        }
        return matches(words, tail, 0x815b,0x5b2b,0x87b8) ? new PhaseProduct(tail + 3, rounded) : null;
    }

    private static TimingOutput matchTimingOutput(ShortBuffer words, int base, int start) {
        ClockPrefix prefix = clockPrefix(words, start);
        if (prefix == null) {
            return null;
        }
        int p = prefix.widthIndex();
        int w = word(words, p) & 0xff;
        if (w < 4 || w > 250 || !matches(words, p, 0x7900 | w,0x8dc0,0x03e7,ANY)) {
            return null;
        }
        int q = p + 4;
        if (word(words, q) == 0x7760) {
            q++;
        }
        int l = w - 4;
        if (!matches(words, q,
                0x7500 | (l+1),0xb500 | l,0x77e0,0x3c00 | l,0x3e00 | (l+1),
                0x7500 | (l+3),0xb500 | (l+2),0x77e0,0x3c00 | (l+2),0x3e00 | (l+3),
                0x3101,0x3c00 | w,0x3c00 | (w+1),0xd5b8,0x0003,0xd4b8,0x0002,
                0xad00 | l,0x5052,0xac00 | (l+1),0x5032,0x7900 | (w+3),0x7100 | (w+2),
                0x5060,0xad00 | (l+2),ANY,0xac00 | (l+3),ANY,0x7900 | (w+5),0x7100 | (w+4))
                || !relativeBranch(words, p + 3, q + 13, 2)) {
            return null;
        }
        PhaseProduct product = phaseProduct(words, q + 30, prefix.clock());
        if (product == null || !matches(words, product.end(),
                0xd5bc,0x5041,0x7100 | (w+1),0x5051,0xd4b8,0x5040,0x80c0,0xc000,0x5040,
                0xd4b8,0x5040,0x80c0,0x8000,0x9ff0,0x82c0,0xfffc,0x81b8,0xd5bc,0x5040)) {
            return null;
        }
        int duration = product.end() + 19;
        if (prefix.clock() == TimingClock.FIXED_49104) {
            if (!matches(words, duration, 0x5e1a,0xbfd0)) {
                return null;
            }
            duration += 2;
        } else {
            if (word(words, duration) != 0xd2d0) {
                return null;
            }
            duration++;
        }
        if (!matches(words, duration, 0x7900 | w,0x5022,0x9b7e,0x5040,0x58fb,0x815a,0x5b0b,
                0x9b41,0x67e0,0xd4bc,0x5043,0x9b70,0xd4bc,0x5042,0x4580)
                || !relativeBranch(words, q + 25, duration + 14, 2)
                || !relativeBranch(words, q + 27, duration + 14, 2)) {
            return null;
        }
        int data = (word(words, start) & 0xff) * 256 + w;
        return new TimingOutput(base + start, data - 4, data - 2, data, data + 1,
            data + 2, data + 4, prefix.clock(), product.roundLowProduct());
    }

    private static boolean relativeBranch(ShortBuffer words, int index, int target, int condition) {
        int opcode = word(words, index);
        int displacement = (opcode >>> 4) & 0x7f;
        if (displacement >= 64) {
            displacement -= 128;
        }
        return (opcode & 0xf80f) == (0x5000 | condition) && index + 1 + displacement == target;
    }

    private static boolean outsideImage(int word, int base) {
        return word >= 0 && word < base;
    }

    private static boolean validCoarse(ShortBuffer words, int base, int offset) {
        if (!matches(words, offset, COARSE)) {
            return false;
        }
        int target = word(words, offset + 18) - base;
        // The helper may be a dispatch-table stub (CALL, RET) or a direct call.
        if (matches(words, target, 0x41c0, ANY, 0x4580)) {
            target = word(words, target + 1) - base;
        }
        return matches(words, target, 0x5e1d, 0x0009, 0x5e04, 0x3a80, 0x4580);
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
