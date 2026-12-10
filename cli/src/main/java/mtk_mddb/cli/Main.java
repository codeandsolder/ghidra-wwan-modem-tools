package mtk_mddb.cli;

import java.io.IOException;
import java.io.PrintStream;
import java.io.RandomAccessFile;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

import com.google.gson.FieldNamingPolicy;
import com.google.gson.GsonBuilder;
import mtk_mddb.core.ConnacFirmware;
import mtk_mddb.core.EdbArchive;
import mtk_mddb.core.DbmdxFirmware;
import mtk_mddb.core.DbmdxFilters;
import mtk_mddb.core.DbmdxArithmetic;
import mtk_mddb.core.DbmdxOperands;
import mtk_mddb.core.DbmdxRegisterAccess;
import mtk_mddb.core.FmAsipFirmware;
import mtk_mddb.core.GnssDspFirmware;
import mtk_mddb.core.GnssCaptureAnalysis;
import mtk_mddb.core.GnssDspRoutines;
import mtk_mddb.core.GnssTimingAnalysis;
import mtk_mddb.core.GnssCarrierAnalysis;
import mtk_mddb.core.GnssFrontendAnalysis;
import mtk_mddb.core.GnssFrontendAccessAnalysis;
import mtk_mddb.core.GnssCorrelationAnalysis;
import mtk_mddb.core.GnssNavigationAnalysis;
import mtk_mddb.core.MddbDatabase;
import mtk_mddb.core.ModemDspFirmware;
import mtk_mddb.core.Mips16References;
import mtk_mddb.core.LegacyLted;
import mtk_mddb.core.MddbSearchResult;
import mtk_mddb.core.MtkTvPackage;
import mtk_mddb.core.UsipSharedAccessors;
import mtk_mddb.core.UsipControlFlow;
import mtk_mddb.core.UsipResidentSymbols;
import mtk_mddb.core.UsipDiagnosticForms;
import org.rocksdb.RocksDBException;

/** Standalone entry point for the same decoder and database used by Ghidra. */
public final class Main {
    private static final String MODEM_DSP_FLOW = "modem-dsp-flow";
    private static final String USAGE = """
        Usage:
          mtk-mddb extract <input.EDB> -o <new-output-directory> [--keep-datai]
          mtk-mddb tv-pkg <firmware.pkg>
          mtk-mddb tv-extract <firmware.pkg> <entry-index> <new-output-file>
          mtk-mddb connac <ram|wifi-patch|bt-patch> <firmware.bin>
          mtk-mddb dbmdx-info <image.bin>
          mtk-mddb dbmdx-rechecksum <image.bin> <new-image.bin>
          mtk-mddb dbmdx-sinc5 <even-averaging-factor>
          mtk-mddb fm-asip <image.bin> <execution-word-address|coefficients>
          mtk-mddb gnss-dsp <container-or-library>
          mtk-mddb gnss-dsp-extract <container-or-library> <file-offset> <new-output-file>
          mtk-mddb modem-dsp <md1dsp>
          mtk-mddb modem-dsp-extract <md1dsp> <USIP|RAKE|SCQ16> <index> <new-output-file>
          mtk-mddb modem-dsp-vectors <md1dsp> <0|1>
          mtk-mddb modem-dsp-accessors <md1dsp> <0|1>
          mtk-mddb modem-dsp-flow <md1dsp> <0|1> [dsp-symbols.txt]
          mtk-mddb modem-dsp-diagnostics <md1dsp> <0|1>
          mtk-mddb mips16-refs <image> <file-start> <file-end> <virtual-start> <le|be> <jal|jalx|lui> <value>
          mtk-mddb lted-info <input.EDB|DATAA.bin>
          mtk-mddb lted-query <input.EDB|DATAA.bin> <text> [limit]
          mtk-mddb lted-traces <input.EDB|DATAA.bin> <text> [limit]
          mtk-mddb lted-extract <input.EDB> <new-DATAA.bin>
          mtk-mddb query <input.EDB|extracted-db> <text> [--cf <name>]... [--limit N] [--context N]
        """;

    private Main() {}

    public static void main(String[] args) {
        int status = run(args, System.out, System.err);
        if (status != 0) {
            System.exit(status);
        }
    }

    static int run(String[] args, PrintStream out, PrintStream err) {
        if (args.length == 0 || "--help".equals(args[0]) || "-h".equals(args[0])) {
            out.print(USAGE);
            return args.length == 0 ? 2 : 0;
        }
        try {
            return switch (args[0]) {
                case "extract" -> extract(args, out);
                case "lted-info", "lted-query", "lted-traces", "lted-extract" -> legacyLted(args, out);
                case "query" -> query(args, out);
                case "connac" -> connac(args, out);
                case "dbmdx-info", "dbmdx-rechecksum" -> dbmdx(args, out);
                case "dbmdx-sinc5" -> dbmdxSinc5(args, out);
                case "mips16-refs" -> mips16References(args, out);
                case "gnss-dsp" -> gnssDsp(args, out);
                case "modem-dsp", "modem-dsp-extract", "modem-dsp-vectors",
                    "modem-dsp-accessors", MODEM_DSP_FLOW, "modem-dsp-diagnostics" -> modemDsp(args, out);
                case "gnss-dsp-extract" -> gnssDspExtract(args, out);
                case "tv-pkg" -> tvPkg(args, out);
                case "tv-extract" -> tvExtract(args, out);
                case "fm-asip" -> fmAsip(args, out);
                default -> throw new IllegalArgumentException("Unknown command: " + args[0]);
            };
        } catch (IllegalArgumentException e) {
            err.println(e.getMessage());
            err.print(USAGE);
            return 2;
        } catch (IOException | RocksDBException e) {
            err.println(e.getMessage());
            return 1;
        }
    }

    private static int mips16References(String[] args, PrintStream out) throws IOException {
        if (args.length != 8) {
            throw new IllegalArgumentException("Expected image, file range, virtual start, byte order, kind and value");
        }
        ByteOrder order = switch (args[5]) {
            case "le" -> ByteOrder.LITTLE_ENDIAN;
            case "be" -> ByteOrder.BIG_ENDIAN;
            default -> throw new IllegalArgumentException("Expected le or be");
        };
        var kind = Mips16References.Kind.valueOf(args[6].toUpperCase(Locale.ROOT));
        var result = Mips16References.find(Files.readAllBytes(Path.of(args[1])),
            Integer.decode(args[2]), Integer.decode(args[3]), Long.decode(args[4]),
            order, kind, Long.decode(args[7]));
        out.println(new GsonBuilder().setFieldNamingPolicy(FieldNamingPolicy.LOWER_CASE_WITH_UNDERSCORES)
            .setPrettyPrinting().create().toJson(result));
        return 0;
    }

    private static int legacyLted(String[] args, PrintStream out) throws IOException {
        String command = args[0];
        if (("lted-info".equals(command) && args.length != 2)
                || ("lted-extract".equals(command) && args.length != 3)
                || (("lted-query".equals(command) || "lted-traces".equals(command))
                    && (args.length < 3 || args.length > 4))) {
            throw new IllegalArgumentException("Invalid LTED command arguments");
        }
        var database = LegacyLted.open(Path.of(args[1]));
        if ("lted-extract".equals(command)) {
            Files.write(Path.of(args[2]), database.data(), StandardOpenOption.CREATE_NEW,
                StandardOpenOption.WRITE);
            out.println("Extracted LTED DATAA to " + args[2]);
            return 0;
        }
        var result = switch (command) {
            case "lted-info" -> database.sections();
            case "lted-traces" -> database.traces(args[2], args.length == 4 ? Integer.parseInt(args[3]) : 100);
            default -> database.query(args[2], args.length == 4 ? Integer.parseInt(args[3]) : 100);
        };
        out.println(new GsonBuilder().setFieldNamingPolicy(FieldNamingPolicy.LOWER_CASE_WITH_UNDERSCORES)
            .setPrettyPrinting().create().toJson(result));
        return 0;
    }

    private static MtkTvPackage.Reader tvReader(RandomAccessFile file) {
        return (offset, length) -> {
            byte[] data = new byte[length];
            file.seek(offset);
            file.readFully(data);
            return data;
        };
    }

    private static int tvPkg(String[] args, PrintStream out) throws IOException {
        if (args.length != 2) {
            throw new IllegalArgumentException("Expected firmware path");
        }
        try (RandomAccessFile file = new RandomAccessFile(args[1], "r")) {
            var entries = MtkTvPackage.parse(tvReader(file), file.length());
            out.println(new GsonBuilder().setFieldNamingPolicy(FieldNamingPolicy.LOWER_CASE_WITH_UNDERSCORES)
                .setPrettyPrinting().create().toJson(entries));
        }
        return 0;
    }

    private static int tvExtract(String[] args, PrintStream out) throws IOException {
        if (args.length != 4) {
            throw new IllegalArgumentException("Expected firmware path, entry index and output path");
        }
        int index = Integer.parseInt(args[2]);
        Path target = Path.of(args[3]);
        try (RandomAccessFile file = new RandomAccessFile(args[1], "r")) {
            var reader = tvReader(file);
            var entries = MtkTvPackage.parse(reader, file.length());
            if (index < 0 || index >= entries.size()) {
                throw new IllegalArgumentException("Entry index out of range");
            }
            var entry = entries.get(index);
            var payload = MtkTvPackage.plainPayload(reader, entry);
            var layout = entry.compressed() ? MtkTvPackage.segments(reader, payload) : null;
            if (layout != null && !layout.supported()) {
                throw new IOException("Unsupported compression segment; preserve the raw record instead");
            }
            boolean created = false;
            boolean complete = false;
            try {
                try (var stream = Files.newOutputStream(target, StandardOpenOption.CREATE_NEW,
                        StandardOpenOption.WRITE)) {
                    created = true;
                    if (layout == null) {
                        long pos = 0;
                        while (pos < payload.size()) {
                            int count = (int) Math.min(1 << 20, payload.size() - pos);
                            stream.write(reader.read(payload.offset() + pos, count));
                            pos += count;
                        }
                    } else {
                        MtkTvPackage.writeDecoded(reader, layout, stream);
                    }
                }
                complete = true;
            } finally {
                if (created && !complete) {
                    Files.deleteIfExists(target);
                }
            }
            out.printf(Locale.ROOT, "%s: %d bytes -> %s%n", entry.name(), Files.size(target), target);
        }
        return 0;
    }

    private static int modemDsp(String[] args, PrintStream out) throws IOException {
        int count = switch (args[0]) {
            case "modem-dsp-extract" -> 5;
            case "modem-dsp-vectors", "modem-dsp-accessors", MODEM_DSP_FLOW, "modem-dsp-diagnostics" -> 3;
            default -> 2;
        };
        boolean correlate = MODEM_DSP_FLOW.equals(args[0]) && args.length == 4;
        if (args.length != count && !correlate) {
            throw new IllegalArgumentException("Invalid modem DSP command arguments");
        }
        byte[] source = Files.readAllBytes(Path.of(args[1]));
        var layout = ModemDspFirmware.parse(source);
        if ("modem-dsp-extract".equals(args[0])) {
            byte[] data = ModemDspFirmware.extract(source, layout, args[2],
                Integer.decode(args[3]), true);
            Files.write(Path.of(args[4]), data, StandardOpenOption.CREATE_NEW,
                StandardOpenOption.WRITE);
            out.printf(Locale.ROOT, "%d logical bytes -> %s%n", data.length, args[4]);
            return 0;
        }
        Object result = layout;
        if (count == 3) {
            int core = Integer.parseInt(args[2]);
            if (core < 0 || core > 1) {
                throw new IllegalArgumentException("USIP resident index must be 0 or 1");
            }
            byte[] resident = ModemDspFirmware.extract(source, layout, "USIP", core, false);
            result = switch (args[0]) {
                case "modem-dsp-vectors" -> ModemDspFirmware.usipVectors(resident);
                case "modem-dsp-accessors" -> UsipSharedAccessors.scan(resident);
                case MODEM_DSP_FLOW -> {
                    if (correlate) {
                        try (var reader = Files.newBufferedReader(Path.of(args[3]))) {
                            var symbols = UsipResidentSymbols.read(reader, core, resident.length);
                            if (symbols.isEmpty()) {
                                throw new IllegalArgumentException("No matching resident USIP symbols");
                            }
                            yield UsipControlFlow.correlate(resident, symbols);
                        }
                    }
                    yield UsipControlFlow.scan(resident);
                }
                case "modem-dsp-diagnostics" -> UsipDiagnosticForms.scan(resident);
                default -> throw new IllegalArgumentException("Invalid USIP command");
            };
        }
        out.println(new GsonBuilder().setFieldNamingPolicy(FieldNamingPolicy.LOWER_CASE_WITH_UNDERSCORES)
            .setPrettyPrinting().create().toJson(result));
        return 0;
    }

    private record GnssImageSummary(int offset, int wordCount, int loadAddress, int entryAddress, int key,
            List<GnssDspRoutines.Match> routines, List<GnssDspRoutines.BitPhaseLayout> bitPhaseLayouts,
            GnssCaptureAnalysis.Result oscillatorCompensation, GnssTimingAnalysis.Result timing,
            GnssCarrierAnalysis.Result carrierTracking, List<GnssFrontendAnalysis.HistogramVote> frontendVotes,
            GnssFrontendAccessAnalysis.Result frontendAccess, GnssCorrelationAnalysis.Result correlation,
            GnssNavigationAnalysis.Result navigation) {}

    private static int gnssDsp(String[] args, PrintStream out) throws IOException {
        if (args.length != 2) {
            throw new IllegalArgumentException("Expected GNSS DSP container or library path");
        }
        byte[] source = Files.readAllBytes(Path.of(args[1]));
        var images = new ArrayList<GnssImageSummary>();
        for (var image : GnssDspFirmware.scan(source)) {
            byte[] decoded = GnssDspFirmware.decode(source, image.offset());
            var analysis = GnssDspRoutines.analyze(decoded, image.loadAddress());
            images.add(new GnssImageSummary(image.offset(), image.wordCount(), image.loadAddress(),
                image.entryAddress(), image.key(), analysis.routines(), analysis.bitPhaseLayouts(),
                GnssCaptureAnalysis.analyze(decoded, image.loadAddress()),
                GnssTimingAnalysis.analyze(decoded, image.loadAddress()),
                GnssCarrierAnalysis.analyze(decoded, image.loadAddress()),
                GnssFrontendAnalysis.analyze(decoded, image.loadAddress()),
                GnssFrontendAccessAnalysis.analyze(decoded, image.loadAddress()),
                GnssCorrelationAnalysis.analyze(decoded, image.loadAddress()),
                GnssNavigationAnalysis.analyze(decoded, image.loadAddress())));
        }
        out.println(new GsonBuilder().setFieldNamingPolicy(FieldNamingPolicy.LOWER_CASE_WITH_UNDERSCORES)
            .setPrettyPrinting().create().toJson(images));
        return 0;
    }

    private static int gnssDspExtract(String[] args, PrintStream out) throws IOException {
        if (args.length != 4) {
            throw new IllegalArgumentException("Expected input path, file offset and output path");
        }
        byte[] source = Files.readAllBytes(Path.of(args[1]));
        int offset = Integer.decode(args[2]);
        var image = GnssDspFirmware.parse(source, offset);
        byte[] decoded = GnssDspFirmware.decode(source, offset);
        Files.write(Path.of(args[3]), decoded, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
        out.printf(Locale.ROOT, "%d words, load 0x%04x, entry 0x%04x -> %s%n",
            image.wordCount(), image.loadAddress(), image.entryAddress(), args[3]);
        return 0;
    }

    private static int dbmdxSinc5(String[] args, PrintStream out) {
        if (args.length != 2) {
            throw new IllegalArgumentException("Expected an even FIR averaging factor");
        }
        int factor = Integer.decode(args[1]);
        var half = DbmdxFilters.generateSinc5Half(factor);
        out.println(new GsonBuilder().setPrettyPrinting().create().toJson(java.util.Map.of(
            "averaging_factor", factor, "full_taps", 2 * half.size(),
            "half_coefficients", half, "normalization", DbmdxFilters.normalization(half))));
        return 0;
    }

    private static int dbmdx(String[] args, PrintStream out) throws IOException {
        boolean repair = "dbmdx-rechecksum".equals(args[0]);
        if (args.length != (repair ? 3 : 2)) {
            throw new IllegalArgumentException("Invalid DBMDx arguments");
        }
        byte[] source = Files.readAllBytes(Path.of(args[1]));
        if (repair) {
            Files.write(Path.of(args[2]), DbmdxFirmware.repairChecksum(source),
                StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
            out.println("Recomputed DBMDx checksum: " + args[2]);
            return 0;
        }
        var image = DbmdxFirmware.parse(source);
        long resetWord = DbmdxFirmware.resetTarget(source, image);
        var arithmetic = DbmdxArithmetic.inspect(source, image);
        var imageReport = java.util.Map.of("segments", image.segments(), "checksum_hex", image.checksumHex());
        var report = java.util.Map.of("image", imageReport, "reset_word", resetWord,
            "candidate_branches", DbmdxFirmware.branchCandidates(source, image),
            "candidate_immediates", DbmdxFirmware.immediateCandidates(source, image),
            "diagnostic_banks", DbmdxFirmware.diagnosticBanks(source, image),
            "sar_filters", DbmdxFilters.inspect(source, image),
            "register_accesses", DbmdxRegisterAccess.inspect(source, image),
            "arithmetic", arithmetic, "operands", DbmdxOperands.inspect(source, image, arithmetic));
        out.println(new GsonBuilder().setFieldNamingPolicy(FieldNamingPolicy.LOWER_CASE_WITH_UNDERSCORES)
            .setPrettyPrinting().create().toJson(report));
        return 0;
    }

    private static int fmAsip(String[] args, PrintStream out) throws IOException {
        if (args.length != 3) {
            throw new IllegalArgumentException("Expected FM image and execution address or coefficients");
        }
        var image = FmAsipFirmware.parse(Files.readAllBytes(Path.of(args[1])));
        var report = "coefficients".equals(args[2])
            ? FmAsipFirmware.coefficients(image)
            : FmAsipFirmware.analyze(image, Integer.decode(args[2]));
        out.println(new GsonBuilder().setFieldNamingPolicy(FieldNamingPolicy.LOWER_CASE_WITH_UNDERSCORES)
            .setPrettyPrinting().create().toJson(report));
        return 0;
    }

    private static int connac(String[] args, PrintStream out) throws IOException {
        if (args.length != 3) {
            throw new IllegalArgumentException("Expected format and firmware path");
        }
        var format = ConnacFirmware.Format.valueOf(args[1].replace('-', '_').toUpperCase(Locale.ROOT));
        var image = ConnacFirmware.parse(Files.readAllBytes(Path.of(args[2])), format);
        out.println(new GsonBuilder().setFieldNamingPolicy(FieldNamingPolicy.LOWER_CASE_WITH_UNDERSCORES)
            .setPrettyPrinting().create().toJson(image));
        return 0;
    }

    private static int extract(String[] args, PrintStream out) throws IOException {
        if (args.length < 2) {
            throw new IllegalArgumentException("Missing input EDB");
        }
        Path input = Path.of(args[1]);
        Path output = null;
        boolean keepDataI = false;
        int i = 2;
        while (i < args.length) {
            switch (args[i]) {
                case "-o", "--output" -> {
                    if (output != null) {
                        throw new IllegalArgumentException("Output specified more than once");
                    }
                    output = Path.of(value(args, i));
                    i++;
                }
                case "--keep-datai" -> keepDataI = true;
                default -> throw new IllegalArgumentException("Unknown option: " + args[i]);
            }
            i++;
        }
        if (output == null) {
            throw new IllegalArgumentException("Missing -o output directory");
        }
        EdbArchive.Manifest manifest = EdbArchive.extract(input, output, keepDataI);
        var gson = new GsonBuilder().setFieldNamingPolicy(FieldNamingPolicy.LOWER_CASE_WITH_UNDERSCORES)
            .setPrettyPrinting().disableHtmlEscaping().create();
        Files.writeString(output.resolve("manifest.json"), gson.toJson(manifest) + System.lineSeparator(),
            StandardCharsets.UTF_8);
        out.println("extracted " + manifest.rocksdbFiles().size() + " RocksDB files to " + output.resolve("rocksdb"));
        for (EdbArchive.SectionManifest section : manifest.sections()) {
            out.printf(Locale.ROOT, "%s: %d -> %d bytes%n", section.name(), section.compressedSize(),
                section.uncompressedSize());
        }
        out.println("DATAA: " + manifest.dataaSize() + " bytes -> " + output.resolve(EdbArchive.DATAA_FILE));
        return 0;
    }

    private static int query(String[] args, PrintStream out) throws IOException, RocksDBException {
        if (args.length < 3 || args[2].isEmpty()) {
            throw new IllegalArgumentException("Missing source or nonempty query text");
        }
        List<String> families = new ArrayList<>();
        int limit = 50;
        int context = 96;
        int i = 3;
        while (i < args.length) {
            switch (args[i]) {
                case "--cf" -> families.add(value(args, i));
                case "--limit" -> limit = Integer.parseInt(value(args, i));
                case "--context" -> context = Integer.parseInt(value(args, i));
                default -> throw new IllegalArgumentException("Unknown option: " + args[i]);
            }
            i += 2;
        }
        if (limit <= 0 || context < 0) {
            throw new IllegalArgumentException("--limit must be positive and --context nonnegative");
        }
        int needleLength = args[2].getBytes(StandardCharsets.UTF_8).length;
        try (MddbDatabase db = MddbDatabase.open(Path.of(args[1]))) {
            List<MddbSearchResult> matches = db.search(args[2], families, limit);
            for (MddbSearchResult match : matches) {
                out.printf(Locale.ROOT, "cf=%s field=%s key=%s offset=0x%x len=%d%n",
                    match.columnFamily(), match.field(), match.keyHex(), match.offset(), match.valueLength());
                out.println(MddbDatabase.renderContext(match, context, needleLength));
                out.println();
            }
            out.println("matches_shown=" + matches.size() + (matches.size() >= limit ? " (limit reached)" : ""));
        }
        return 0;
    }

    private static String value(String[] args, int index) {
        if (index >= args.length - 1) {
            throw new IllegalArgumentException("Missing value for " + args[index]);
        }
        return args[index + 1];
    }
}
