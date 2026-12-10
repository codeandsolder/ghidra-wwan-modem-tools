package mtk_mddb.ghidra.gnss;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.util.Collection;
import java.util.List;
import java.util.Locale;

import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.opinion.AbstractProgramWrapperLoader;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.framework.store.LockException;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.lang.LanguageCompilerSpecPair;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.mem.MemoryConflictException;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.InvalidInputException;
import mtk_mddb.core.GnssDspFirmware;
import mtk_mddb.core.GnssCaptureAnalysis;
import mtk_mddb.core.GnssDspRoutines;
import mtk_mddb.core.GnssTimingAnalysis;
import mtk_mddb.core.GnssCarrierAnalysis;
import mtk_mddb.core.GnssFrontendAnalysis;
import mtk_mddb.core.GnssFrontendAccessAnalysis;
import mtk_mddb.core.GnssCorrelationAnalysis;
import mtk_mddb.core.GnssNavigationAnalysis;

/** Load a structurally identified standalone GNSS DSP container. */
public final class MtkGnssDspLoader extends AbstractProgramWrapperLoader {
    public static final String NAME = "MediaTek GNSS DSP (additive container)";
    public static final String LANGUAGE = "MTK_GNSS_TEAK:LE:16:default";
    private static final int MAX_CONTAINER_SIZE = 8 + 2 * 0xffff;

    @Override public String getName() {
        return NAME;
    }

    private static byte[] readContainer(ByteProvider provider) throws IOException {
        long size = provider.length();
        if (size < 20 || size > MAX_CONTAINER_SIZE) {
            return new byte[0];
        }
        return provider.readBytes(0, size);
    }

    @Override public Collection<LoadSpec> findSupportedLoadSpecs(ByteProvider provider) throws IOException {
        byte[] bytes = readContainer(provider);
        var images = GnssDspFirmware.scan(bytes);
        if (!images.isEmpty() && images.getFirst().offset() == 0
                && images.getFirst().byteLength() == bytes.length) {
            return List.of(new LoadSpec(this, 0,
                new LanguageCompilerSpecPair(LANGUAGE, "default"), true));
        }
        return List.of();
    }

    @Override protected void load(Program program, ImporterSettings settings)
            throws CancelledException, IOException {
        byte[] bytes = readContainer(settings.provider());
        try {
            var image = GnssDspFirmware.parse(bytes, 0);
            if (image.byteLength() != bytes.length || GnssDspFirmware.scan(bytes).stream().noneMatch(candidate -> candidate.offset() == 0)) {
                throw new IOException("Invalid standalone GNSS DSP container");
            }
            byte[] decoded = GnssDspFirmware.decode(bytes, 0);
            AddressSpace code = program.getAddressFactory().getAddressSpace("CODE");
            AddressSpace data = program.getAddressFactory().getAddressSpace("DATA");
            Address start = code.getAddress(2L * image.loadAddress());
            MemoryBlock block = program.getMemory().createInitializedBlock("GNSS_DSP_CODE", start,
                new ByteArrayInputStream(decoded), decoded.length, settings.monitor(), false);
            block.setRead(true);
            block.setWrite(false);
            block.setExecute(true);
            // Logical address space only: this is not an assertion that all addresses have RAM.
            MemoryBlock unknown = program.getMemory().createUninitializedBlock("DSP_DATA_UNCLASSIFIED",
                data.getAddress(0), 0x20000, false);
            unknown.setExecute(false);
            unknown.setComment("Logical DATA space; physical RAM, MMIO, and unmapped regions not yet classified.");
            program.getListing().setComment(start, CommentType.PLATE, String.format(Locale.ROOT,
                "MediaTek GNSS DSP: %d words, load 0x%04x, entry 0x%04x, additive key 0x%04x. "
                + "Provisional Teak ABI; resident ROM not included.",
                image.wordCount(), image.loadAddress(), image.entryAddress(), image.key()));
            var layout = GnssDspFirmware.bootLayout(bytes, 0);
            for (var vector : layout) {
                settings.monitor().checkCancelled();
                Address address = code.getAddress(2L * vector.address());
                labelEntry(program, address, vector.kind() + "_" + Integer.toHexString(vector.address()));
                if (vector.target() >= image.loadAddress()
                        && vector.target() < image.loadAddress() + image.wordCount()) {
                    Address target = code.getAddress(2L * vector.target());
                    program.getSymbolTable().addExternalEntryPoint(target);
                }
            }
            labelEntry(program, code.getAddress(2L * image.entryAddress()), "gnss_dsp_entry");
            var analysis = GnssDspRoutines.analyze(decoded, image.loadAddress());
            for (var match : analysis.routines()) {
                settings.monitor().checkCancelled();
                Address address = code.getAddress(2L * match.wordAddress());
                String name = "gnss_" + match.kind().name().toLowerCase(Locale.ROOT) + "_"
                    + Integer.toHexString(match.wordAddress());
                labelEntry(program, address, name);
                program.getListing().setComment(address, CommentType.PLATE,
                    "Matched complete relocation-independent GNSS DSP routine signature: " + match.kind());
            }
            for (var phase : analysis.bitPhaseLayouts()) {
                Address address = code.getAddress(2L * phase.wordAddress());
                program.getListing().setComment(address, CommentType.PLATE, String.format(Locale.ROOT,
                    "Navigation-bit alignment signature: %d logical contexts, first DATA page 0x%02x, "
                    + "stride 0x100 words, block repeat end CODE:0x%04x; arithmetic targets CODE:0x%04x/0x%04x. "
                    + "Physical correlator count and physical counter source unknown.",
                    phase.contextCount(), phase.firstPage(), phase.loopEndWord(),
                    phase.chipDivmodTarget(), phase.epochDivmodTarget()));
            }
            annotateCompensation(program, code, GnssCaptureAnalysis.analyze(decoded, image.loadAddress()));
            annotateTiming(program, code, GnssTimingAnalysis.analyze(decoded, image.loadAddress()));
            annotateCarrier(program, code, GnssCarrierAnalysis.analyze(decoded, image.loadAddress()));
            annotateFrontend(program, code, GnssFrontendAnalysis.analyze(decoded, image.loadAddress()));
            annotateFrontendAccess(program, code, GnssFrontendAccessAnalysis.analyze(decoded, image.loadAddress()));
            annotateCorrelation(program, code, GnssCorrelationAnalysis.analyze(decoded, image.loadAddress()));
            annotateNavigation(program, code, GnssNavigationAnalysis.analyze(decoded, image.loadAddress()));
        } catch (LockException | MemoryConflictException | AddressOverflowException
                | InvalidInputException | IllegalArgumentException e) {
            throw new IOException("Cannot import GNSS DSP container", e);
        }
    }

    private static void annotateCompensation(Program program, AddressSpace code,
            GnssCaptureAnalysis.Result compensation) throws InvalidInputException {
        for (var filter : compensation.filters()) {
            Address address = code.getAddress(2L * filter.codeWord());
            // This block is reached within the capture routine; do not seed a new function.
            program.getSymbolTable().createLabel(address, "gnss_capture_filter_" + Integer.toHexString(filter.codeWord()),
                SourceType.IMPORTED);
            program.getListing().setComment(address, CommentType.PLATE, String.format(Locale.ROOT,
                "Capture alpha-beta filter; raw DATA:%04x, position Q14 DATA:%04x, rate DATA:%04x, "
                + "gain index DATA:%04x, scratch DATA:%04x; seven gain pairs at CODE:%04x. "
                + "Physical capture input unclassified.",
                filter.rawCaptureWord(), filter.positionWord(), filter.rateWord(),
                filter.gainIndexWord(), filter.scratchWord(), filter.gainTableWord()));
            Address table = code.getAddress(2L * filter.gainTableWord());
            program.getSymbolTable().createLabel(table, "gnss_capture_gains_" + Integer.toHexString(filter.gainTableWord()),
                SourceType.IMPORTED);
        }
        for (var calibration : compensation.calibrations()) {
            Address address = code.getAddress(2L * calibration.codeWord());
            labelEntry(program, address, "gnss_capture_calibration_" + Integer.toHexString(calibration.codeWord()));
            program.getListing().setComment(address, CommentType.PLATE, String.format(Locale.ROOT,
                "Three-point piecewise-linear compensation curve; raw DATA:%04x, filtered DATA:%04x, "
                + "selection flag DATA:%04x, knot pairs at DATA:%04x. Raw threshold: %s. "
                + "The captured physical quantity is not established.",
                calibration.rawCaptureWord(), calibration.filteredStateWord(), calibration.selectionFlagWord(),
                calibration.firstKnotWord(), calibration.rawThreshold()));
        }
    }

    private static void annotateTiming(Program program, AddressSpace code,
            GnssTimingAnalysis.Result timing) throws InvalidInputException {
        for (var routine : timing.routines()) {
            Address address = code.getAddress(2L * routine.codeWord());
            labelEntry(program, address, "gnss_" + routine.kind().name().toLowerCase(Locale.ROOT)
                + "_" + Integer.toHexString(routine.codeWord()));
            program.getListing().setComment(address, CommentType.PLATE,
                "Matched complete software timing routine: " + routine.kind()
                + ". Software code phase is Q16 chips; physical timing resolution is unverified.");
        }
        for (var migration : timing.migrations()) {
            Address address = code.getAddress(2L * migration.codeWord());
            labelEntry(program, address, "gnss_context_migration_" + Integer.toHexString(migration.codeWord()));
            program.getListing().setComment(address, CommentType.PLATE, String.format(Locale.ROOT,
                "Context migration: %d blocks of %d words from DATA:%04x to pointer at DATA:%04x. "
                + "Saves/restores DATA:%04x; toggles DATA:%04x. Physical memory mapping unverified.",
                migration.blockCount(), migration.wordsPerBlock(), migration.sourceDataWord(),
                migration.destinationPointerWord(), migration.savedControlWord(), migration.migrationControlWord()));
        }
        for (var output : timing.timingOutputs()) {
            Address address = code.getAddress(2L * output.codeWord());
            labelEntry(program, address, "gnss_timing_output_" + Integer.toHexString(output.codeWord()));
            program.getListing().setComment(address, CommentType.PLATE, String.format(Locale.ROOT,
                "Receiver timing output: epoch matches DATA:%04x/%04x (low word first), offsets DATA:%04x/%04x, "
                + "width DATA:%04x, mode DATA:%04x. Programs DATA:5040/5041 (18-bit offset and control), "
                + "DATA:5042/5043 (32-bit duration). Clock calculation %s; physical clock and pin routing unverified.",
                output.firstEpochDataWord(), output.secondEpochDataWord(), output.firstPhaseDataWord(),
                output.secondPhaseDataWord(), output.widthCodeDataWord(), output.modeDataWord(), output.clock()));
        }
        for (var inference : timing.inferredRomServices()) {
            program.getListing().setComment(code.getAddress(2L * inference.callWord()), CommentType.EOL,
                String.format(Locale.ROOT, "Homologous call-chain inference: ROM:%04x %s (body not loaded)",
                    inference.romWord(), inference.kind()));
        }
    }

    private static void annotateCarrier(Program program, AddressSpace code,
            GnssCarrierAnalysis.Result carrier) throws InvalidInputException {
        for (var routine : carrier.routines()) {
            Address address = code.getAddress(2L * routine.codeWord());
            labelEntry(program, address, "gnss_" + routine.kind().name().toLowerCase(Locale.ROOT)
                + "_" + Integer.toHexString(routine.codeWord()));
            program.getListing().setComment(address, CommentType.PLATE,
                "Matched carrier tracking arithmetic: " + routine.kind()
                + ". Software frequency Q16 Hz, carrier phase Q32 cycles, code phase Q16 chips.");
        }
        for (var discriminator : carrier.discriminators()) {
            Address address = code.getAddress(2L * discriminator.codeWord());
            program.getSymbolTable().createLabel(address, "gnss_phase_discriminator_"
                + Integer.toHexString(discriminator.codeWord()), SourceType.IMPORTED);
            program.getListing().setComment(address, CommentType.PLATE, String.format(Locale.ROOT,
                "Carrier phase discriminator block: PAGE:%02x/%02x I/Q inputs, PAGE:%02x modulo-pi angle, "
                + "PAGE:%02x phase difference, Q13 radians in 3-degree steps. "
                + "15 thresholds at CODE:%04x copied to DATA:%04x.",
                discriminator.iOffset(), discriminator.qOffset(), discriminator.angleOffset(),
                discriminator.deltaOffset(), discriminator.tableCodeWord(), discriminator.tableDataWord()));
        }
        for (var inference : carrier.inferredRomServices()) {
            program.getListing().setComment(code.getAddress(2L * inference.callWord()), CommentType.EOL,
                String.format(Locale.ROOT, "Homologous call-chain inference: ROM:%04x %s (body not loaded)",
                    inference.romWord(), inference.role()));
        }
    }

    private static void annotateFrontend(Program program, AddressSpace code,
            List<GnssFrontendAnalysis.HistogramVote> votes) throws InvalidInputException {
        for (var vote : votes) {
            Address address = code.getAddress(2L * vote.codeWord());
            program.getSymbolTable().createLabel(address, "gnss_frontend_histogram_vote_"
                + Integer.toHexString(vote.codeWord()), SourceType.IMPORTED);
            program.getListing().setComment(address, CommentType.PLATE, String.format(Locale.ROOT,
                "Counter sum DATA:%s; gain feedback votes against PAGE:%02x +/- PAGE:%02x and PAGE:%02x. "
                + "Complementary counters: %s, threshold offset: %s. Physical ADC width and signal routing unknown.",
                hexWords(vote.counterWords()), vote.centerOffset(), vote.firstMarginOffset(),
                vote.secondMarginOffset(), hexWords(vote.complementaryCounterWords()),
                vote.complementaryLimitOffset() == null ? "none" : Integer.toHexString(vote.complementaryLimitOffset())));
        }
    }

    private static void annotateFrontendAccess(Program program, AddressSpace code,
            GnssFrontendAccessAnalysis.Result access) throws InvalidInputException {
        for (var port : access.indirectPorts()) {
            int bits = port.readDataWords().size() * 16;
            Address read = code.getAddress(2L * port.readCodeWord());
            Address write = code.getAddress(2L * port.writeCodeWord());
            labelEntry(program, read, "gnss_indirect_read_" + bits + "_" + Integer.toHexString(port.readCodeWord()));
            labelEntry(program, write, "gnss_indirect_write_" + bits + "_" + Integer.toHexString(port.writeCodeWord()));
            String protocol = String.format(Locale.ROOT,
                "Indirect control register port: command DATA:%04x, busy DATA:%04x mask %04x, "
                + "timeout %d, fault DATA:%04x mask %04x. Physical RF address map unverified.",
                port.commandDataWord(), port.poll().statusDataWord(), port.poll().busyMask(),
                port.poll().timeoutIterations(), port.poll().faultDataWord(), port.poll().faultMask());
            program.getListing().setComment(read, CommentType.PLATE, protocol + String.format(Locale.ROOT,
                " Read prefix %04x, trigger DATA:%04x, result DATA:%s.",
                port.readPrefix(), port.readTriggerDataWord(), hexWords(port.readDataWords())));
            program.getListing().setComment(write, CommentType.PLATE, protocol + String.format(Locale.ROOT,
                " Write prefix %04x, data DATA:%s.", port.writePrefix(), hexWords(port.writeDataWords())));
        }
        for (var selector : access.selectors()) {
            Address address = code.getAddress(2L * selector.codeWord());
            labelEntry(program, address, "gnss_result_selector_" + Integer.toHexString(selector.codeWord()));
            program.getListing().setComment(address, CommentType.PLATE, String.format(Locale.ROOT,
                "Indexed receiver-result selector from group PAGE:%02x and index r2. Callers write DATA:%04x. "
                + "Group-four remap: %s. Physical tap meanings unverified.",
                selector.groupOffset(), selector.selectorDataWord(), selector.groupFourRemap()));
        }
    }

    private static void annotateCorrelation(Program program, AddressSpace code,
            GnssCorrelationAnalysis.Result correlation) throws InvalidInputException {
        for (var blend : correlation.blends()) {
            Address address = code.getAddress(2L * blend.codeWord());
            labelEntry(program, address, "gnss_correlation_blend_" + Integer.toHexString(blend.codeWord()));
            program.getListing().setComment(address, CommentType.PLATE, String.format(Locale.ROOT,
                "Code-phase-dependent signed correlation correction. PAGE:%02x controls 512/1024 denominator "
                + "with mask %04x; phase PAGE:%02x; PAGE:%02x mask %04x selects input or difference.",
                blend.signalFlagsOffset(), blend.signalMask(), blend.phaseOffset(), blend.modeOffset(), blend.modeMask()));
        }
        for (var peak : correlation.peakCorrections()) {
            Address address = code.getAddress(2L * peak.codeWord());
            program.getSymbolTable().createLabel(address, "gnss_correlation_peak_correction_"
                + Integer.toHexString(peak.codeWord()), SourceType.IMPORTED);
            program.getListing().setComment(address, CommentType.PLATE, String.format(Locale.ROOT,
                "Seven-bin peak correction block: results DATA:%04x, center index 3+PAGE:%02x, "
                + "background PAGE:%02x, noise threshold DATA:%04x, phase step PAGE:%02x, accumulator PAGE:%02x. "
                + "Physical tap spacing unverified.",
                peak.resultDataWord(), peak.centerIndexOffset(), peak.backgroundOffset(), peak.thresholdDataWord(),
                peak.phaseStepOffset(), peak.phaseAccumulatorOffset()));
        }
    }

    private static void annotateNavigation(Program program, AddressSpace code,
            GnssNavigationAnalysis.Result navigation) throws InvalidInputException {
        for (var transpose : navigation.deinterleavers()) {
            Address address = code.getAddress(2L * transpose.codeWord());
            labelEntry(program, address, "gnss_inav_deinterleave_" + Integer.toHexString(transpose.codeWord()));
            program.getListing().setComment(address, CommentType.PLATE, String.format(Locale.ROOT,
                "Galileo I/NAV-compatible soft-symbol transpose: 240 four-bit symbols, 30 columns, eight rows. "
                + "Input DATA:%04x, output DATA:%04x, each indexed by PAGE:%02x times 60 words.",
                transpose.inputDataWord(), transpose.outputDataWord(), transpose.channelOffset()));
        }
        for (var call : navigation.inferredDecoderCalls()) {
            program.getListing().setComment(code.getAddress(2L * call.callWord()), CommentType.EOL,
                String.format(Locale.ROOT, "Candidate resident Viterbi step ROM:%04x: input DATA:%04x, "
                    + "64 metric words at %04x, 128 companion words at %04x, state at %04x. ROM body not loaded.",
                    call.targetWord(),call.inputDataWord(),call.metricDataWord(),
                    call.candidateSurvivorDataWord(),call.stateDataWord()));
        }
    }

    private static String hexWords(List<Integer> words) {
        return String.join("/", words.stream().map(Integer::toHexString).toList());
    }

    private static void labelEntry(Program program, Address address, String name) throws InvalidInputException {
        program.getSymbolTable().createLabel(address, name, SourceType.IMPORTED);
        program.getSymbolTable().addExternalEntryPoint(address);
    }
}
