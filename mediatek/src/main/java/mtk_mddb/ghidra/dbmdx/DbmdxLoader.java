package mtk_mddb.ghidra.dbmdx;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.util.Collection;
import java.util.List;

import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.opinion.AbstractProgramWrapperLoader;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.framework.store.LockException;
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.lang.LanguageCompilerSpecPair;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryConflictException;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;
import mtk_mddb.core.DbmdxFilters;
import mtk_mddb.core.DbmdxArithmetic;
import mtk_mddb.core.DbmdxOperands;
import mtk_mddb.core.DbmdxFirmware;
import mtk_mddb.core.DbmdxRegisterAccess;

/** Maps a verified DBMDx boot stream without assigning unverified DSP opcodes. */
public final class DbmdxLoader extends AbstractProgramWrapperLoader {
    private static final String NAME = "DSP Group DBMDx word-addressed boot stream";
    private static final String PMEM = "PMEM";
    private static final String DMEM = "DMEM";
    private static final String LANGUAGE = "DSPG_DBMDX:LE:32:wordmap";

    @Override public String getName() {
        return NAME;
    }

    private static byte[] read(ByteProvider provider) throws IOException {
        long length = provider.length();
        if (length < 16 || length > 32L * 1024 * 1024
                || Byte.toUnsignedInt(provider.readByte(0)) != 0x5a) {
            return new byte[0];
        }
        return provider.readBytes(0, length);
    }

    @Override public Collection<LoadSpec> findSupportedLoadSpecs(ByteProvider provider) throws IOException {
        try {
            byte[] bytes = read(provider);
            DbmdxFirmware.resetTarget(bytes, DbmdxFirmware.parse(bytes));
            return List.of(new LoadSpec(this, 0, new LanguageCompilerSpecPair(LANGUAGE, "default"), true));
        } catch (IllegalArgumentException e) {
            return List.of();
        }
    }

    @Override protected void load(Program program, ImporterSettings settings)
            throws IOException, CancelledException {
        try {
            byte[] bytes = read(settings.provider());
            var image = DbmdxFirmware.parse(bytes);
            long reset = DbmdxFirmware.resetTarget(bytes, image);
            var pm = program.getAddressFactory().getAddressSpace(PMEM);
            var dm = program.getAddressFactory().getAddressSpace(DMEM);
            for (var segment : image.segments()) {
                settings.monitor().checkCancelled();
                boolean code = segment.space() == DbmdxFirmware.Space.PROGRAM;
                var space = code ? pm : dm;
                // Ghidra address offsets are bytes, displayed in word units.
                var start = space.getAddress(segment.wordAddress(), true);
                byte[] contents = DbmdxFirmware.extract(bytes, segment);
                var block = program.getMemory().createInitializedBlock(
                    space.getName() + "_" + Long.toHexString(segment.wordAddress()), start,
                    new ByteArrayInputStream(contents), contents.length, settings.monitor(), false);
                block.setRead(true);
                block.setWrite(!code);
                block.setExecute(false);
                block.setComment("DBMDx " + segment.wordCount() + " words; source offset 0x"
                    + Integer.toHexString(segment.fileOffset()) + "; partial ISA only, autoanalysis disabled");
            }
            for (var bank : DbmdxFirmware.diagnosticBanks(bytes, image)) {
                settings.monitor().checkCancelled();
                var address = pm.getAddress(bank.sourceWord(), true);
                var nameAddress = dm.getAddress(bank.nameWord(), true);
                program.getReferenceManager().addMemoryReference(address, nameAddress,
                    RefType.DATA, SourceType.IMPORTED, 0);
                program.getListing().setComment(address, CommentType.PRE,
                    "Register dump " + bank.bus() + " " + bank.name() + " base 0x"
                        + Long.toHexString(bank.base()) + ", limit argument 0x"
                        + Integer.toHexString(bank.dumpLimit()));
            }
            annotateFilters(program, DbmdxFilters.inspect(bytes, image), settings.monitor());
            annotateAccesses(program, DbmdxRegisterAccess.inspect(bytes, image), settings.monitor());
            var arithmetic = DbmdxArithmetic.inspect(bytes, image);
            annotateVariables(program, arithmetic, settings.monitor());
            annotateMasks(program, arithmetic, settings.monitor());
            annotateCallOperands(program, DbmdxOperands.inspect(bytes, image, arithmetic), settings.monitor());
            var vector = pm.getAddress(0, true);
            var target = pm.getAddress(reset, true);
            program.getSymbolTable().createLabel(vector, "reset_vector", SourceType.IMPORTED);
            program.getSymbolTable().createLabel(target, "reset_target", SourceType.IMPORTED);
            program.getReferenceManager().addMemoryReference(vector, target,
                RefType.UNCONDITIONAL_JUMP, SourceType.IMPORTED, 0);
            program.getListing().setComment(vector, CommentType.PLATE,
                "DBMDx boot stream; checksum bytes " + image.checksumHex()
                    + " (verified additive checksum); PMEM and DMEM are word-addressed. Partial control-flow decoder; no auto-disassembly.");
        } catch (IllegalArgumentException | AddressOverflowException | LockException
                | MemoryConflictException | InvalidInputException e) {
            throw new IOException("Cannot map DBMDx boot stream", e);
        }
    }

    private static void annotateFilters(Program program, DbmdxFilters.Report report, TaskMonitor monitor)
            throws CancelledException, InvalidInputException {
        var dm = program.getAddressFactory().getAddressSpace(DMEM);
        var pm = program.getAddressFactory().getAddressSpace(PMEM);
        var symbols = program.getSymbolTable();
        var refs = program.getReferenceManager();
        var listing = program.getListing();
        for (var config : report.configurations()) {
            monitor.checkCancelled();
            long word = config.descriptorWord();
            var descriptor = dm.getAddress(word, true);
            symbols.createLabel(descriptor, "sar_filter_" + Long.toHexString(word), SourceType.IMPORTED);
            refs.addMemoryReference(dm.getAddress(word + 6, true), dm.getAddress(config.firWord(), true),
                RefType.DATA, SourceType.IMPORTED, 0);
            refs.addMemoryReference(dm.getAddress(word + 8, true), dm.getAddress(config.iirWord(), true),
                RefType.DATA, SourceType.IMPORTED, 0);
            listing.setComment(descriptor, CommentType.PRE, "SAR filter descriptor; "
                + config.firHalf().size() * 2 + " symmetric FIR taps, sinc5 factor "
                + config.sinc5Factor() + "; candidate decimation "
                + config.decimation().firFactor() + " x " + config.decimation().iirFactor()
                + "; 4 biquads, normalization 0x"
                + Long.toHexString(config.storedNormalization()) + " (computed 0x"
                + Long.toHexString(config.computedNormalization()) + ")");
        }
        for (var table : report.tables()) {
            monitor.checkCancelled();
            symbols.createLabel(dm.getAddress(table.pointerWord(), true),
                "sar_filter_table_" + Long.toHexString(table.pointerWord()), SourceType.IMPORTED);
            for (int i = 0; i < table.descriptorWords().size(); i++) {
                refs.addMemoryReference(dm.getAddress(table.pointerWord() + 2L * i, true),
                    dm.getAddress(table.descriptorWords().get(i), true), RefType.DATA, SourceType.IMPORTED, 0);
            }
        }
        for (var upload : report.iirUploads()) {
            monitor.checkCancelled();
            var address = pm.getAddress(upload.sourceWord(), true);
            refs.addMemoryReference(pm.getAddress(upload.sourceWord() + 4, true),
                dm.getAddress(upload.coefficientWord(), true), RefType.DATA, SourceType.IMPORTED, 0);
            listing.setComment(address, CommentType.PRE, "SAR-DDF IIR coefficient upload to audio register 0x"
                + Long.toHexString(upload.audioRegister()) + "; 4 biquads, signed 18-bit Q16");
        }
    }


    private static void annotateVariables(Program program, DbmdxArithmetic.Report report, TaskMonitor monitor)
            throws CancelledException {
        var pm = program.getAddressFactory().getAddressSpace(PMEM);
        var dm = program.getAddressFactory().getAddressSpace(DMEM);
        var listing = program.getListing();
        var refs = program.getReferenceManager();
        var names = new java.util.HashMap<Integer, java.util.Set<String>>();
        for (var diagnostic : report.diagnosticVariables()) {
            monitor.checkCancelled();
            var source = pm.getAddress(diagnostic.sourceWord(), true);
            names.computeIfAbsent(diagnostic.slot(), key -> new java.util.TreeSet<>()).add(diagnostic.label());
            listing.setComment(source, CommentType.PRE, "Diagnostic variable slot 0x"
                + Integer.toHexString(diagnostic.slot()) + ": " + diagnostic.label()
                + " (physical DMEM base unresolved)");
            refs.addMemoryReference(pm.getAddress(diagnostic.pointerWord(), true),
                dm.getAddress(diagnostic.formatWord(), true), RefType.DATA, SourceType.IMPORTED, 0);
        }
        for (var access : report.variables()) {
            monitor.checkCancelled();
            if (access.operation() == DbmdxArithmetic.VariableOperation.SHORT_READ) {
                continue;
            }
            var labels = names.get(access.slot());
            if (labels != null) {
                var source = pm.getAddress(access.sourceWord(), true);
                listing.setComment(source, CommentType.PRE, "Raw " + access.operation() + " candidate: slot 0x"
                    + Integer.toHexString(access.slot()) + " (" + String.join(", ", labels) + ")");
            }
        }
    }

    private static void annotateCallOperands(Program program, DbmdxOperands.Report report,
                                             TaskMonitor monitor) throws CancelledException {
        var pm = program.getAddressFactory().getAddressSpace(PMEM);
        var listing = program.getListing();
        for (var choice : report.literalChoices()) {
            monitor.checkCancelled();
            var source = pm.getAddress(choice.callWord(), true);
            listing.setComment(source, CommentType.PRE, "Delayed literal choice candidate: selector "
                + choice.selector() + ", predicate 0 = " + choice.predicateZeroValue()
                + ", predicate 1 = " + choice.predicateOneValue() + ", slot 0x"
                + Integer.toHexString(choice.slot()) + " " + String.join(", ", choice.labels())
                + "; adjacent compare literal = " + choice.precedingCompareValue()
                + " (predicate meaning unresolved)");
        }
        for (var result : report.namedResults()) {
            monitor.checkCancelled();
            var source = pm.getAddress(result.callWord(), true);
            listing.setComment(source, CommentType.PRE, "Delayed call followed by named write: "
                + String.join(", ", result.labels()) + "; packet immediates " + result.immediateArguments()
                + "; candidate result slot 0x" + Integer.toHexString(result.slot()));
        }
    }

    private static void annotateMasks(Program program, DbmdxArithmetic.Report report, TaskMonitor monitor)
            throws CancelledException {
        var pm = program.getAddressFactory().getAddressSpace(PMEM);
        var listing = program.getListing();
        for (var update : report.maskUpdates()) {
            monitor.checkCancelled();
            var source = pm.getAddress(update.writeWord(), true);
            String location = update.diagnosticBank() == null
                ? "0x" + Long.toHexString(update.address())
                : update.diagnosticBank() + "+0x" + Long.toHexString(update.bankOffset());
            String note = "Mask update candidate (" + update.form() + " " + location + "): "
                + "new = (old & 0x" + Long.toHexString(update.preserveMask()) + ") | 0x"
                + Long.toHexString(update.setMask()) + "; read PMEM:0x" + Long.toHexString(update.readWord());
            String previous = listing.getComment(CommentType.PRE, source);
            listing.setComment(source, CommentType.PRE, previous == null ? note : previous + "\n" + note);
        }
        for (var update : report.fieldUpdates()) {
            if (update.unresolvedMask() == 0) {
                continue;
            }
            monitor.checkCancelled();
            var source = pm.getAddress(update.writeWord(), true);
            String location = update.diagnosticBank() == null
                ? "0x" + Long.toHexString(update.address())
                : update.diagnosticBank() + "+0x" + Long.toHexString(update.bankOffset());
            String note = "Disjoint merge candidate (" + location + "): preserve 0x"
                + Long.toHexString(update.preserveMask()) + ", set 0x"
                + Long.toHexString(update.setMask()) + ", zero 0x"
                + Long.toHexString(update.zeroMask()) + ", unresolved 0x"
                + Long.toHexString(update.unresolvedMask());
            String previous = listing.getComment(CommentType.PRE, source);
            listing.setComment(source, CommentType.PRE, previous == null ? note : previous + "\n" + note);
        }
    }

    private static void annotateAccesses(Program program, List<DbmdxRegisterAccess.Access> accesses,
                                         TaskMonitor monitor) throws CancelledException {
        var pm = program.getAddressFactory().getAddressSpace(PMEM);
        var dm = program.getAddressFactory().getAddressSpace(DMEM);
        for (var access : accesses) {
            monitor.checkCancelled();
            if (access.literalAddress() == null) {
                continue;
            }
            var source = pm.getAddress(access.sourceWord(), true);
            if (access.mappedData()) {
                var type = access.direction() == DbmdxRegisterAccess.Direction.READ ? RefType.READ : RefType.WRITE;
                program.getReferenceManager().addMemoryReference(source,
                    dm.getAddress(access.literalAddress(), true), type, SourceType.IMPORTED, 1);
            } else if (access.diagnosticBank() != null) {
                String note = "Raw access candidate: " + access.direction() + " " + access.diagnosticBank()
                    + "+0x" + Long.toHexString(access.bankOffset())
                    + (access.literalValue() == null ? "" : " = 0x" + Long.toHexString(access.literalValue()));
                program.getListing().setComment(source, CommentType.PRE, note);
            }
        }
    }
}
