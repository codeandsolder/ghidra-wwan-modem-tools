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
import mtk_mddb.core.DbmdxFirmware;

/** Maps a verified DBMDx boot stream without assigning unverified DSP opcodes. */
public final class DbmdxLoader extends AbstractProgramWrapperLoader {
    private static final String NAME = "DSP Group DBMDx word-addressed boot stream";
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
            var pm = program.getAddressFactory().getAddressSpace("PMEM");
            var dm = program.getAddressFactory().getAddressSpace("DMEM");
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
}
