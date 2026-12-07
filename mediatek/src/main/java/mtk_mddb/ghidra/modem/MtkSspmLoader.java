package mtk_mddb.ghidra.modem;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.util.Arrays;
import java.util.Collection;
import java.util.List;

import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.opinion.AbstractProgramWrapperLoader;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.framework.store.LockException;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.lang.LanguageCompilerSpecPair;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.mem.MemoryConflictException;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.RefType;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.InvalidInputException;
import mtk_mddb.core.SspmFirmware;

/** Load MT6761-style SSPM program, data and DDR-backed CPM into MD32 spaces. */
public final class MtkSspmLoader extends AbstractProgramWrapperLoader {
    public static final String NAME = "MediaTek SSPM (MT6761 MD32)";
    private static final long MAX_IMAGE_SIZE = 32L * 1024 * 1024;

    @Override public String getName() {
        return NAME;
    }

    private static byte[] readContainer(ByteProvider provider) throws IOException {
        long size = provider.length();
        if (size < SspmFirmware.VECTOR_BYTES || size > MAX_IMAGE_SIZE) {
            return new byte[0];
        }
        byte[] magic = provider.readBytes(0, 4);
        if (!Arrays.equals(magic, new byte[] {(byte) 0x90, 0x16, (byte) 0x90, 0x58})
                && !Arrays.equals(magic, new byte[] {(byte) 0x88, 0x16, (byte) 0x88, 0x58})) {
            return new byte[0];
        }
        return provider.readBytes(0, size);
    }

    @Override public Collection<LoadSpec> findSupportedLoadSpecs(ByteProvider provider) throws IOException {
        byte[] bytes = readContainer(provider);
        if (bytes.length == 0) {
            return List.of();
        }
        try {
            var image = SspmFirmware.parse(bytes);
            SspmFirmware.validateMt6761(bytes, image);
            return List.of(new LoadSpec(this, 0,
                new LanguageCompilerSpecPair(MtkModemDspLoader.LANGUAGE, "default"), true));
        } catch (IllegalArgumentException e) {
            return List.of();
        }
    }

    @Override protected boolean shouldApplyProcessorLabelsByDefault() {
        return false;
    }

    @Override protected void load(Program program, ImporterSettings settings)
            throws CancelledException, IOException {
        byte[] bytes = readContainer(settings.provider());
        try {
            var image = SspmFirmware.parse(bytes);
            SspmFirmware.validateMt6761(bytes, image);
            var code = program.getAddressFactory().getAddressSpace("PMEM");
            var data = program.getAddressFactory().getAddressSpace("DMEM");
            var pm = image.section(SspmFirmware.PM);
            addBlock(program, settings, "SSPM_PM", code.getAddress(0),
                SspmFirmware.extract(bytes, pm), true, false);
            addBlock(program, settings, "SSPM_DM", data.getAddress(pm.length()),
                SspmFirmware.extract(bytes, image.section(SspmFirmware.DM)), false, true);
            for (var section : image.sections()) {
                if (section.id() == SspmFirmware.CPM) {
                    addBlock(program, settings, "SSPM_CPM",
                        code.getAddress(SspmFirmware.MT6761_CPM_ADDRESS),
                        SspmFirmware.extract(bytes, section), true, false);
                }
            }
            for (var vector : SspmFirmware.vectors(SspmFirmware.extract(bytes, pm))) {
                settings.monitor().checkCancelled();
                Address address = code.getAddress(vector.address());
                Address target = code.getAddress(vector.target());
                String label = vector.address() == 0 ? "sspm_reset_vector"
                    : "sspm_vector_" + Integer.toHexString(vector.address() / 4);
                program.getSymbolTable().createLabel(address, label, SourceType.IMPORTED);
                program.getSymbolTable().addExternalEntryPoint(address);
                program.getSymbolTable().addExternalEntryPoint(target);
                program.getReferenceManager().addMemoryReference(address, target,
                    RefType.UNCONDITIONAL_JUMP, SourceType.IMPORTED, 0);
                program.getListing().setComment(address, CommentType.EOL,
                    "SSPM MD32 relative branch to " + target);
                if (vector.address() == 0) {
                    program.getSymbolTable().createLabel(target, "sspm_reset", SourceType.IMPORTED);
                }
            }
            program.getListing().setComment(code.getAddress(0), CommentType.PLATE,
                "MT6761-style SSPM: data starts after resident PM; CPM is DDR-backed at 0x16000. "
                    + "XFILE remains in the source container. MD32 model and address map are provisional.");
        } catch (LockException | MemoryConflictException | AddressOverflowException
                | InvalidInputException | IllegalArgumentException e) {
            throw new IOException("Cannot import MT6761 SSPM firmware", e);
        }
    }

    private static void addBlock(Program program, ImporterSettings settings, String name,
            Address start, byte[] bytes, boolean execute, boolean write) throws LockException,
            MemoryConflictException, AddressOverflowException, CancelledException {
        if (bytes.length == 0) {
            return;
        }
        MemoryBlock block = program.getMemory().createInitializedBlock(name, start,
            new ByteArrayInputStream(bytes), bytes.length, settings.monitor(), false);
        block.setRead(true);
        block.setWrite(write);
        block.setExecute(execute);
    }
}
