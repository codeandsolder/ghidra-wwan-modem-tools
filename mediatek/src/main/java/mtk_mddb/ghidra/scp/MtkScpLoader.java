package mtk_mddb.ghidra.scp;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.util.Collection;
import java.util.List;

import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.opinion.AbstractProgramWrapperLoader;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.framework.store.LockException;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.lang.LanguageCompilerSpecPair;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.ContextChangeException;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.mem.MemoryConflictException;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.util.CodeUnitInsertionException;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.InvalidInputException;
import mtk_mddb.core.ScpFirmware;

/** Import named MT6761-family SCP Cortex-M4 partitions and validated sensor overlays. */
public final class MtkScpLoader extends AbstractProgramWrapperLoader {
    public static final String NAME = "MediaTek SCP (MT6761 Cortex-M4)";
    private static final String LANGUAGE = "ARM:LE:32:Cortex";

    @Override public String getName() {
        return NAME;
    }

    private static byte[] readSource(ByteProvider provider) throws IOException {
        long size = provider.length();
        if (size < ScpFirmware.HEADER_SIZE || size > 16 * 1024 * 1024
                || !ScpFirmware.matchesHeader(provider.readBytes(0, ScpFirmware.HEADER_SIZE))) {
            return new byte[0];
        }
        return provider.readBytes(0, size);
    }

    @Override public Collection<LoadSpec> findSupportedLoadSpecs(ByteProvider provider) throws IOException {
        try {
            ScpFirmware.parse(readSource(provider));
            return List.of(new LoadSpec(this, 0,
                new LanguageCompilerSpecPair(LANGUAGE, "default"), true));
        } catch (IllegalArgumentException ex) {
            return List.of();
        }
    }

    @Override protected void load(Program program, ImporterSettings settings)
            throws CancelledException, IOException {
        try {
            byte[] source = readSource(settings.provider());
            var image = ScpFirmware.parse(source);
            var space = program.getAddressFactory().getDefaultAddressSpace();
            if (image.bootstrap().isPresent()) {
                var bootstrap = image.bootstrap().orElseThrow();
                byte[] bytes = ScpFirmware.extract(source, bootstrap);
                addBlock(program, settings, "SCP_BOOTSTRAP", space.getAddress(0),
                    bytes, 0, bytes.length, false, true);
                seedVectors(program, settings, "scp_boot", bytes, 0);
            }
            byte[] main = ScpFirmware.extract(source, image.main());
            Address base = space.getAddress(ScpFirmware.MAIN_BASE);
            int resident = Math.min(main.length, ScpFirmware.TCM_SIZE - ScpFirmware.MAIN_BASE);
            addBlock(program, settings, "SCP_TCM", base, main, 0, resident, false, true);
            seedVectors(program, settings, "scp_main", main, ScpFirmware.MAIN_BASE);
            if (resident < main.length) {
                var storage = addBlock(program, settings, "SCP_LOAD_STORAGE", base.add(resident),
                    main, resident, main.length - resident, false, false);
                storage.setComment("Stored bytes beyond local TCM. LMA is not an executable VMA.");
            }
            for (var overlay : ScpFirmware.overlays(main)) {
                var block = addBlock(program, settings,
                    "SCP_OVL_" + overlay.name() + "_" + Integer.toHexString(overlay.loadAddress()),
                    space.getAddress(overlay.address()), main,
                    overlay.loadAddress() - ScpFirmware.MAIN_BASE, overlay.length(), true, true);
                block.setComment("Sensor overlay slot " + overlay.slot() + ", load address 0x"
                    + Integer.toHexString(overlay.loadAddress()));
                var entry = block.getStart().add(overlay.entry() - overlay.address());
                seedEntry(program, entry, overlay.name() + "_init");
            }
            program.getListing().setComment(base, CommentType.PLATE,
                "MT6761-style SCP main image at file offset 0x"
                + Integer.toHexString(image.main().offset())
                + "; 256 KiB local TCM. Signature is not authenticated. "
                + "Additional stored bytes are not assumed executable.");
        } catch (IllegalArgumentException | AddressOverflowException | LockException
                | MemoryConflictException | InvalidInputException | CodeUnitInsertionException
                | ContextChangeException ex) {
            throw new IOException("Cannot import MT6761 SCP firmware", ex);
        }
    }

    private static MemoryBlock addBlock(Program program, ImporterSettings settings, String name,
            Address address, byte[] bytes, int offset, int length, boolean overlay, boolean executable)
            throws LockException, MemoryConflictException, AddressOverflowException, CancelledException {
        var block = program.getMemory().createInitializedBlock(name, address,
            new ByteArrayInputStream(bytes, offset, length), length, settings.monitor(), overlay);
        block.setRead(true);
        block.setWrite(!overlay && executable);
        block.setExecute(executable);
        return block;
    }

    private static void seedVectors(Program program, ImporterSettings settings,
            String prefix, byte[] bytes, int base)
            throws CodeUnitInsertionException, ContextChangeException, InvalidInputException,
            CancelledException {
        var space = program.getAddressFactory().getDefaultAddressSpace();
        var listing = program.getListing();
        listing.createData(space.getAddress(base), DWordDataType.dataType);
        for (var vector : ScpFirmware.vectors(bytes, base)) {
            settings.monitor().checkCancelled();
            var address = space.getAddress(base + vector.index() * 4L);
            listing.createData(address, DWordDataType.dataType);
            var target = space.getAddress(vector.target());
            seedEntry(program, target, prefix + (vector.index() == 1 ? "_reset" : "_vector_" + vector.index()));
        }
    }

    private static void seedEntry(Program program, Address entry, String name)
            throws ContextChangeException, InvalidInputException {
        var tmode = program.getLanguage().getRegister("TMode");
        program.getProgramContext().setValue(tmode, entry, entry, BigInteger.ONE);
        program.getSymbolTable().createLabel(entry, name, SourceType.IMPORTED);
        program.getSymbolTable().addExternalEntryPoint(entry);
    }
}
