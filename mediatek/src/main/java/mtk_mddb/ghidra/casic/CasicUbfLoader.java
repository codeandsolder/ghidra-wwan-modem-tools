package mtk_mddb.ghidra.casic;

import casic.CasicUbf;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.opinion.AbstractProgramWrapperLoader;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.lang.LanguageCompilerSpecPair;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.ContextChangeException;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryConflictException;
import ghidra.framework.store.LockException;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.InvalidInputException;
import ghidra.program.model.util.CodeUnitInsertionException;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.util.Collection;
import java.util.List;
import java.util.Locale;

/** Import checksum-valid CASIC UBF with a recognized Cortex-M startup layout. */
public final class CasicUbfLoader extends AbstractProgramWrapperLoader {
    public static final String NAME = "CASIC URANUS6 GNSS UBF";
    private static final String LANGUAGE = "ARM:LE:32:Cortex";

    @Override public String getName() { return NAME; }

    private static byte[] readContainer(ByteProvider provider) throws IOException {
        long size = provider.length();
        if (size < 0x200 || size > 16 * 1024 * 1024
                || provider.readByte(0) != 0x41 || provider.readByte(1) != 0x54
                || provider.readByte(2) != 0x54 || provider.readByte(3) != (byte)0xd0) {
            return new byte[0];
        }
        return provider.readBytes(0, size);
    }

    @Override public Collection<LoadSpec> findSupportedLoadSpecs(ByteProvider provider) throws IOException {
        try {
            CasicUbf.discoverStartup(CasicUbf.payload(readContainer(provider)));
            return List.of(new LoadSpec(this, CasicUbf.IMAGE_BASE,
                new LanguageCompilerSpecPair(LANGUAGE, "default"), true));
        } catch (IllegalArgumentException ex) {
            return List.of();
        }
    }

    @Override protected void load(Program program, ImporterSettings settings)
            throws CancelledException, IOException {
        try {
            byte[] source = readContainer(settings.provider());
            byte[] raw = CasicUbf.payload(source);
            var startup = CasicUbf.discoverStartup(raw);
            byte[] image = CasicUbf.transform(raw, startup.region());
            var metadata = CasicUbf.metadata(source);
            var space = program.getAddressFactory().getDefaultAddressSpace();
            Address base = space.getAddress(CasicUbf.IMAGE_BASE);
            var memory = program.getMemory();
            var code = memory.createInitializedBlock("GNSS_IMAGE", base,
                new ByteArrayInputStream(image), image.length, settings.monitor(), false);
            code.setRead(true);
            code.setWrite(false);
            code.setExecute(true);
            var zero = memory.createUninitializedBlock("GNSS_ZERO_INIT",
                space.getAddress(startup.zeroStart()), startup.zeroLength(), false);
            zero.setRead(true);
            zero.setWrite(true);
            zero.setExecute(false);
            program.getListing().setComment(base, CommentType.PLATE,
                String.format(Locale.ROOT, "%s %s; %s; UBF integrity verified. "
                    + "Decoded region [0x%x,0x%x), mask 0x%08x; initial SP 0x%08x. "
                    + "CRC is for stored image; not a flashable reconstruction.",
                    metadata.model(), metadata.version(), metadata.timestamp(), startup.region().start(),
                    startup.region().end(), startup.region().mask(), startup.stackTop()));
            var listing = program.getListing();
            listing.createData(base, DWordDataType.dataType);
            var tmode = program.getLanguage().getRegister("TMode");
            for (var vector : CasicUbf.vectors(image)) {
                settings.monitor().checkCancelled();
                Address entry = space.getAddress(vector.address());
                listing.createData(base.add(4L * vector.index()), DWordDataType.dataType);
                program.getProgramContext().setValue(tmode, entry, entry, BigInteger.ONE);
                program.getSymbolTable().createLabel(entry, vector.index() == 1 ? "reset" :
                    "vector_" + vector.index(), SourceType.IMPORTED);
                program.getSymbolTable().addExternalEntryPoint(entry);
            }
        } catch (IllegalArgumentException | AddressOverflowException | LockException
                | MemoryConflictException | InvalidInputException | CodeUnitInsertionException | ContextChangeException e) {
            throw new IOException("Cannot import CASIC UBF", e);
        }
    }
}
