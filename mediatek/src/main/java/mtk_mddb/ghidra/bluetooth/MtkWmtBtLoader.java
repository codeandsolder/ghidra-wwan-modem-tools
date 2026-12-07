package mtk_mddb.ghidra.bluetooth;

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
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.InvalidInputException;
import mtk_mddb.core.WmtBluetoothFirmware;

/** Map legacy WMT SOC1_0 Bluetooth EMI and local NDS32 segments together. */
public final class MtkWmtBtLoader extends AbstractProgramWrapperLoader {
    public static final String NAME = "MediaTek WMT SOC1_0 Bluetooth NDS32";
    private static final String LANGUAGE = "NDS32:LE:32:default";

    @Override public String getName() {
        return NAME;
    }

    private static byte[] readSource(ByteProvider provider) throws IOException {
        long size = provider.length();
        return size < 120 || size > 16 * 1024 * 1024
            ? new byte[0] : provider.readBytes(0, size);
    }

    @Override public Collection<LoadSpec> findSupportedLoadSpecs(ByteProvider provider) throws IOException {
        try {
            WmtBluetoothFirmware.parse(readSource(provider));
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
            var image = WmtBluetoothFirmware.parse(source);
            mapRegion(program, settings, source, image.emi(), "BT_EMI");
            mapRegion(program, settings, source, image.local(), "BT_LOCAL");
            var diagnostics = WmtBluetoothFirmware.diagnostics(source, image);
            var options = program.getOptions("MediaTek WMT Bluetooth");
            options.setString("Build date", image.buildDate());
            options.setString("PICUS dictionary", diagnostics.stream()
                .map(d -> d.id() + "\t" + d.name() + "\t" + d.subsystem() + "\t" + d.category()
                    + "\t" + d.severity()).collect(java.util.stream.Collectors.joining("\n")));
        } catch (IllegalArgumentException | AddressOverflowException | LockException
                | MemoryConflictException | InvalidInputException ex) {
            throw new IOException("Cannot import WMT SOC1_0 Bluetooth image", ex);
        }
    }

    private static void mapRegion(Program program, ImporterSettings settings, byte[] source,
            WmtBluetoothFirmware.Region region, String name)
            throws LockException, MemoryConflictException, AddressOverflowException,
            CancelledException, InvalidInputException {
        var space = program.getAddressFactory().getDefaultAddressSpace();
        var base = space.getAddress(region.address());
        var block = program.getMemory().createInitializedBlock(name, base,
            new ByteArrayInputStream(source, region.offset(), region.length()), region.length(),
            settings.monitor(), false);
        block.setRead(true);
        block.setWrite(true);
        block.setExecute(true);
        var symbols = program.getSymbolTable();
        symbols.createLabel(base, name + "_stub", SourceType.IMPORTED);
        symbols.addExternalEntryPoint(base);
        var entry = space.getAddress(region.entry());
        symbols.createLabel(entry, name + "_entry", SourceType.IMPORTED);
        symbols.addExternalEntryPoint(entry);
        program.getListing().setComment(base, CommentType.PLATE,
            "WMT source file offset 0x" + Integer.toHexString(region.offset())
                + "; NDS32 jump stub; entry is not necessarily a physical reset vector.");
    }
}
