package mtk_mddb.ghidra.modem;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

import ghidra.app.util.Option;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.opinion.AbstractProgramWrapperLoader;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.framework.model.DomainObject;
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
import mtk_mddb.core.ModemDspFirmware;

/**
 * Import USIP resident bytes as image-relative raw data. This intentionally
 * does not assign an unrelated processor ISA or invent runtime mappings.
 */
public final class MtkUsipFirmwareLoader extends AbstractProgramWrapperLoader {
    public static final String NAME = "MediaTek modem DSP (USIP resident evidence)";
    public static final String OPTIONS = "MediaTek USIP";
    public static final String CORE = "USIP core";
    public static final String RESIDENT = "USIP_RESIDENT_IMAGE";

    @Override public String getName() {
        return NAME;
    }

    @Override public Collection<LoadSpec> findSupportedLoadSpecs(ByteProvider provider) throws IOException {
        byte[] source = MtkModemDspLoader.readContainer(provider);
        if (source.length == 0) {
            return List.of();
        }
        try {
            ModemDspFirmware.parse(source);
            return List.of(new LoadSpec(this, 0,
                new LanguageCompilerSpecPair("DATA:BE:64:default", "pointer32"), true));
        } catch (IllegalArgumentException e) {
            return List.of();
        }
    }

    @Override public List<Option> getDefaultOptions(ByteProvider provider, LoadSpec spec,
            DomainObject object, boolean loadInto, boolean mirrorFsLayout) {
        List<Option> options = new ArrayList<>(
            super.getDefaultOptions(provider, spec, object, loadInto, mirrorFsLayout));
        options.add(Option.newInteger(CORE).value(1).commandLineArgument(createArg("-usipCore")).build());
        return options;
    }

    private static int selectedCore(List<Option> options) {
        for (Option option : options) {
            if (CORE.equals(option.getName())) {
                int core = (Integer) option.getValue();
                if (core != 0 && core != 1) {
                    throw new IllegalArgumentException("USIP core must be 0 or 1");
                }
                return core;
            }
        }
        return 1;
    }

    @Override public String validateOptions(ByteProvider provider, LoadSpec spec,
            List<Option> options, Program program) {
        try {
            selectedCore(options);
            return super.validateOptions(provider, spec, options, program);
        } catch (IllegalArgumentException e) {
            return e.getMessage();
        }
    }

    @Override protected boolean shouldApplyProcessorLabelsByDefault() {
        return false;
    }

    @Override protected void load(Program program, ImporterSettings settings)
            throws IOException, CancelledException {
        byte[] source = MtkModemDspLoader.readContainer(settings.provider());
        try {
            int core = selectedCore(settings.options());
            byte[] resident = ModemDspFirmware.extract(source, ModemDspFirmware.parse(source),
                "USIP", core, false);
            var space = program.getAddressFactory().getDefaultAddressSpace();
            var block = program.getMemory().createInitializedBlock(RESIDENT, space.getAddress(0),
                new ByteArrayInputStream(resident), resident.length, settings.monitor(), false);
            block.setRead(true);
            block.setWrite(false);
            block.setExecute(false);
            program.getOptions(OPTIONS).setInt(CORE, core);
            program.getListing().setComment(block.getStart(), CommentType.PLATE,
                "USIP" + core + " original resident image, byte offsets only. Mixed code/data; "
                + "no processor semantics or overlay mappings assumed.");
            for (var vector : ModemDspFirmware.usipVectors(resident)) {
                settings.monitor().checkCancelled();
                if (vector.address() == vector.target()) {
                    continue;
                }
                var address = space.getAddress(vector.address());
                var target = space.getAddress(vector.target());
                program.getSymbolTable().createLabel(address, "vector_" + Integer.toHexString(vector.address() / 4),
                    SourceType.IMPORTED);
                program.getListing().setComment(address, CommentType.EOL,
                    "Recognized USIP relative vector jump; image target 0x" + Integer.toHexString(vector.target()));
                program.getReferenceManager().addMemoryReference(address, target, RefType.DATA,
                    SourceType.IMPORTED, 0);
            }
        } catch (LockException | MemoryConflictException | AddressOverflowException
                | InvalidInputException | IllegalArgumentException e) {
            throw new IOException("Cannot import USIP resident image", e);
        }
    }
}
