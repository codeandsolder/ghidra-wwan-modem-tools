package mtk_mddb.ghidra.modem;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.List;

import ghidra.app.util.Option;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.opinion.AbstractProgramWrapperLoader;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.framework.model.DomainObject;
import ghidra.framework.store.LockException;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.lang.LanguageCompilerSpecPair;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.ContextChangeException;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryConflictException;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.InvalidInputException;
import mtk_mddb.core.ModemDspFirmware;

/** Import one MD32 group and, optionally, one mutually exclusive overlay. */
public final class MtkModemDspLoader extends AbstractProgramWrapperLoader {
    public static final String NAME = "MediaTek modem DSP (MD32 group)";
    public static final String LANGUAGE = "MTK_MODEM_MD32:LE:32:default";
    public static final String PROGRAM_OPTIONS = "MediaTek Modem DSP";
    public static final String GROUP = "DSP group";
    public static final String OVERLAY = "Overlay index";
    private static final String RAKE = "RAKE";
    private static final String SCQ16 = "SCQ16";
    private static final String PMEM = "PMEM";
    private static final String DMEM = "DMEM";
    private static final int VECTOR_BYTES = 0x80;
    private static final long SCQ16_SHARED_DATA = 0xa9a00000L;
    private static final long MAX_IMAGE_SIZE = 128L * 1024 * 1024;

    @Override public String getName() {
        return NAME;
    }

    private static byte[] readContainer(ByteProvider provider) throws IOException {
        long size = provider.length();
        if (size < 0x100 || size > MAX_IMAGE_SIZE) {
            return new byte[0];
        }
        byte[] magic = provider.readBytes(0, 4);
        if (!Arrays.equals(magic, new byte[] {'M', 'M', 'M', 1})) {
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
            ModemDspFirmware.parse(bytes);
            return List.of(new LoadSpec(this, 0,
                new LanguageCompilerSpecPair(LANGUAGE, "default"), true));
        } catch (IllegalArgumentException e) {
            return List.of();
        }
    }

    @Override public List<Option> getDefaultOptions(ByteProvider provider, LoadSpec spec,
            DomainObject object, boolean loadInto, boolean mirrorFsLayout) {
        List<Option> options = new ArrayList<>(
            super.getDefaultOptions(provider, spec, object, loadInto, mirrorFsLayout));
        options.add(Option.newString(GROUP).value(RAKE).commandLineArgument(createArg("-dspGroup")).build());
        options.add(Option.newInteger(OVERLAY).value(-1).commandLineArgument(createArg("-overlayIndex")).build());
        return options;
    }

    private record Selection(String group, int overlay) {}

    private static Selection selection(List<Option> options) {
        String group = RAKE;
        int overlay = -1;
        for (Option option : options) {
            if (GROUP.equals(option.getName())) {
                group = (String) option.getValue();
            } else if (OVERLAY.equals(option.getName())) {
                overlay = (Integer) option.getValue();
            }
        }
        if ((!RAKE.equals(group) && !SCQ16.equals(group)) || overlay < -1
                || overlay >= (RAKE.equals(group) ? 2 : 4)) {
            throw new IllegalArgumentException("Select RAKE (overlays 0–1) or SCQ16 (overlays 0–3); -1 is resident only");
        }
        return new Selection(group, overlay);
    }

    @Override public String validateOptions(ByteProvider provider, LoadSpec spec,
            List<Option> options, Program program) {
        try {
            selection(options);
            return super.validateOptions(provider, spec, options, program);
        } catch (IllegalArgumentException e) {
            return e.getMessage();
        }
    }

    @Override protected boolean shouldApplyProcessorLabelsByDefault() {
        return false;
    }

    @Override protected void load(Program program, ImporterSettings settings)
            throws CancelledException, IOException {
        byte[] bytes = readContainer(settings.provider());
        try {
            var layout = ModemDspFirmware.parse(bytes);
            var selection = selection(settings.options());
            String group = selection.group();
            AddressSpace code = program.getAddressFactory().getAddressSpace(PMEM);
            AddressSpace data = program.getAddressFactory().getAddressSpace(DMEM);
            byte[] resident = ModemDspFirmware.extract(bytes, layout, group, 0, true);
            addBlock(program, settings, "VECTOR_TABLE", code.getAddress(0),
                Arrays.copyOf(resident, VECTOR_BYTES), false, false);
            addBlock(program, settings, "RESIDENT_CODE", code.getAddress(VECTOR_BYTES),
                Arrays.copyOfRange(resident, VECTOR_BYTES, resident.length), true, false);
            addSection(program, settings, bytes, layout, group, 1, data, 0, "LOCAL_DATA", false);
            if (SCQ16.equals(group)) {
                addSection(program, settings, bytes, layout, group, 2, data,
                    SCQ16_SHARED_DATA, "SHARED_DATA", false);
            }
            if (selection.overlay() >= 0) {
                int index = RAKE.equals(group) ? 2 + 2 * selection.overlay() : 3 + selection.overlay();
                addSection(program, settings, bytes, layout, group, index, code,
                    section(layout, group, index).destinationField(), "OVERLAY_CODE", true);
                if (RAKE.equals(group)) {
                    addSection(program, settings, bytes, layout, group, index + 1, data,
                        section(layout, group, index + 1).destinationField(), "OVERLAY_DATA", false);
                }
            }
            boolean vectorProfile = SCQ16.equals(group);
            if (vectorProfile) {
                var context = program.getProgramContext();
                var profile = context.getRegister("scq16");
                for (MemoryBlock block : program.getMemory().getBlocks()) {
                    if (block.isExecute()) {
                        context.setValue(profile, block.getStart(), block.getEnd(), BigInteger.ONE);
                    }
                }
            }
            Md32DelayContext.apply(program, vectorProfile, settings.monitor());
            for (var vector : ModemDspFirmware.md32Vectors(resident)) {
                settings.monitor().checkCancelled();
                Address address = code.getAddress(vector.address());
                Address target = code.getAddress(vector.target());
                String label = vector.address() == 0 ? "reset_vector" : "vector_" + Integer.toHexString(vector.address() / 4);
                program.getSymbolTable().createLabel(address, label, SourceType.IMPORTED);
                program.getListing().setComment(address, CommentType.EOL,
                    "Big-endian halfword code index 0x" + Long.toHexString(vector.word()));
                program.getReferenceManager().addMemoryReference(address, target, RefType.DATA,
                    SourceType.IMPORTED, 0);
                program.getSymbolTable().addExternalEntryPoint(target);
            }
            program.getSymbolTable().createLabel(code.getAddress(
                ModemDspFirmware.md32Vectors(resident).getFirst().target()), "md32_reset", SourceType.IMPORTED);
            program.getOptions(PROGRAM_OPTIONS).setString(GROUP, group);
            program.getOptions(PROGRAM_OPTIONS).setInt(OVERLAY, selection.overlay());
            program.getListing().setComment(code.getAddress(VECTOR_BYTES), CommentType.PLATE,
                "MediaTek " + group + " normalized instruction bytes. Overlay " + selection.overlay()
                    + "; only selected overlay is mapped. MD32 processor model is incomplete.");
        } catch (LockException | MemoryConflictException | AddressOverflowException
                | InvalidInputException | IllegalArgumentException | ContextChangeException | MemoryAccessException e) {
            throw new IOException("Cannot import MediaTek modem DSP", e);
        }
    }

    private static ModemDspFirmware.Section section(ModemDspFirmware.Layout layout,
            String group, int index) {
        return layout.sections().stream().filter(s -> s.group().equals(group) && s.index() == index)
            .findFirst().orElseThrow(() -> new IllegalArgumentException("Missing DSP section"));
    }

    private static void addSection(Program program, ImporterSettings settings, byte[] bytes,
            ModemDspFirmware.Layout layout, String group, int index, AddressSpace space,
            long start, String name, boolean execute) throws LockException, MemoryConflictException,
            AddressOverflowException, CancelledException {
        addBlock(program, settings, name, space.getAddress(start),
            ModemDspFirmware.extract(bytes, layout, group, index, true), execute, !execute);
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
