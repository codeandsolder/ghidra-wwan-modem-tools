// Map corroborated SC9820E main-DSP program regions and index candidate operands.
// @category VNAOLTE
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import java.io.IOException;
import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Locale;
import vnaolte.ghidra.unisoc.Tl420Image;

public class AnnotateUnisocTl420Image extends GhidraScript {
    private static final String LOCAL = "TL420_LOCAL_CODE";
    private static final String CATEGORY = "TL420 operand candidate";

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 3 && (args.length != 4 || !"--apply".equals(args[3]))) {
            throw new IllegalArgumentException("gdsp|ldsp normalized.bin report.tsv [--apply]");
        }
        Tl420Image.Core core = Tl420Image.Core.valueOf(args[0].toUpperCase(Locale.ROOT));
        byte[] bytes = Files.readAllBytes(Path.of(args[1]));
        var candidates = Tl420Image.scan(bytes, core);
        boolean apply = args.length == 4;
        MemoryBlock local = null;
        Address base = null;
        if (apply) {
            base = verifyProgram(core, bytes);
            local = mapLocal(core, base, bytes);
        }
        try (PrintWriter report = new PrintWriter(Files.newBufferedWriter(Path.of(args[2])))) {
            report.println("file_offset\tview\texecution_byte\tkind\topcode\toperand\ttarget_byte\timmediate_candidate\tevidence");
            for (var c : candidates) {
                monitor.checkCancelled();
                report.printf("%x\t%s\t%x\t%s\t%04x\t%08x\t%x\t%s\t%s%n", c.fileOffset(),
                    core.isLocal(c.fileOffset()) ? "local_program" : "ddr", core.executionByte(c.fileOffset()),
                    c.kind(), c.opcode(), c.operand(), c.targetByte(),
                    c.immediate() == null ? "" : Long.toHexString(c.immediate()), c.evidence());
                if (apply) {
                    annotate(c, core, base, local, bytes.length);
                }
            }
            if (report.checkError()) {
                throw new IOException("Failed to write TL420 report");
            }
        }
        println("TL420 " + core + " candidates=" + candidates.size() + "; local bytes=" + core.localLength);
    }

    private Address verifyProgram(Tl420Image.Core core, byte[] bytes) throws Exception {
        if (currentProgram == null || !"DATA".equals(currentProgram.getLanguage().getProcessor().toString())
                || currentProgram.getLanguage().isBigEndian()
                || currentProgram.getAddressFactory().getDefaultAddressSpace().getAddressableUnitSize() != 1) {
            throw new IOException("Expected normalized byte-addressed little-endian DATA program at DSP DDR base");
        }
        Address base = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(core.ddrBase);
        MemoryBlock source = currentProgram.getMemory().getBlock(base);
        if (source == null || !source.isInitialized() || !source.getStart().equals(base)
                || source.getSize() != bytes.length) {
            throw new IOException("Expected exact source memory block at DSP DDR base");
        }
        byte[] actual = new byte[bytes.length];
        if (currentProgram.getMemory().getBytes(base, actual) != actual.length || !Arrays.equals(actual, bytes)) {
            throw new IOException("Loaded program differs from supplied normalized payload");
        }
        return base;
    }

    private MemoryBlock mapLocal(Tl420Image.Core core, Address base, byte[] bytes) throws Exception {
        var memory = currentProgram.getMemory();
        Address source = base.add(core.localOffset);
        MemoryBlock local = memory.getBlock(LOCAL);
        if (local == null) {
            Address zero = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(0);
            local = memory.createByteMappedBlock(LOCAL, zero, source, core.localLength, true);
            local.setRead(true);
            local.setWrite(false);
            local.setExecute(false);
            local.setComment("TL420 candidate local program byte view, backed by corroborated DDR relocation; not decoded code");
        }
        if (!local.isMapped() || !local.getStart().getAddressSpace().isOverlaySpace()
                || local.getStart().getOffset() != 0 || local.getSize() != core.localLength
                || local.getSourceInfos().size() != 1
                || local.getSourceInfos().getFirst().getMappedRange().isEmpty()
                || !local.getSourceInfos().getFirst().getMappedRange().get().getMinAddress().equals(source)
                || !local.getSourceInfos().getFirst().getMappedRange().get().getMaxAddress()
                    .equals(source.add(core.localLength - 1L))) {
            throw new IOException("Existing TL420 overlay conflicts with recovered layout");
        }
        byte[] view = new byte[core.localLength];
        if (memory.getBytes(local.getStart(), view) != view.length
                || !Arrays.equals(view, Arrays.copyOfRange(bytes, core.localOffset, core.localOffset + core.localLength))) {
            throw new IOException("TL420 local overlay does not match the source bytes");
        }
        return local;
    }

    private void annotate(Tl420Image.Candidate c, Tl420Image.Core core, Address base,
            MemoryBlock local, int length) throws Exception {
        Address site = core.isLocal(c.fileOffset()) ? local.getStart().add(core.executionByte(c.fileOffset()))
                : base.add(c.fileOffset());
        String message = String.format("%s opcode=%04x raw=%08x candidate byte=%x (%s)",
            c.kind(), c.opcode(), c.operand(), c.targetByte(), c.evidence());
        if (c.immediate() != null) {
            message += String.format(c.kind() == Tl420Image.Kind.MASK_EFFECT
                ? " mask candidate=%x" : " preceding immediate candidate=%x", c.immediate());
        }
        // Bookmarks are separate from existing disassembly, comments and user labels.
        currentProgram.getBookmarkManager().setBookmark(site, "Analysis", CATEGORY + " " + c.kind(), message);
        if (c.kind() == Tl420Image.Kind.RELATIVE_TARGET || c.kind() == Tl420Image.Kind.VECTOR_TARGET
                || c.kind() == Tl420Image.Kind.ABSOLUTE_TARGET) {
            Address target = c.targetByte() < core.localLength ? local.getStart().add(c.targetByte())
                : c.targetByte() >= core.ddrBase && c.targetByte() - core.ddrBase < length
                    ? base.add(c.targetByte() - core.ddrBase) : null;
            if (target != null && currentProgram.getReferenceManager().getReference(site, target, -1) == null) {
                // A data reference is intentional: no instruction boundary or control flow is asserted.
                currentProgram.getReferenceManager().addMemoryReference(site, target, RefType.DATA,
                    SourceType.ANALYSIS, -1);
            }
        }
    }
}
