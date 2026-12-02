// Import and annotate Realtek firmware containers; optionally map one WLAN suit into RV32 memory.
//@category Realtek

import java.io.ByteArrayInputStream;
import java.util.Locale;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.mem.MemoryBlock;
import mtk_mddb.core.Rtw89Firmware;

public class AnnotateRtw89Firmware extends GhidraScript {
    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        var blocks = java.util.Arrays.stream(currentProgram.getMemory().getBlocks())
            .filter(MemoryBlock::isInitialized).toList();
        if (blocks.size() != 1 || blocks.getFirst().getSize() > Integer.MAX_VALUE) {
            throw new IllegalArgumentException("Import the complete firmware as one raw initialized block");
        }
        MemoryBlock original = blocks.getFirst();
        Address base = original.getStart();
        byte[] bytes = new byte[(int) original.getSize()];
        if (currentProgram.getMemory().getBytes(base, bytes) != bytes.length) {
            throw new IllegalArgumentException("Incomplete firmware read");
        }
        var image = Rtw89Firmware.parse(bytes);
        int selected = args.length == 0 ? -1 : Integer.parseInt(args[0]);
        if (selected < -1 || selected >= image.suits().size()) {
            throw new IllegalArgumentException("Invalid suit index");
        }
        if (selected >= 0 && !currentProgram.getLanguageID().toString().equals("RISCV:LE:32:default")) {
            throw new IllegalArgumentException("Select RV32 little-endian for executable mapping");
        }
        original.setExecute(false);
        original.setWrite(false);
        for (int i = 0; i < image.suits().size(); i++) {
            monitor.checkCancelled();
            var suit = image.suits().get(i);
            String prefix = "rtw_suit_" + i;
            String detail = String.format(Locale.ROOT, "cut=%d type=%d version=%s size=0x%x",
                suit.cut(), suit.type(), suit.version(), suit.size());
            if (suit.descriptorOffset() >= 0) {
                annotate(base.add(suit.descriptorOffset()), prefix + "_descriptor", detail);
            }
            annotate(base.add(suit.offset()), prefix, detail);
            println(prefix + " " + detail);
            int j = 0;
            for (var section : suit.sections()) {
                String name = prefix + "_section_" + j;
                String comment = String.format(Locale.ROOT,
                    "type=%d address=0x%08x payload=0x%x flags=0x%x trailer=0x%x",
                    section.type(), section.address(), section.size(), section.flags(), section.trailerSize());
                annotate(base.add(section.headerOffset()), name + "_descriptor", comment);
                if (section.size() > 0) {
                    annotate(base.add(section.offset()), name, comment);
                }
                j++;
            }
            for (var message : suit.messages()) {
                monitor.checkCancelled();
                annotate(base.add(message.offset()), prefix + "_log_" + message.id(),
                    message.format());
            }
            if (i == selected) {
                mapSuit(bytes, suit);
            }
        }
        for (var element : image.elements()) {
            annotate(base.add(element.offset()), "rtw_element_" + element.id() + "_" + element.offset(),
                "Element ID " + element.id() + "; payload bytes " + element.size() + "; version " + element.version());
        }
        println("Imported " + image.suits().size() + " suits and " + image.elements().size() + " elements");
        if (selected >= 0 && args.length > 1 && args[1].equals("analyze")) {
            analyzeAll(currentProgram);
            println("Analysis: " + currentProgram.getFunctionManager().getFunctionCount()
                + " functions; " + currentProgram.getListing().getNumInstructions() + " instructions");
        }
    }

    private void mapSuit(byte[] bytes, Rtw89Firmware.Suit suit) throws Exception {
        int i = 0;
        boolean entry = false;
        for (var section : suit.sections()) {
            monitor.checkCancelled();
            if (section.size() == 0) {
                continue;
            }
            Address start = toAddr(section.address());
            var mapped = currentProgram.getMemory().createInitializedBlock(
                "rtw_runtime_" + i, start,
                new ByteArrayInputStream(bytes, section.offset(), section.size()),
                section.size(), monitor, false);
            mapped.setRead(true);
            mapped.setWrite(section.type() == 1);
            mapped.setExecute(section.executableCandidate());
            annotate(start, "rtw_runtime_" + i, "Mapped section type " + section.type());
            if (!entry && section.type() == 2) {
                currentProgram.getSymbolTable().addExternalEntryPoint(start);
                disassemble(start);
                createFunction(start, "rtw_ram_entry");
                entry = true;
            }
            i++;
        }
    }

    private void annotate(Address address, String label, String comment) throws Exception {
        createLabel(address, label, true);
        currentProgram.getListing().setComment(address, CommentType.PLATE, comment);
    }
}
