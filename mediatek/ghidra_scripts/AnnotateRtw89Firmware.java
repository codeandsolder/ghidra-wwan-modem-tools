// Import and annotate Realtek firmware containers; optionally map one WLAN suit.
//@category Realtek

import java.io.ByteArrayInputStream;
import java.util.Locale;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.mem.MemoryBlock;
import mtk_mddb.core.Rtw89Firmware;
import mtk_mddb.core.Rtw89PhyMetadata;
import mtk_mddb.core.Rtw89NctlMetadata;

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
        if (Byte.toUnsignedInt(bytes[0]) == 254) {
            if (args.length != 0) {
                throw new IllegalArgumentException("Board-element packages are data only");
            }
            var boards = Rtw89Firmware.parseBoards(bytes);
            original.setExecute(false);
            original.setWrite(false);
            for (var board : boards) {
                annotate(base.add(16L + 16L * board.index()), "rtw_board_" + board.index(),
                    "Board " + board.index() + "; size=" + board.size());
                for (var element : board.elements()) {
                    annotateElement(bytes, base, element);
                }
            }
            println("Imported " + boards.size() + " board-element sets");
            return;
        }
        var image = Rtw89Firmware.parse(bytes);
        int selected = args.length == 0 ? -1 : Integer.parseInt(args[0]);
        if (selected < -1 || selected >= image.suits().size()) {
            throw new IllegalArgumentException("Invalid suit index");
        }
        String language = currentProgram.getLanguageID().toString();
        if (selected >= 0 && !"RISCV:LE:32:default".equals(language)
            && !"MIPS:LE:32:default".equals(language) && !"MIPS:LE:32:16e".equals(language)) {
            throw new IllegalArgumentException("Select the confirmed little-endian WLAN CPU language");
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
            annotateElement(bytes, base, element);
        }
        println("Imported " + image.suits().size() + " suits and " + image.elements().size() + " elements");
        if (selected >= 0 && args.length > 1 && "analyze".equals(args[1])) {
            analyzeAll(currentProgram);
            println("Analysis: " + currentProgram.getFunctionManager().getFunctionCount()
                + " functions; " + currentProgram.getListing().getNumInstructions() + " instructions");
        }
    }

    private void annotateElement(byte[] bytes, Address base, Rtw89Firmware.Element element) throws Exception {
        monitor.checkCancelled();
        String name = "rtw_element_" + element.name() + "_" + element.offset();
        annotate(base.add(element.offset()), name, String.format(Locale.ROOT,
            "%s (ID %d); payload bytes=%d; version=%s; AID=0x%04x; selector=%d",
            element.name(), element.id(), element.size(), element.version(), element.aid(), element.selector()));
        if (element.id() >= 2 && element.id() <= 8) {
            var summary = Rtw89PhyMetadata.summarizeTable(bytes, element);
            annotate(base.add(element.payloadOffset()), name + "_table",
                "PHY table: " + summary.recordCount() + " records, " + summary.profiles().size() + " profiles");
            for (var profile : summary.profiles()) {
                if (profile.offset() >= 0) {
                    annotate(base.add(profile.offset()), name + "_profile_" + profile.offset(),
                        String.format(Locale.ROOT, "RFE=0x%02x package=0x%02x revision=0x%02x; %d selected records; %d distinct addresses",
                            profile.rfe(), profile.packageId(), profile.revision(), profile.selectedRecords(),
                            profile.distinctAddresses()));
                }
            }
        } else if (element.id() == 19) {
            var dictionary = Rtw89PhyMetadata.calibrationDictionary(bytes, element);
            for (var message : dictionary.messages()) {
                annotate(base.add(element.payloadOffset() + 2L * message.index()), name + "_fmt_" + message.index(),
                    "RF calibration function " + dictionary.function() + " index " + message.index() + ": " + message.format());
            }
        }
        if (element.id() == 8) {
            for (var program : Rtw89NctlMetadata.inspect(bytes, element)) {
                annotate(base.add(program.offset()), name + "_nctl_" + program.offset(),
                    String.format(Locale.ROOT,
                        "NCTL upload window 0x%x: %d words; %d trailing 0x3000 halfwords; ISA unverified",
                        program.address(), program.words(), program.trailingFillHalfwords()));
            }
        }
        if (element.embeddedSuit().isPresent()) {
            var suit = element.embeddedSuit().orElseThrow();
            annotate(base.add(suit.offset()), name + "_download", "Embedded BBMCU firmware cut " + suit.cut()
                + " version " + suit.version());
            int index = 0;
            for (var section : suit.sections()) {
                annotate(base.add(section.headerOffset()), name + "_descriptor_" + index,
                    String.format(Locale.ROOT, "type=%d address=0x%08x payload=0x%x trailer=0x%x",
                        section.type(), section.address(), section.size(), section.trailerSize()));
                if (section.size() > 0) {
                    annotate(base.add(section.offset()), name + "_payload_" + index,
                        "BBMCU section " + section.type() + " (architecture not inferred)");
                }
                index++;
            }
        }
    }

    private void mapSuit(byte[] bytes, Rtw89Firmware.Suit suit) throws Exception {
        int i = 0;
        boolean entry = false;
        for (var section : suit.sections()) {
            monitor.checkCancelled();
            // Security records can intentionally share a download address. Preserve them in
            // the raw image only; they do not represent simultaneously resident memory.
            if (section.size() == 0 || section.type() == 9) {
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
