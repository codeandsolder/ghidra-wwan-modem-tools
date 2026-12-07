import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.CommentType;

public class VerifyMtkWmtBtImport extends GhidraScript {
    @Override public void run() throws Exception {
        var memory = currentProgram.getMemory();
        var local = memory.getBlock("BT_LOCAL");
        var emi = memory.getBlock("BT_EMI");
        if (local == null || emi == null || !local.isExecute() || !emi.isExecute()
                || local.getStart().getOffset() != 0x28000 || local.getSize() != 0x200
                || emi.getStart().getOffset() != 0xf0080000L || emi.getSize() != 0x100
                || memory.getBlocks().length < 2
                || memory.contains(toAddr(0x28200))) {
            throw new IllegalStateException("Incorrect WMT Bluetooth memory map");
        }
        var dictionary = currentProgram.getOptions("MediaTek WMT Bluetooth")
            .getString("PICUS dictionary", "");
        if (dictionary.lines().count() != 13 || !dictionary.contains("ALTERNATE_EVENT")) {
            throw new IllegalStateException("Missing PICUS dictionary");
        }
        var entry = toAddr(0x28020);
        disassemble(entry);
        if (getFunctionAt(entry) == null) {
            createFunction(entry, "test_entry");
        }
        for (long offset : new long[] {0x28180, 0x281a0}) {
            var address = toAddr(offset);
            disassemble(address);
            if (getFunctionAt(address) == null) {
                createFunction(address, null);
            }
        }
        runScript("AnnotateWmtBluetoothLogs.java");
        var listing = currentProgram.getListing();
        String comment = listing.getComment(CommentType.EOL, toAddr(0x28024));
        String last = listing.getComment(CommentType.EOL, toAddr(0x2807c));
        String unrelated = listing.getComment(CommentType.EOL, toAddr(0x28084));
        if (comment == null || !comment.contains("TEST_EVENT_0")
                || !comment.contains("ALTERNATE_EVENT")
                || last == null || !last.contains("TEST_EVENT_11")
                || unrelated != null && unrelated.contains("PICUS")) {
            throw new IllegalStateException("Incorrect PICUS call-site annotations");
        }
        println("MTK_WMT_BT_IMPORT_OK");
    }
}
