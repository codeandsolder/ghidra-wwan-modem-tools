import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.CommentType;

public class VerifyMtkWmtBtImport extends GhidraScript {
    @Override public void run() throws Exception {
        var memory = currentProgram.getMemory();
        var local = memory.getBlock("BT_LOCAL");
        var emi = memory.getBlock("BT_EMI");
        if (local == null || emi == null || !local.isExecute() || !emi.isExecute()
                || local.getStart().getOffset() != 0x22800 || local.getSize() != 0x1e0
                || emi.getStart().getOffset() != 0xf0080030L || emi.getSize() != 0x160
                || memory.getBlocks().length < 2
                || memory.contains(toAddr(0x229e0))) {
            throw new IllegalStateException("Incorrect WMT Bluetooth memory map");
        }
        var descriptor = memory.getBlock("BT_EMI_DESCRIPTOR");
        var dataLoad = memory.getBlock("BT_EMI_DATA_LOAD");
        var data = memory.getBlock("BT_EMI_DATA");
        var bss = memory.getBlock("BT_EMI_BSS");
        var localData = memory.getBlock("BT_LOCAL_DATA");
        if (descriptor == null || descriptor.getStart().getOffset() != 0xf0080000L
                || descriptor.isExecute() || dataLoad == null || dataLoad.isExecute()
                || data == null || data.isExecute() || data.getStart().getOffset() != 0xf0090000L
                || data.getSize() != 0x20 || memory.getInt(data.getStart()) != 0x78563412
                || bss == null || bss.isExecute() || bss.getStart().getOffset() != 0xf0090020L
                || bss.getSize() != 0x40 || memory.getInt(bss.getStart()) != 0
                || localData == null || localData.isExecute()
                || localData.getStart().getOffset() != 0x02011000
                || memory.getInt(localData.getStart()) != 0x44332211) {
            throw new IllegalStateException("Incorrect WMT Bluetooth runtime data map");
        }
        var localBss = memory.getBlock("BT_LOCAL_BSS");
        var gp = currentProgram.getLanguage().getRegister("gp");
        if (localBss == null || localBss.isExecute() || localBss.getSize() != 0x200
                || localBss.getStart().getOffset() != 0x02011020
                || memory.getInt(localBss.getStart()) != 0
                || currentProgram.getProgramContext().getValue(gp, local.getStart(), false)
                    .longValueExact() != 0x02012220
                || currentProgram.getProgramContext().getValue(gp, emi.getStart(), false)
                    .longValueExact() != 0x02012220) {
            throw new IllegalStateException("Incorrect GP-relative initialization map");
        }
        var dictionary = currentProgram.getOptions("MediaTek WMT Bluetooth")
            .getString("PICUS dictionary", "");
        if (dictionary.lines().count() != 13 || !dictionary.contains("ALTERNATE_EVENT")) {
            throw new IllegalStateException("Missing PICUS dictionary");
        }
        var entry = toAddr(0x22820);
        disassemble(entry);
        if (getFunctionAt(entry) == null) {
            createFunction(entry, "test_entry");
        }
        for (long offset : new long[] {0x22980, 0x229a0}) {
            var address = toAddr(offset);
            disassemble(address);
            if (getFunctionAt(address) == null) {
                createFunction(address, null);
            }
        }
        runScript("AnnotateWmtBluetoothLogs.java");
        var listing = currentProgram.getListing();
        String comment = listing.getComment(CommentType.EOL, toAddr(0x22824));
        String last = listing.getComment(CommentType.EOL, toAddr(0x2287c));
        String unrelated = listing.getComment(CommentType.EOL, toAddr(0x22884));
        if (comment == null || !comment.contains("TEST_EVENT_0")
                || !comment.contains("ALTERNATE_EVENT")
                || last == null || !last.contains("TEST_EVENT_11")
                || unrelated != null && unrelated.contains("PICUS")) {
            throw new IllegalStateException("Incorrect PICUS call-site annotations");
        }
        println("MTK_WMT_BT_IMPORT_OK");
    }
}
