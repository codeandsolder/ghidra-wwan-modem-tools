import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.CommentType;

public class VerifyIntelWifiImport extends GhidraScript {
    @Override protected void run() throws Exception {
        var memory = currentProgram.getMemory();
        var space = currentProgram.getAddressFactory().getDefaultAddressSpace();
        var mode = getScriptArgs()[0];
        if ("CONTAINER".equals(mode)) {
            var base = space.getAddress(0);
            require(memory.getBlocks().length == 1, "container remains one block");
            require(!memory.getBlock(base).isExecute(), "container is not executable");
            require(currentProgram.getSymbolTable().getPrimarySymbol(base).getName().equals("iwl_tlv_container"),
                "container label");
            boolean pc = false;
            boolean phy = false;
            boolean pnvm = false;
            var addresses = currentProgram.getListing().getCommentAddressIterator(memory, true);
            while (addresses.hasNext()) {
                var address = addresses.next();
                var comment = currentProgram.getListing().getComment(CommentType.PLATE, address);
                if (comment != null) {
                    pc |= comment.contains("LMAC CURRENT PC: debug PC register 0x00d05c18");
                    phy |= comment.contains("prph_phy") && comment.contains("PHY offset=0x100000");
                    pnvm |= comment.contains("PNVM SKU [397523, 0, 0]");
                }
            }
            require(pc && phy && pnvm, "PC, PHY and PNVM metadata preserved");
        } else {
            var text = space.getAddress(0x1000);
            var data = space.getAddress(0x2000);
            require(memory.getBlocks().length == 2, "only selected CPU2 blocks are mapped");
            require(memory.getBlock(space.getAddress(0)) == null, "container removed");
            require(memory.getInt(text) == 0x87654321, "CPU2 code bytes");
            require(memory.getInt(data) == 0xabcdef01, "CPU2 data bytes");
            require(memory.getBlock(text).isExecute(), "explicit executable block");
            require(!memory.getBlock(data).isExecute(), "unselected block remains data");
        }
        println("INTEL_WIFI_IMPORT_OK " + mode);
    }

    private static void require(boolean condition, String detail) {
        if (!condition) {
            throw new IllegalStateException("Intel Wi-Fi verification failed: " + detail);
        }
    }
}
