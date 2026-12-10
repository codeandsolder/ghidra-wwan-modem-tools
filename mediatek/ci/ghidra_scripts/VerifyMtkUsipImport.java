import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.CommentType;
import mtk_mddb.ghidra.modem.MtkUsipFirmwareLoader;

public class VerifyMtkUsipImport extends GhidraScript {
    @Override public void run() throws Exception {
        var memory = currentProgram.getMemory();
        var block = memory.getBlock(MtkUsipFirmwareLoader.RESIDENT);
        if (block == null || block.isExecute() || !block.getStart().equals(toAddr(0))
                || block.getSize() != 0x800 || memory.getInt(toAddr(0x440)) != 0x400ef020
                || getInstructionAt(toAddr(0x440)) != null) {
            throw new IllegalStateException("Incorrect raw USIP import");
        }
        if (getSymbolAt(toAddr(0x440)) == null || getSymbolAt(toAddr(0x460)) == null
                || currentProgram.getReferenceManager().getReferencesFrom(toAddr(0x440)).length != 1
                || !currentProgram.getReferenceManager().getReferencesFrom(toAddr(0x440))[0]
                    .getToAddress().equals(toAddr(0x460))) {
            throw new IllegalStateException("Missing symbol-correlated USIP candidate reference");
        }
        var listing = currentProgram.getListing();
        if (!listing.getComment(CommentType.EOL, toAddr(0x440)).contains("packet boundary start")
                || !listing.getComment(CommentType.EOL, toAddr(0x444)).contains("START")
                || !listing.getComment(CommentType.EOL, toAddr(0x448)).contains("0xc030")
                || getSymbolAt(toAddr(0x470)) != null) {
            throw new IllegalStateException("Incorrect diagnostic or overlay filtering");
        }
        println("MTK_USIP_IMPORT_OK");
    }
}
