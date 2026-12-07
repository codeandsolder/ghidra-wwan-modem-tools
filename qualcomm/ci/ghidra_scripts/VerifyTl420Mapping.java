import ghidra.app.script.GhidraScript;
import ghidra.program.model.symbol.RefType;

/** Validate the observable mapping and references produced by the packaged script. */
public class VerifyTl420Mapping extends GhidraScript {
    @Override public void run() throws Exception {
        var memory = currentProgram.getMemory();
        var local = memory.getBlock("TL420_LOCAL_CODE");
        if (local == null || !local.isMapped() || local.getSize() != 0x20000
                || local.getStart().getOffset() != 0 || !local.getStart().getAddressSpace().isOverlaySpace()
                || local.isWrite() || local.isExecute()) {
            throw new IllegalStateException("Incorrect local program view");
        }
        var site = local.getStart().add(0x200);
        var target = local.getStart().add(0x100);
        var refs = currentProgram.getReferenceManager().getReferencesFrom(site);
        if (refs.length != 1 || !refs[0].getToAddress().equals(target)
                || !RefType.DATA.equals(refs[0].getReferenceType())) {
            throw new IllegalStateException("Expected exactly one candidate data reference");
        }
        for (int i = 0; i < 16; i++) {
            if (memory.getByte(target.add(i)) != (byte) (i + 1)) {
                throw new IllegalStateException("Wrong relocated byte at " + i);
            }
        }
        var bookmark = currentProgram.getBookmarkManager().getBookmark(site, "Analysis", "TL420 operand candidate RELATIVE_TARGET");
        if (bookmark == null || currentProgram.getListing().getInstructionAt(site) != null) {
            throw new IllegalStateException("Candidate must be annotated without creating instructions");
        }
        println("TL420 overlay and idempotent data reference verified");
    }
}
