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
        var vectorSite = local.getStart();
        var vectorRefs = currentProgram.getReferenceManager().getReferencesFrom(vectorSite);
        if (vectorRefs.length != 1 || !vectorRefs[0].getToAddress().equals(local.getStart().add(0x482))
                || !RefType.DATA.equals(vectorRefs[0].getReferenceType())
                || currentProgram.getBookmarkManager().getBookmark(vectorSite, "Analysis",
                    "TL420 operand candidate VECTOR_TARGET") == null
                || currentProgram.getListing().getInstructionAt(vectorSite) != null) {
            throw new IllegalStateException("Expected idempotent vector candidate in local view");
        }
        var effectSite = local.getStart().add(0x300);
        var effect = currentProgram.getBookmarkManager().getBookmark(effectSite, "Analysis", "TL420 operand candidate MASK_EFFECT");
        if (effect == null || !effect.getComment().contains("candidate byte=161027e")
                || !effect.getComment().contains("mask candidate=fff7")
                || currentProgram.getListing().getInstructionAt(effectSite) != null) {
            throw new IllegalStateException("Expected narrow mask-effect candidate at sequence anchor");
        }
        println("TL420 overlay and idempotent data reference verified");
    }
}
