import ghidra.app.script.GhidraScript;

public class VerifyDbmdxImport extends GhidraScript {
    @Override public void run() throws Exception {
        var pm = currentProgram.getAddressFactory().getAddressSpace("PMEM");
        var dm = currentProgram.getAddressFactory().getAddressSpace("DMEM");
        var mem = currentProgram.getMemory();
        var entry = pm.getAddress(0x100, true);
        var data = dm.getAddress(0x100, true);
        var highData = dm.getAddress(0x0501c000, true);
        var vector = pm.getAddress(0, true);
        if (pm.getAddressableUnitSize() != 2 || dm.getAddressableUnitSize() != 2
                || mem.getBlocks().length != 4
                || Short.toUnsignedInt(mem.getShort(entry)) != 0x1234
                || Short.toUnsignedInt(mem.getShort(entry.add(2))) != 0x0e00
                || Short.toUnsignedInt(mem.getShort(data)) != 0xbeef
                || Short.toUnsignedInt(mem.getShort(highData)) != 0x41
                || mem.getBlock(highData).getSize() != 6
                || mem.getBlock(entry).isExecute()
                || mem.getBlock(entry).isWrite()
                || !mem.getBlock(data).isWrite()
                || getInstructionAt(vector) != null) {
            throw new IllegalStateException("DBMDx word memory or permissions mismatch");
        }
        var references = currentProgram.getReferenceManager().getReferencesFrom(vector);
        if (references.length != 1 || !references[0].getToAddress().equals(entry)) {
            throw new IllegalStateException("DBMDx reset reference mismatch");
        }
        // Decode the reset instruction explicitly; the remainder is still data-only.
        var decoded = new ghidra.app.util.PseudoDisassembler(currentProgram).disassemble(vector);
        if (!"br".equals(decoded.getMnemonicString()) || decoded.getLength() != 4
                || decoded.getFlows().length != 1 || !decoded.getFlows()[0].equals(entry)) {
            throw new IllegalStateException("DBMDx reset branch decoder mismatch: " + decoded);
        }
        println("DBMDX_MAP_FIXTURE_PASS");
    }
}
