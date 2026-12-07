import ghidra.app.script.GhidraScript;

public class VerifyMtkSspmImport extends GhidraScript {
    @Override public void run() throws Exception {
        var mem = currentProgram.getMemory();
        var factory = currentProgram.getAddressFactory();
        var pmem = factory.getAddressSpace("PMEM");
        var dmem = factory.getAddressSpace("DMEM");
        var code = mem.getBlock("SSPM_PM");
        var data = mem.getBlock("SSPM_DM");
        var cpm = mem.getBlock("SSPM_CPM");
        if (!"MTK_MODEM_MD32:LE:32:default".equals(currentProgram.getLanguageID().toString())
                || !code.getStart().equals(pmem.getAddress(0)) || code.getSize() != 0x90
                || !code.isExecute() || !data.getStart().equals(dmem.getAddress(0x90))
                || data.getSize() != 7 || data.isExecute() || !data.isWrite()
                || !cpm.getStart().equals(pmem.getAddress(0x16000))
                || cpm.getSize() != 4 || !cpm.isExecute()) {
            throw new IllegalStateException("Incorrect SSPM import layout");
        }
        var vector = pmem.getAddress(0);
        var entry = pmem.getAddress(0x80);
        disassemble(vector);
        disassemble(entry);
        if (getInstructionAt(vector) == null || !"j".equals(getInstructionAt(vector).getMnemonicString())
                || java.util.Arrays.stream(getReferencesFrom(vector)).noneMatch(ref ->
                    ref.getReferenceType().isJump() && ref.getToAddress().equals(entry))
                || getInstructionAt(entry) == null || !"halt".equals(getInstructionAt(entry).getMnemonicString())
                || getSymbolAt(entry) == null
                || mem.getByte(dmem.getAddress(0x90)) != 1) {
            throw new IllegalStateException("Incorrect SSPM vector, instruction or initialized data");
        }
        println("MTK_SSPM_IMPORT_OK");
    }
}
