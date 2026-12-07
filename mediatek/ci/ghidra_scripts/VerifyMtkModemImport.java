import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;

public class VerifyMtkModemImport extends GhidraScript {
    @Override public void run() throws Exception {
        String group = getScriptArgs()[0];
        var memory = currentProgram.getMemory();
        var factory = currentProgram.getAddressFactory();
        var pmem = factory.getAddressSpace("PMEM");
        var dmem = factory.getAddressSpace("DMEM");
        if (!"MTK_MODEM_MD32:LE:32:default".equals(currentProgram.getLanguageID().toString())
                || memory.getBlock("VECTOR_TABLE").isExecute()
                || !memory.getBlock("RESIDENT_CODE").isExecute()
                || !memory.getBlock("OVERLAY_CODE").getStart().equals(
                    pmem.getAddress("RAKE".equals(group) ? 0x5180 : 0x20100))
                || !memory.getBlock("LOCAL_DATA").getStart().equals(dmem.getAddress(0))) {
            throw new IllegalStateException("Incorrect MD32 import layout");
        }
        Address entry = pmem.getAddress(0x80);
        if (!disassemble(entry)
                || !"sethi".equals(getInstructionAt(entry).getMnemonicString())
                || !"or".equals(getInstructionAt(entry.add(4)).getMnemonicString())
                || !"j16".equals(getInstructionAt(entry.add(10)).getMnemonicString())) {
            throw new IllegalStateException("Incorrect normalized instruction bytes");
        }
        if ("SCQ16".equals(group) && !memory.getBlock("SHARED_DATA").getStart().equals(
                dmem.getAddress(0xa9a00000L))) {
            throw new IllegalStateException("Incorrect SCQ16 shared data");
        }
        if (getSymbolAt(entry) == null) {
            throw new IllegalStateException("Missing reset entry");
        }
        println("MTK_MODEM_IMPORT_OK " + group);
    }
}
