import ghidra.app.script.GhidraScript;

public class VerifyMtkScpImport extends GhidraScript {
    @Override public void run() throws Exception {
        var mem = currentProgram.getMemory();
        var boot = mem.getBlock("SCP_BOOTSTRAP");
        var main = mem.getBlock("SCP_TCM");
        var storage = mem.getBlock("SCP_LOAD_STORAGE");
        var first = mem.getBlock("SCP_OVL_sensor_one_41000");
        var second = mem.getBlock("SCP_OVL_sensor_two_41100");
        if (!"ARM:LE:32:Cortex".equals(currentProgram.getLanguageID().toString())
                || boot.getStart().getOffset() != 0 || !boot.isExecute()
                || main.getStart().getOffset() != 0x800 || main.getEnd().getOffset() != 0x3ffff
                || !main.isExecute() || storage.getStart().getOffset() != 0x40000
                || storage.isExecute() || first.getStart().getOffset() != 0x3e000
                || first.getSize() != 0x100 || second.getStart().getOffset() != 0x3e000
                || second.getSize() != 0x120 || !first.isExecute() || !second.isExecute()
                || first.getStart().getAddressSpace().equals(second.getStart().getAddressSpace())) {
            throw new IllegalStateException("Incorrect SCP memory map");
        }
        checkEntry(toAddr(0x100), "scp_boot_reset");
        checkEntry(toAddr(0x900), "scp_main_reset");
        checkEntry(first.getStart().add(0x10), "sensor_one_init");
        checkEntry(second.getStart().add(0x20), "sensor_two_init");
        println("MTK_SCP_IMPORT_OK");
    }

    private void checkEntry(ghidra.program.model.address.Address entry, String name) throws Exception {
        if (getSymbolAt(entry) == null || !getSymbolAt(entry).getName().equals(name)) {
            throw new IllegalStateException("Missing entry " + name);
        }
        disassemble(entry);
        var instruction = getInstructionAt(entry);
        if (instruction == null || !"bx".equals(instruction.getMnemonicString())
                || !"lr".equals(instruction.getDefaultOperandRepresentation(0))) {
            throw new IllegalStateException("Entry not decoded as Thumb return: " + name);
        }
    }
}
