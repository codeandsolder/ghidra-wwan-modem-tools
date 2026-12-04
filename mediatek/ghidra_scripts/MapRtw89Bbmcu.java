// Map the CPU-local text and data of an extracted RTL8922A BwfR image.
//@category Realtek

import java.io.ByteArrayInputStream;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.mem.MemoryBlock;
import mtk_mddb.core.Rtw89BbmcuImage;

public class MapRtw89Bbmcu extends GhidraScript {
    @Override
    protected void run() throws Exception {
        if (!"RISCV:LE:32:default".equals(currentProgram.getLanguageID().toString())) {
            throw new IllegalArgumentException("Select RV32 little endian for the BBMCU");
        }
        var blocks = java.util.Arrays.stream(currentProgram.getMemory().getBlocks())
            .filter(MemoryBlock::isInitialized).toList();
        if (blocks.size() != 1 || blocks.getFirst().getSize() > Integer.MAX_VALUE) {
            throw new IllegalArgumentException("Import the extracted BwfR payload as a raw binary");
        }
        var raw = blocks.getFirst();
        byte[] bytes = new byte[(int) raw.getSize()];
        if (currentProgram.getMemory().getBytes(raw.getStart(), bytes) != bytes.length) {
            throw new IllegalArgumentException("Incomplete BwfR read");
        }
        var layout = Rtw89BbmcuImage.parse(bytes);
        raw.setExecute(false);
        raw.setWrite(false);
        createLabel(raw.getStart(), "bbmcu_bwfR_header", true);
        map("bbmcu_text", bytes, layout.textAddress(), layout.textOffset(), layout.textSize(), true);
        if (layout.dataSize() != 0) {
            map("bbmcu_data", bytes, layout.dataAddress(), layout.dataOffset(), layout.dataSize(), false);
        }
        var entry = toAddr(layout.entry());
        currentProgram.getSymbolTable().addExternalEntryPoint(entry);
        disassemble(entry);
        createFunction(entry, "bbmcu_entry");
    }

    private void map(String name, byte[] bytes, long address, int offset, int size, boolean execute)
        throws Exception {
        var start = toAddr(address);
        var block = currentProgram.getMemory().createInitializedBlock(name, start,
            new ByteArrayInputStream(bytes, offset, size), size, monitor, false);
        block.setRead(true);
        block.setWrite(!execute);
        block.setExecute(execute);
    }
}
