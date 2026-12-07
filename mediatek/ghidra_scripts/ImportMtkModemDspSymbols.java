// Import the scoped debug symbol list from mtk_bp's DSP debug-info extractor.
//@category MediaTek

import java.io.BufferedReader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Set;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.SymbolUtilities;
import mtk_mddb.ghidra.modem.MtkModemDspLoader;

public class ImportMtkModemDspSymbols extends GhidraScript {
    private static final String[] RAKE_OVERLAYS = {"RAKE_FDD_ROCODE", "RAKE_C2K_ROCODE"};
    private static final String[] SCQ_OVERLAYS = {"SCQ16_LTE_ROCODE", "SCQ16_FDD_ROCODE",
        "SCQ16_TDD_ROCODE", "SCQ16_C2K_ROCODE"};

    @Override protected void run() throws Exception {
        if (!MtkModemDspLoader.LANGUAGE.equals(currentProgram.getLanguageID().getIdAsString())) {
            throw new IllegalArgumentException("Expected an imported MediaTek modem MD32 program");
        }
        String[] args = getScriptArgs();
        if (args.length > 1) {
            throw new IllegalArgumentException("Expected a DSP symbol text path");
        }
        Path path = args.length == 0 ? askFile("Select DSP symbols", "Import").toPath() : Path.of(args[0]);
        var options = currentProgram.getOptions(MtkModemDspLoader.PROGRAM_OPTIONS);
        String group = options.getString(MtkModemDspLoader.GROUP, "");
        int overlay = options.getInt(MtkModemDspLoader.OVERLAY, -1);
        String[] names = switch (group) {
            case "RAKE" -> RAKE_OVERLAYS;
            case "SCQ16" -> SCQ_OVERLAYS;
            default -> throw new IllegalArgumentException("Missing imported DSP group");
        };
        String overlayName = overlay < 0 ? "" : names[overlay];
        Set<String> selected = overlayName.isEmpty() ? Set.of("") : Set.of("", overlayName);
        var code = currentProgram.getAddressFactory().getAddressSpace("PMEM");
        int imported = 0;
        int skipped = 0;
        boolean active = false;
        try (BufferedReader reader = Files.newBufferedReader(path)) {
            for (String line = reader.readLine(); line != null; line = reader.readLine()) {
                monitor.checkCancelled();
                if (line.startsWith("# 0x")) {
                    String[] header = line.strip().split("\\s+");
                    active = header.length >= 3 && header[2].equals("DSP_" + group)
                        && selected.contains(header.length > 3 ? header[3] : "");
                    continue;
                }
                if (!active || line.isBlank() || line.startsWith("#")) {
                    continue;
                }
                String[] fields = line.strip().split("\\s+");
                if (fields.length != 3 || !"f".equals(fields[2])) {
                    continue;
                }
                Address address = code.getAddress(Long.decode(fields[1]));
                MemoryBlock block = currentProgram.getMemory().getBlock(address);
                if (block == null || !block.isExecute()) {
                    skipped++;
                    continue;
                }
                String name = SymbolUtilities.replaceInvalidChars(fields[0], true);
                if (currentProgram.getSymbolTable().getGlobalSymbol(name, address) == null) {
                    var symbol = currentProgram.getSymbolTable().createLabel(address, name, SourceType.IMPORTED);
                    symbol.setPrimary();
                }
                currentProgram.getSymbolTable().addExternalEntryPoint(address);
                imported++;
            }
        }
        printf("Imported %d scoped MD32 function symbols; %d outside executable memory%n", imported, skipped);
    }
}
