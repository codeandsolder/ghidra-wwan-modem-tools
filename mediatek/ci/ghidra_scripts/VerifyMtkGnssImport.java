import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;

import ghidra.app.script.GhidraScript;
import ghidra.formats.gfilesystem.FileSystemService;
import ghidra.formats.gfilesystem.FileSystemProbeConflictResolver;
import mtk_mddb.ghidra.gnss.MtkGnssDspLoader;
import mtk_mddb.ghidra.gnss.MtkGnssLibraryFileSystem;

public class VerifyMtkGnssImport extends GhidraScript {
    @Override protected void run() throws Exception {
        require(MtkGnssDspLoader.LANGUAGE.equals(currentProgram.getLanguageID().getIdAsString()), "language");
        var code = currentProgram.getAddressFactory().getAddressSpace("CODE");
        var data = currentProgram.getAddressFactory().getAddressSpace("DATA");
        var memory = currentProgram.getMemory();
        var start = code.getAddress(0x10000);
        require(start.getAddressableWordOffset() == 0x8000, "word address");
        require(memory.getShort(start) == (short) 0x4180, "decoded first instruction");
        require(memory.getBlock(start).getSize() == 40, "code extent");
        require(memory.getBlock(data.getAddress(0)).getSize() == 0x20000, "data logical extent");
        require(!memory.getBlock(data.getAddress(0)).isInitialized(), "data is unknown");
        require(memory.getBlock(code.getAddress(0x246)) == null, "resident ROM must remain unmapped");
        require(currentProgram.getSymbolTable().isExternalEntryPoint(code.getAddress(0x10008)), "entry vector");
        require(currentProgram.getSymbolTable().isExternalEntryPoint(code.getAddress(0x1000c)), "dispatch entry");
        require(currentProgram.getListing().getInstructionAt(code.getAddress(0x10012)) != null, "body analysis");
        File library = new File(getScriptArgs()[0]);
        byte[] expected = Files.readAllBytes(Path.of(getScriptArgs()[1]));
        var service = FileSystemService.getInstance();
        try (var ref = service.probeFileForFilesystem(service.getLocalFSRL(library), monitor,
                FileSystemProbeConflictResolver.CHOOSEFIRST)) {
            require(ref != null && ref.getFilesystem() instanceof MtkGnssLibraryFileSystem, "filesystem probe");
            var fs = ref.getFilesystem();
            var children = fs.getListing(null);
            require(children.size() == 2, "embedded image count");
            for (var child : children) {
                try (var provider = fs.getByteProvider(child, monitor)) {
                    require(Arrays.equals(expected, provider.readBytes(0, provider.length())), "embedded bytes");
                }
            }
        }
        println("MTK_GNSS_IMPORT_OK");
    }

    private static void require(boolean condition, String detail) {
        if (!condition) {
            throw new IllegalStateException("GNSS import verification failed: " + detail);
        }
    }
}
