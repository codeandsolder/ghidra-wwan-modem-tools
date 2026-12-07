import java.io.File;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;

import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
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
        require(memory.getBlock(start).getSize() == 90, "code extent");
        require(memory.getBlock(data.getAddress(0)).getSize() == 0x20000, "data logical extent");
        require(!memory.getBlock(data.getAddress(0)).isInitialized(), "data is unknown");
        require(memory.getBlock(code.getAddress(0x246)) == null, "resident ROM must remain unmapped");
        require(currentProgram.getSymbolTable().isExternalEntryPoint(code.getAddress(0x10008)), "entry vector");
        require(currentProgram.getSymbolTable().isExternalEntryPoint(code.getAddress(0x1000c)), "dispatch entry");
        require(currentProgram.getListing().getInstructionAt(code.getAddress(0x10012)) != null, "body analysis");
        var listing = currentProgram.getListing();
        var delayedLong = listing.getInstructionAt(code.getAddress(2L * 0x8015));
        var delayedShort = listing.getInstructionAt(code.getAddress(2L * 0x8019));
        require(delayedLong != null && delayedLong.getDelaySlotDepth() > 0, "long delayed return");
        require(delayedShort != null && delayedShort.getDelaySlotDepth() > 0, "short delayed return");
        require(listing.getInstructionAt(code.getAddress(2L * 0x8016)).isInDelaySlot(), "two-word slot");
        require(listing.getInstructionAt(code.getAddress(2L * 0x801a)).isInDelaySlot(), "first single-word slot");
        require(listing.getInstructionAt(code.getAddress(2L * 0x801b)).isInDelaySlot(), "second single-word slot");
        require(Arrays.stream(delayedLong.getPcode()).anyMatch(op ->
            op.getOpcode() == ghidra.program.model.pcode.PcodeOp.STORE), "slot store included in return p-code");
        var converter = code.getAddress(2L * 0x801c);
        require(currentProgram.getSymbolTable().isExternalEntryPoint(converter), "known routine entry");
        require(currentProgram.getSymbolTable().getPrimarySymbol(converter).getName()
            .startsWith("gnss_hz_to_tuning_word"), "known routine label");
        verifyFrequencyConversion(converter);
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

    private void verifyFrequencyConversion(Address converter) throws Exception {
        var data = currentProgram.getAddressFactory().getAddressSpace("DATA");
        var mask = BigInteger.ONE.shiftLeft(40).subtract(BigInteger.ONE);
        // Nominal multiply mode; return through the Teak stack to word address 0x8000.
        for (long frequency : new long[] {0, 1, -1, 1000, -1000, 1023000,
                7164000, -7164000, 13188000, 32704000}) {
            var emu = new EmulatorHelper(currentProgram);
            try {
                for (String reg : new String[] {"SATA", "CMD", "CPC", "CCNTA", "CREP"}) {
                    emu.writeRegister(reg, BigInteger.ONE);
                }
                for (String reg : new String[] {"SAT", "HWM", "PS0", "PS1", "P0E", "a1", "p0", "x0", "y0"}) {
                    emu.writeRegister(reg, BigInteger.ZERO);
                }
                emu.writeRegister("a0", BigInteger.valueOf(frequency).and(mask));
                emu.writeRegister("sp", BigInteger.valueOf(0x3f00));
                emu.writeMemory(data.getAddress(2L * 0x3f00), new byte[] {0, (byte) 0x80, 0, 0});
                emu.writeRegister(emu.getPCRegister(), BigInteger.valueOf(converter.getAddressableWordOffset()));
                for (int step = 0; step < 30 && emu.readRegister("pc").intValue() != 0x8000; step++) {
                    require(emu.step(monitor), "frequency emulator: " + emu.getLastError());
                }
                require(emu.readRegister("pc").intValue() == 0x8000, "frequency routine returned");
                long actual = emu.readRegister("a0").longValue();
                if ((actual & (1L << 39)) != 0) {
                    actual -= 1L << 40;
                }
                // Independent ideal scaling, and exact rounded fixed-point implementation.
                long ideal = Math.floorDiv(frequency * (1L << 22) + 500000, 1000000);
                long fixedPoint = (frequency * 0x431bde83L + (1L << 27)) >> 28;
                require(actual == ideal && actual == fixedPoint, "frequency conversion: " + frequency);
            } finally {
                emu.dispose();
            }
        }
    }

    private static void require(boolean condition, String detail) {
        if (!condition) {
            throw new IllegalStateException("GNSS import verification failed: " + detail);
        }
    }
}
