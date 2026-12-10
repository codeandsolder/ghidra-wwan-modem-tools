import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;

import ghidra.app.script.GhidraScript;

public class VerifyGctScripts extends GhidraScript {
    @Override public void run() throws Exception {
        var base = currentProgram.getMinAddress();
        for (int offset : new int[] {0, 0x20, 0x40}) {
            var entry = base.add(offset);
            if (!disassemble(entry) || createFunction(entry, "fixture_" + offset) == null) {
                throw new IllegalStateException("Cannot create fixture function: " + entry);
            }
        }
        Path report = Path.of(getScriptArgs()[0]);
        runScript("FindAddressUses.java", new String[] {report.toString(), "--alias-radius=0", "56781234"});
        String addresses = Files.readString(report);
        if (!addresses.contains("MOVW/MOVT") || !addresses.contains("d5100004")
                || addresses.contains("d5100028") || addresses.contains("d5100048")) {
            throw new IllegalStateException("Incorrect straight-line address construction: " + addresses);
        }
        runScript("DecompileFunctions.java", new String[] {report.toString(), "--no-decompile", "thumb:d5100000"});
        if (getFunctionAt(base) == null || !"fixture_0".equals(getFunctionAt(base).getName())
                || getInstructionAt(base) == null || getInstructionAt(base).getLength() != 4) {
            throw new IllegalStateException("Conflicting Thumb query damaged existing analysis");
        }
        runScript("GctRfSurvey.java", new String[] {report.toString(), "0"});
        String commands = Files.readString(report);
        if (!commands.contains("GCT command-table runs: 2") || !commands.contains("GCT command records: 6")
                || !commands.contains("NAME_DESC_FLAGS_TARGET") || !commands.contains("TARGET_NAME_DESC_FLAGS")
                || !commands.contains("| subtable | `d5100340`")) {
            throw new IllegalStateException("Incorrect BE8 command table recovery: " + commands);
        }
        for (int offset : new int[] {0x120, 0x140}) {
            var entry = base.add(offset);
            currentProgram.getProgramContext().setValue(
                currentProgram.getRegister("TMode"), entry, entry, BigInteger.ONE);
            if (!disassemble(entry)) {
                throw new IllegalStateException("Cannot disassemble Thumb constructor " + entry);
            }
        }
        var identity = base.add(0x5ac6e8);
        var memory = currentProgram.getMemory();
        memory.createInitializedBlock("pam_identity", identity, 96, (byte) 0, monitor, false);
        for (int id : new int[] {14, 15}) {
            memory.setBytes(identity.add(id * 6), new byte[] {0, 0, 0x0f, 0, 0x0a, (byte) 0xa5});
        }
        runScript("DumpGctPamProfiles.java", new String[] {
            report.toString(), "--freq=test:900000", "14:d5100121", "15:d5100141"});
        String profiles = Files.readString(report);
        String zeros = "00".repeat(33);
        if (!profiles.contains("42" + zeros) || !profiles.contains("43" + zeros)
                || !profiles.contains("manufacturer `0xa5`")) {
            throw new IllegalStateException("Incorrect emulated constructor output: " + profiles);
        }
        println("GCT_SCRIPT_FIXTURE_PASS");
    }
}
