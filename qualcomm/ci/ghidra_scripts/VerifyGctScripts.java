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
        println("GCT_SCRIPT_FIXTURE_PASS");
    }
}
