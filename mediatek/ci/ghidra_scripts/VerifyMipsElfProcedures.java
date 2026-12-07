// Verify mixed-mode procedure recovery, duplicate and invalid records.
//@category MIPS
import java.math.BigInteger;
import ghidra.app.script.GhidraScript;

public class VerifyMipsElfProcedures extends GhidraScript {
    @Override public void run() throws Exception {
        var mode = currentProgram.getLanguage().getRegister("ISA_MODE");
        for (long offset : new long[] {0x1010, 0x1022, 0x1040}) {
            var address = toAddr(offset);
            var expected = offset == 0x1040 ? BigInteger.ZERO : BigInteger.ONE;
            var instruction = getInstructionAt(address);
            if (getFunctionAt(address) == null || instruction == null
                    || !expected.equals(currentProgram.getProgramContext().getValue(mode, address, false))) {
                throw new AssertionError("Missing or incorrectly decoded procedure at " + address);
            }
            String mnemonic = offset == 0x1040 ? "jr" : "move16";
            if (!mnemonic.equals(instruction.getMnemonicString())) {
                throw new AssertionError("Unexpected instruction: " + instruction);
            }
        }
        for (long offset : new long[] {0x1060, 0x1080, 0x2000}) {
            if (getFunctionAt(toAddr(offset)) != null
                    || currentProgram.getSymbolTable().isExternalEntryPoint(toAddr(offset))) {
                throw new AssertionError("Invalid or ambiguous record created procedure at " + offset);
            }
        }
        println("MIPS_PDR_FIXTURE_PASS");
    }
}
