// Exercise inferred XDSP bitfield result semantics independently of the listing.
import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import java.io.IOException;
import java.util.Random;

public class VerifyXdspPcode extends GhidraScript {
    @Override
    public void run() throws Exception {
        EmulatorHelper emulator = new EmulatorHelper(currentProgram);
        try {
            // Existing smoke fixture: full 20-bit immediate containing an opcode-looking literal.
            step(emulator, 0x2a);
            require(emulator.readRegister("R0").intValue() == 0xf017, "LDI20");
            int word = Integer.parseUnsignedInt(getScriptArgs()[0], 16);
            Random rng = new Random(0x9820e);
            int tests = 0;
            for (int lsb = 0; lsb < 20; lsb++) {
                for (int width = 1; width <= 20 - lsb; width++) {
                    int src = (lsb + width) & 7;
                    int dst = (lsb + 3 * width) & 7;
                    String srcName = "R" + src;
                    String dstName = "R" + dst;
                    int mask = (1 << width) - 1;
                    require("BFXU".equals(getInstructionAt(toAddr(2L * word)).getMnemonicString()),
                            "BFXU mnemonic at " + word);
                    for (int value : new int[]{0, 0xfffff, 1 << lsb, rng.nextInt(1 << 20)}) {
                        emulator.writeRegister(srcName, value);
                        if (src != dst) {
                            emulator.writeRegister(dstName, 0xabcde);
                        }
                        step(emulator, word);
                        int expected = (value >>> lsb) & mask;
                        require(emulator.readRegister(dstName).intValue() == expected,
                                "BFXU " + lsb + "/" + width + " value " + value);
                        if (src != dst) {
                            require(emulator.readRegister(srcName).intValue() == value, "Source clobbered");
                        }
                        tests++;
                    }
                    word += 2;
                }
            }
            require("EXT2A".equals(getInstructionAt(toAddr(2L * word)).getMnemonicString()),
                    "Invalid positive-shift field must stay generic");
            require("EXT2A".equals(getInstructionAt(toAddr(2L * (word + 2))).getMnemonicString()),
                    "Invalid overwide field must stay generic");
            println("XDSP p-code verified " + tests + " legal bitfield cases and invalid encoding fallback");
        } finally {
            emulator.dispose();
        }
    }

    private void step(EmulatorHelper emulator, int word) throws Exception {
        emulator.writeRegister(emulator.getPCRegister(), 2L * word);
        require(emulator.step(monitor), "Step failed: " + emulator.getLastError());
        require(emulator.getExecutionAddress().equals(toAddr(2L * (word + 2))), "Instruction length");
    }

    private static void require(boolean valid, String message) throws IOException {
        if (!valid) {
            throw new IOException(message);
        }
    }
}
