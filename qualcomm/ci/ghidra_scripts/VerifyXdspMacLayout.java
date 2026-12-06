import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Instruction;
import java.io.IOException;
import java.util.Arrays;
import java.util.Random;

/** Validate recovered three-register and multiply-accumulate selector layouts. */
public class VerifyXdspMacLayout extends GhidraScript {
    private static final String[] WIDE = {"W0", "W1", "W2", "W3", "R01", "R23", "R45", "R67"};
    private int word;
    private int checks;
    private int results;

    @Override
    public void run() throws Exception {
        word = Integer.parseUnsignedInt(getScriptArgs()[0], 16);
        Random rng = new Random(0x9820e);
        EmulatorHelper emulator = new EmulatorHelper(currentProgram);
        try {
            for (int dst = 0; dst < 8; dst++) {
                for (int left = 0; left < 8; left++) {
                    for (int right = 0; right < 8; right++) {
                        checkScalar(emulator, dst, left, right, false, rng);
                        checkScalar(emulator, dst, left, right, true, rng);
                    }
                    for (int cond = 0; cond < 6; cond++) {
                        if (dst == left) {
                            check("INCcc R" + dst + ",0x" + cond);
                        } else {
                            check("MOVcc R" + dst + ",R" + left + ",0x" + cond);
                        }
                    }
                    check("INC_MOD R" + dst + ",R" + left);
                    check("MOV_WIDE " + WIDE[dst] + "," + WIDE[left]);
                }
            }
        } finally {
            emulator.dispose();
        }
        for (int dst = 0; dst < 4; dst++) {
            for (int left = 0; left < 4; left++) {
                for (int right = 0; right < 4; right++) {
                    for (int mode = 0; mode < 4; mode++) {
                        String operands = " W" + dst + ",W" + left + ",W" + right + ",0x" + mode;
                        check("ADD_WIDE" + operands);
                        check("SUB_WIDE" + operands);
                    }
                }
                for (int a = 0; a < 8; a++) {
                    for (int b = 0; b < 8; b++) {
                        String operands = " W" + dst + ",W" + left + ",R" + a + ",R" + b;
                        check("MAC_WIDE" + operands);
                        check("MSUB_WIDE" + operands);
                    }
                }
            }
            check("NEG_WIDE W" + dst);
        }
        for (int i = 0; i < 3; i++) {
            require("RAW16".equals(next().getMnemonicString()), "Reserved encoding");
        }
        check("NOP");
        println("XDSP MAC layout verified " + checks + " operand checks, " + results + " non-overflow scalar results");
    }

    private void checkScalar(EmulatorHelper emulator, int dst, int left, int right,
            boolean subtract, Random rng) throws Exception {
        int address = 2 * word;
        check((subtract ? "SUB_R" : "ADD_R") + " R" + dst + ",R" + left + ",R" + right);
        for (int trial = 0; trial < 4; trial++) {
            int[] initial = new int[8];
            Arrays.setAll(initial, i -> rng.nextInt(1 << 20) - (1 << 19));
            if (trial == 0) {
                initial[left] = 0;
                initial[right] = 0;
            } else if (trial == 1) {
                initial[left] = 0x3ffff;
                initial[right] = 0x3ffff;
            } else if (trial == 2) {
                initial[left] = -0x40000;
                initial[right] = -0x40000;
            }
            int expected = subtract ? initial[left] - initial[right] : initial[left] + initial[right];
            if (expected < -524288 || expected > 524287) {
                // Out-of-range result is intentionally opaque, not a wraparound claim.
                initial[left] >>= 1;
                initial[right] >>= 1;
                expected = subtract ? initial[left] - initial[right] : initial[left] + initial[right];
            }
            for (int reg = 0; reg < 8; reg++) {
                emulator.writeRegister("R" + reg, initial[reg] & 0xfffff);
            }
            emulator.writeRegister(emulator.getPCRegister(), address);
            require(emulator.step(monitor), "Scalar arithmetic: " + emulator.getLastError());
            require(emulator.getExecutionAddress().equals(toAddr(address + 2L)), "Scalar instruction length");
            for (int reg = 0; reg < 8; reg++) {
                int value = reg == dst ? expected : initial[reg];
                require(emulator.readRegister("R" + reg).intValue() == (value & 0xfffff), "Scalar result/register preservation");
            }
            results++;
        }
    }

    private Instruction next() throws IOException {
        Instruction instruction = getInstructionAt(toAddr(2L * word));
        require(instruction != null && instruction.getLength() == 2, "Instruction length at " + word);
        word++;
        checks++;
        return instruction;
    }

    private void check(String expected) throws IOException {
        Instruction instruction = next();
        require(expected.equals(instruction.toString()), "Expected " + expected + ", got " + instruction);
    }

    private static void require(boolean valid, String message) throws IOException {
        if (!valid) {
            throw new IOException(message);
        }
    }
}
