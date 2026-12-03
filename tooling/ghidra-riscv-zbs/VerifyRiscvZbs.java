// Exercise ratified RISC-V Zbs semantics in the Ghidra emulator.
// Run on a synthetic writable 4 KiB raw binary, not a firmware program.
//@category RISC-V

import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;

import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;

public class VerifyRiscvZbs extends GhidraScript {
    private static final String[] NAMES = {"bclr", "bext", "binv", "bset"};
    private static final int[] FUNCT7 = {0x24, 0x24, 0x34, 0x14};

    @Override
    public void run() throws Exception {
        int width = currentProgram.getLanguage().getLanguageDescription().getSize();
        if (width != 32 && width != 64) {
            throw new IllegalArgumentException("Expected RV32 or RV64");
        }
        var start = currentProgram.getMemory().getBlocks()[0].getStart();
        int count = 0;
        var widthMask = BigInteger.ONE.shiftLeft(width).subtract(BigInteger.ONE);
        var values = new BigInteger[] {BigInteger.ZERO, widthMask, new BigInteger("a5a55a5a12345678", 16).and(widthMask)};
        for (int op = 0; op < NAMES.length; op++) {
            for (boolean immediate : new boolean[] {false, true}) {
                int[] indexes = immediate ? new int[] {0, 1, width - 1} : new int[] {0, 1, width - 1, width, width + 1, -1};
                for (int index : indexes) {
                    for (int dest : new int[] {10, 11, 0}) {
                        int field = immediate ? (FUNCT7[op] << 5) | index : (FUNCT7[op] << 5) | 12;
                        int word = (field << 20) | (11 << 15) | ((op == 1 ? 5 : 1) << 12)
                            | (dest << 7) | (immediate ? 0x13 : 0x33);
                        var addr = start.add(4L * count);
                        count++;
                        currentProgram.getMemory().setBytes(addr,
                            ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(word).array());
                        disassemble(addr);
                        String expectedName = NAMES[op] + (immediate ? "i" : "");
                        var instruction = currentProgram.getListing().getInstructionAt(addr);
                        if (instruction == null || !expectedName.equals(instruction.getMnemonicString())) {
                            throw new AssertionError("Wrong mnemonic: " + instruction + " for " + expectedName);
                        }
                        for (var value : values) {
                            var emulator = new EmulatorHelper(currentProgram);
                            try {
                                emulator.writeRegister(emulator.getPCRegister(), addr.getOffset());
                                emulator.writeRegister("a1", value);
                                emulator.writeRegister("a2", index);
                                if (!emulator.step(monitor)) {
                                    throw new AssertionError(emulator.getLastError());
                                }
                                int bit = index & (width - 1);
                                var expected = switch (op) {
                                    case 0 -> value.clearBit(bit);
                                    case 1 -> value.testBit(bit) ? BigInteger.ONE : BigInteger.ZERO;
                                    case 2 -> value.flipBit(bit);
                                    case 3 -> value.setBit(bit);
                                    default -> throw new AssertionError();
                                };
                                String register = switch (dest) {
                                    case 0 -> "zero";
                                    case 10 -> "a0";
                                    case 11 -> "a1";
                                    default -> throw new AssertionError();
                                };
                                if (dest == 0) {
                                    expected = BigInteger.ZERO;
                                }
                                var actual = emulator.readRegister(register).and(widthMask);
                                if (!expected.equals(actual)) {
                                    throw new AssertionError(expectedName + " index=" + index + " value=" + value
                                        + " expected=" + expected + " actual=" + actual);
                                }
                            } finally {
                                emulator.dispose();
                            }
                        }
                    }
                }
            }
        }
        println("ZBS_PASS RV" + width + " instruction_cases=" + count + " value_cases=" + count * values.length);
    }
}
