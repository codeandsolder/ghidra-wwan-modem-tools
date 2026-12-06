import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Instruction;
import java.io.IOException;
import java.util.Random;

/** Verify scalar bit operations and the operand layouts inferred from normalization. */
public class VerifyXdspNormalization extends GhidraScript {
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
                for (int src = 0; src < 8; src++) {
                    int address = 2 * word;
                    check("CLZ_NZ20 R" + dst + ",R" + src);
                    for (int i = 0; i < 24; i++) {
                        int value = i < 20 ? 1 << i : switch (i) {
                            case 20 -> 0;
                            case 21 -> 0xfffff;
                            case 22 -> 0x7ffff;
                            default -> rng.nextInt(1 << 20);
                        };
                        execute(emulator, address, dst, src, 0xabcde, value,
                                value == 0 ? 0xfffff : Integer.numberOfLeadingZeros(value) - 12);
                    }
                    check("NEXT_BIT_R R" + dst + ",R" + src);
                    address = 2 * word;
                    check("XOR_R R" + dst + ",R" + src);
                    for (int i = 0; i < 44; i++) {
                        int left = i < 20 ? 1 << i : rng.nextInt(1 << 20);
                        int right = i < 20 ? 0xfffff : rng.nextInt(1 << 20);
                        execute(emulator, address, dst, src, left, right, dst == src ? 0 : left ^ right);
                    }
                }
                String[] unary = {"NOT_R", "INC_R", "DEC_R", "NEG_R"};
                for (int kind = 0; kind < unary.length; kind++) {
                    int address = 2 * word;
                    check(unary[kind] + " R" + dst);
                    for (int value : new int[]{0, 1, 0xfffff, 0x3ffff}) {
                        int expected = switch (kind) {
                            case 0 -> ~value;
                            case 1 -> value + 1;
                            case 2 -> value - 1;
                            default -> -value;
                        };
                        execute(emulator, address, dst, dst, value, value, expected & 0xfffff);
                    }
                }
            }
        } finally {
            emulator.dispose();
        }
        for (int dst = 0; dst < 4; dst++) {
            for (int src = 0; src < 4; src++) {
                check("AND_WIDE W" + dst + ",W" + src);
                check("OR_WIDE W" + dst + ",W" + src);
                for (int cond = 0; cond < 6; cond++) {
                    if (dst == src) {
                        check("WIDE_SELFcc W" + dst + ",0x" + cond);
                    } else {
                        check("MOV_WIDEcc W" + dst + ",W" + src + ",0x" + cond);
                    }
                }
            }
            check("NOT_WIDE W" + dst);
        }
        require("RAW16".equals(next().getMnemonicString()), "Unresolved complement encoding");
        check("NOP");
        println("XDSP normalization verified " + checks + " operand checks, " + results + " result cases");
    }

    private void execute(EmulatorHelper emulator, int address, int dst, int src,
            int left, int right, int expected) throws Exception {
        emulator.writeRegister("R" + dst, left);
        emulator.writeRegister("R" + src, right);
        emulator.writeRegister(emulator.getPCRegister(), address);
        require(emulator.step(monitor), "Step failed: " + emulator.getLastError());
        require(emulator.getExecutionAddress().equals(toAddr(address + 2L)), "Length");
        require(emulator.readRegister("R" + dst).intValue() == expected, "Result at " + address);
        require(dst == src || emulator.readRegister("R" + src).intValue() == right, "Source clobbered");
        results++;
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
