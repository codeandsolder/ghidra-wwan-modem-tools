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
            verifyArithmetic(emulator, Integer.parseUnsignedInt(getScriptArgs()[1], 16), rng);
            verifyClamp(emulator, Integer.parseUnsignedInt(getScriptArgs()[2], 16), rng);
        } finally {
            emulator.dispose();
        }
    }

    private void verifyArithmetic(EmulatorHelper emulator, int start, Random rng) throws Exception {
        int word = start;
        int cases = 0;
        int operands = 0;
        for (int dst = 0; dst < 8; dst++) {
            for (int src = 0; src < 8; src++) {
                String destination = "R" + dst;
                String source = "R" + src;
                String move = dst == src ? "INC_R " + destination : "MOV_R " + destination + "," + source;
                require(move.equals(getInstructionAt(toAddr(2L * word)).toString()), "Move operands " + word);
                operands++;
                String[] mnemonics = {"MOV_R", "AND_R", "OR_R"};
                for (int operation = dst == src ? 1 : 0; operation < mnemonics.length; operation++) {
                    if (operation != 0) {
                        require((mnemonics[operation] + " " + destination + "," + source)
                                .equals(getInstructionAt(toAddr(2L * (word + operation))).toString()), "Logic operands");
                        operands++;
                    }
                    int[] values = {0, 0xfffff, 0x80000, rng.nextInt(1 << 20)};
                    for (int value : values) {
                        int initial = dst == src ? value : rng.nextInt(1 << 20);
                        emulator.writeRegister(destination, initial);
                        emulator.writeRegister(source, value);
                        emulator.writeRegister(emulator.getPCRegister(), 2L * (word + operation));
                        require(emulator.step(monitor), "Arithmetic failed: " + emulator.getLastError());
                        require(emulator.getExecutionAddress().equals(toAddr(2L * (word + operation + 1))), "Length");
                        int expected = switch (operation) {
                            case 0 -> value;
                            case 1 -> initial & value;
                            default -> initial | value;
                        };
                        require(emulator.readRegister(destination).intValue() == expected, "Result");
                        require(dst == src || emulator.readRegister(source).intValue() == value, "Source clobbered");
                        cases++;
                    }
                }
                require(("INDEX_A A" + dst + "," + source)
                        .equals(getInstructionAt(toAddr(2L * (word + 3))).toString()), "Index operands");
                operands++;
                word += 4;
            }
            for (int delta = 0; delta < 2; delta++) {
                var instruction = getInstructionAt(toAddr(2L * word));
                word++;
                require("ADD_ADDR".equals(instruction.getMnemonicString()), "Address delta");
                require(("A" + dst).equals(instruction.getDefaultOperandRepresentation(0)), "Address register");
                require(instruction.getScalar(1).getSignedValue() == (delta == 0 ? 1 : -1), "Signed delta");
                operands++;
            }
        }
        for (int dst = 0; dst < 4; dst++) {
            for (int src = 0; src < 4; src++) {
                String expected = dst == src ? "CLR_WIDE W" + dst : "XOR_WIDE W" + dst + ",W" + src;
                require(expected.equals(getInstructionAt(toAddr(2L * word)).toString()), "Wide XOR selectors");
                word++;
                operands++;
            }
        }
        require("RAW16".equals(getInstructionAt(toAddr(2L * word)).getMnemonicString()), "Unknown wide arithmetic");
        operands++;
        println("XDSP arithmetic verified " + cases + " result cases, " + operands + " operand checks");
    }

    private void verifyClamp(EmulatorHelper emulator, int start, Random rng) throws Exception {
        int word = start;
        int cases = 0;
        int operands = 0;
        int[] values = {0, 1, 0x7ffff, 0x80000, 0xfffff, rng.nextInt(1 << 20)};
        for (int dst = 0; dst < 8; dst++) {
            for (int src = 0; src < 8; src++) {
                String destination = "R" + dst;
                String source = "R" + src;
                for (int operation = 0; operation < 2; operation++) {
                    String mnemonic = operation == 0 ? "MIN_R" : "MAX_R";
                    require((mnemonic + " " + destination + "," + source)
                            .equals(getInstructionAt(toAddr(2L * word)).toString()), "Clamp operands");
                    operands++;
                    for (int initial : values) {
                        for (int value : values) {
                            emulator.writeRegister(destination, dst == src ? value : initial);
                            emulator.writeRegister(source, value);
                            emulator.writeRegister(emulator.getPCRegister(), 2L * word);
                            require(emulator.step(monitor), "Clamp step: " + emulator.getLastError());
                            require(emulator.getExecutionAddress().equals(toAddr(2L * (word + 1))), "Clamp length");
                            int left = dst == src ? value : initial;
                            int signedLeft = left << 12 >> 12;
                            int signedRight = value << 12 >> 12;
                            int expected = (operation == 0 ? Math.min(signedLeft, signedRight)
                                    : Math.max(signedLeft, signedRight)) & 0xfffff;
                            require(emulator.readRegister(destination).intValue() == expected, "Signed20 clamp result");
                            require(dst == src || emulator.readRegister(source).intValue() == value, "Source clobbered");
                            cases++;
                        }
                    }
                    word++;
                }
            }
            require(("DEC_R R" + dst).equals(getInstructionAt(toAddr(2L * word)).toString()), "Decrement selector");
            word++;
            operands++;
        }
        require("MOVcc R0,R6,0x5".equals(getInstructionAt(toAddr(2L * word)).toString()), "Conditional move selector");
        operands++;
        println("XDSP clamp verified " + cases + " result cases, " + operands + " operand checks");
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
