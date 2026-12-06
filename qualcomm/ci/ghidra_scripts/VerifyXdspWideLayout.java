import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Instruction;
import java.io.IOException;

/** Verify field selection and preservation of the known one-word layout. */
public class VerifyXdspWideLayout extends GhidraScript {
    private int word;
    private int checks;

    @Override
    public void run() throws Exception {
        word = Integer.parseUnsignedInt(getScriptArgs()[0], 16);
        for (int dst = 0; dst < 4; dst++) {
            for (int src = 0; src < 8; src++) {
                for (int other = 0; other < 8; other++) {
                    check("MUL_WIDE W" + dst + ",R" + src + ",R" + other);
                }
                check("GET_WIDE_LANE R" + src + ",W" + dst + ",0x0");
                check("GET_WIDE_LANE R" + src + ",W" + dst + ",0x1");
                check("SET_WIDE_LANE W" + dst + ",0x0,R" + src);
                check("SET_WIDE_LANE W" + dst + ",0x1,R" + src);
            }
            for (int src = 0; src < 4; src++) {
                check("CMP_WIDE W" + dst + ",W" + src);
                check("MIN_WIDE W" + dst + ",W" + src);
                check("MAX_WIDE W" + dst + ",W" + src);
                check("SHIFT_WIDE W" + dst + ",W" + src + ",0x0");
                check("SHIFT_WIDE W" + dst + ",W" + src + ",0x1");
            }
        }
        for (int dst = 0; dst < 8; dst++) {
            check("NEG_R R" + dst);
            for (int src = 0; src < 8; src++) {
                check("SHIFT_R R" + dst + ",R" + src + ",0x0");
                check("SHIFT_R R" + dst + ",R" + src + ",0x1");
            }
            check("SET_SHIFT_R 0x0,R" + dst);
            check("SET_SHIFT_R 0x1,R" + dst);
        }
        for (int bank = 0; bank < 2; bank++) {
            for (int count = 0; count < 64; count++) {
                Instruction instruction = next();
                int expected = count < 32 ? count : count - 64;
                require("SET_SHIFT_I".equals(instruction.getMnemonicString())
                        && instruction.getScalar(0).getUnsignedValue() == bank
                        && instruction.getScalar(1).getSignedValue() == expected, "Signed shift field " + instruction);
            }
        }
        for (int i = 0; i < 6; i++) {
            checkMnemonic("RAW16");
        }
        checkMnemonic("CMPX");
        checkMnemonic("RAW16");
        checkMnemonic("RAW16");
        checkMnemonic("NOP");
        println("XDSP wide layout verified " + checks + " operand and reserved-encoding checks");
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

    private void checkMnemonic(String expected) throws IOException {
        Instruction instruction = next();
        require(expected.equals(instruction.getMnemonicString()), "Expected " + expected + ", got " + instruction);
    }

    private static void require(boolean valid, String message) throws IOException {
        if (!valid) {
            throw new IOException(message);
        }
    }
}
