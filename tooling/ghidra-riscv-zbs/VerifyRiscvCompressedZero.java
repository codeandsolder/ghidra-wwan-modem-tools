// Verify compressed integer writes to x0 are discarded without invalid P-code.
//@category RISC-V
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;

public class VerifyRiscvCompressedZero extends GhidraScript {
    @Override
    public void run() throws Exception {
        int width = currentProgram.getLanguage().getLanguageDescription().getSize();
        var mask = BigInteger.ONE.shiftLeft(width).subtract(BigInteger.ONE);
        var start = currentProgram.getMemory().getBlocks()[0].getStart();
        long initial = 0x12345678L;
        long source = 0x12L;
        int[] encodings = {0x0005, 0x4005, 0x6005, 0x0006, 0x802e, 0x902e, 0x107d, 0x507d, 0x707d};
        long[] results = {initial + 1, 1, 4096, initial << 1, source, initial + source, initial - 1, -1, -4096};
        int count = 0;
        for (int i = 0; i < encodings.length; i++) {
            for (int dest : new int[] {0, 10}) {
                int word = encodings[i] | (dest << 7);
                var address = start.add(4L * count);
                count++;
                currentProgram.getMemory().setBytes(address,
                    ByteBuffer.allocate(2).order(ByteOrder.LITTLE_ENDIAN).putShort((short) word).array());
                disassemble(address);
                var instruction = currentProgram.getListing().getInstructionAt(address);
                if (instruction == null) {
                    throw new AssertionError("Undecoded word " + Integer.toHexString(word));
                }
                for (var op : instruction.getPcode()) {
                    if (op.getOutput() != null && op.getOutput().isConstant()) {
                        throw new AssertionError("Constant output: " + instruction + " " + op);
                    }
                }
                var emulator = new EmulatorHelper(currentProgram);
                try {
                    emulator.writeRegister(emulator.getPCRegister(), address.getOffset());
                    emulator.writeRegister("a0", initial);
                    emulator.writeRegister("a1", source);
                    if (!emulator.step(monitor)) {
                        throw new AssertionError(emulator.getLastError());
                    }
                    var expected = BigInteger.valueOf(dest == 0 ? initial : results[i]).and(mask);
                    if (!expected.equals(emulator.readRegister("a0").and(mask))
                        || !BigInteger.ZERO.equals(emulator.readRegister("zero"))
                        || !BigInteger.valueOf(source).equals(emulator.readRegister("a1"))) {
                        throw new AssertionError("Incorrect emulation: " + instruction + " word=" + Integer.toHexString(word));
                    }
                } finally {
                    emulator.dispose();
                }
            }
        }
        println("RVC_ZERO_PASS RV" + width + " instruction_cases=" + count);
    }
}
