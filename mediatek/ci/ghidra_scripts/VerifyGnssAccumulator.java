import java.math.BigInteger;

import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;

/** Check the inferred Oak-width arithmetic against mathematical behavior,
 * including the actual navigation-decoder signed-symbol extraction sequence. */
public class VerifyGnssAccumulator extends GhidraScript {
    private static final long MIN = -(1L << 35);
    private static final long MAX = (1L << 35) - 1;
    private static final long MASK = (1L << 36) - 1;
    private static final long CONTAINER_MASK = (1L << 40) - 1;
    private static final long[] VALUES = {MIN, MIN + 1, -(1L << 32), Integer.MIN_VALUE,
        -12345, -1, 0, 1, 12345, Integer.MAX_VALUE, 1L << 32, MAX - 1, MAX};
    private static final String CODE_SPACE = "CODE";
    private static final String DATA_SPACE = "DATA";
    private static final String PC = "pc";
    private static final String SHIFT_VALUE = "sv";
    private static final String ACC = "a0";
    private static final String CARRY = "C";
    private static final String OVERFLOW = "V";

    @Override protected void run() throws Exception {
        int base = Integer.parseInt(getScriptArgs()[0]);
        for (int offset = 0; offset <= 16; offset += 2) {
            require(disassemble(currentProgram.getAddressFactory().getAddressSpace(CODE_SPACE)
                .getAddress(2L * (base + offset))), "instruction probe disassembly");
        }
        verifyShifts(base);
        verifyArithmetic(base);
        verifyRotateAndExponent(base);
        verifyProductAccumulation(base + 14);
        verifySoftSymbols(base + 16);
        verifyExtension(base + 31);
        println("MTK_GNSS_ACCUMULATOR_OK");
    }

    private EmulatorHelper emulator(int entry) {
        var emu = new EmulatorHelper(currentProgram);
        set(emu, "SATA", 1);
        set(emu, "SAT", 1);
        set(emu, "CPC", 1);
        set(emu, "sp", 0x3f00);
        put(emu, 0x3f00, 0x8000);
        put(emu, 0x3f01, 0);
        set(emu, PC, entry);
        return emu;
    }

    private void verifyShifts(int entry) throws Exception {
        for (long value : VALUES) {
            for (int shift : new int[]{-32768, -40, -36, -35, -32, -1, 0, 1, 4, 28, 31, 32, 35, 36, 40, 32767}) {
                for (boolean logical : new boolean[]{false, true}) {
                    var emu = emulator(entry);
                    try {
                        setAcc(emu, ACC, value);
                        set(emu, "S", logical ? 1 : 0);
                        set(emu, SHIFT_VALUE, shift & 0xffff);
                        execute(emu);
                        long bits = value & MASK;
                        BigInteger input = BigInteger.valueOf(logical ? bits : value);
                        BigInteger result = input.shiftLeft(shift);
                        requireAcc(emu, result.longValue(), "shift result");
                        boolean carry = shift > 0 && shift <= 36
                            ? ((bits >>> (36 - shift)) & 1) != 0
                            : shift < 0 && (-shift <= 36
                                ? ((bits >>> (-shift - 1)) & 1) != 0 : !logical && value < 0);
                        requireFlag(emu, CARRY, carry);
                        if (!logical) {
                            requireFlag(emu, OVERFLOW, result.compareTo(BigInteger.valueOf(MIN)) < 0
                                || result.compareTo(BigInteger.valueOf(MAX)) > 0);
                        }
                        verifyResultFlags(emu, signed(result.longValue()));
                    } finally {
                        emu.dispose();
                    }
                }
            }
        }
    }

    private void verifyArithmetic(int base) throws Exception {
        for (long a : VALUES) {
            for (long b : VALUES) {
                for (boolean subtract : new boolean[]{false, true}) {
                    var emu = emulator(base + (subtract ? 4 : 2));
                    try {
                        setAcc(emu, ACC, a);
                        setAcc(emu, "a1", b);
                        execute(emu);
                        long result = subtract ? a - b : a + b;
                        requireAcc(emu, result, "add/sub result");
                        requireFlag(emu, OVERFLOW, result < MIN || result > MAX);
                        requireFlag(emu, CARRY, subtract ? (a & MASK) < (b & MASK)
                            : (a & MASK) + (b & MASK) > MASK);
                        verifyResultFlags(emu, signed(result));
                    } finally {
                        emu.dispose();
                    }
                }
            }
            var emu = emulator(base + 6);
            try {
                setAcc(emu, ACC, a);
                execute(emu);
                requireAcc(emu, -a, "negate result");
                requireFlag(emu, OVERFLOW, a == MIN);
                requireFlag(emu, CARRY, a != 0);
            } finally {
                emu.dispose();
            }
        }
    }

    private void verifyRotateAndExponent(int base) throws Exception {
        for (long value : VALUES) {
            for (boolean left : new boolean[]{false, true}) {
                for (int carry : new int[]{0, 1}) {
                    var emu = emulator(base + (left ? 8 : 10));
                    try {
                        setAcc(emu, ACC, value);
                        set(emu, CARRY, carry);
                        execute(emu);
                        long bits = value & MASK;
                        requireAcc(emu, left ? (bits << 1) | carry
                            : (bits >>> 1) | ((long) carry << 35), "rotate through carry");
                        requireFlag(emu, CARRY, left ? value < 0 : (bits & 1) != 0);
                    } finally {
                        emu.dispose();
                    }
                }
            }
            var emu = emulator(base + 12);
            try {
                setAcc(emu, ACC, value);
                execute(emu);
                int exponent = Long.numberOfLeadingZeros(value < 0 ? ~value : value) - 33;
                require(emu.readRegister(SHIFT_VALUE).shortValue() == exponent, "normalization exponent");
                requireAcc(emu, value, "exp preserves operand");
            } finally {
                emu.dispose();
            }
        }
    }

    private void verifyProductAccumulation(int entry) throws Exception {
        for (long value : VALUES) {
            for (long product : new long[]{-0x80000000L, -1, 0, 1, 0x7fffffffL, 0xffffffffL}) {
                var emu = emulator(entry);
                try {
                    setAcc(emu, ACC, value);
                    set(emu, "p0", product & 0xffffffffL);
                    set(emu, "P0E", product < 0 ? 1 : 0);
                    set(emu, "PS0", 0);
                    execute(emu);
                    requireAcc(emu, value + product, "multiply-accumulate result");
                    requireFlag(emu, OVERFLOW, value + product < MIN || value + product > MAX);
                } finally {
                    emu.dispose();
                }
            }
        }
    }

    private void verifySoftSymbols(int entry) throws Exception {
        for (int pos : new int[]{0, 2}) {
            for (int first = 0; first < 16; first++) {
                for (int second = 0; second < 16; second++) {
                    var emu = emulator(entry);
                    try {
                        setAcc(emu, ACC, pos);
                        set(emu, "r1", 0x3427);
                        int pair = (first << 4) | second;
                        put(emu, 0x3427, pos == 0 ? (pair << 8) | 0x69 : 0x6900 | pair);
                        execute(emu);
                        require((short) get(emu, 0x3776) == signedNibble(first), "first soft symbol");
                        require((short) get(emu, 0x3777) == -signedNibble(second), "second soft symbol");
                    } finally {
                        emu.dispose();
                    }
                }
            }
        }
    }

    private void verifyExtension(int base) throws Exception {
        // The firmware explicitly clears ST0/ST1 extension bits. Verify that
        // changing them also reconstructs the padding of the five-byte container.
        for (long value : VALUES) {
            for (int extension : new int[]{0, 15}) {
                int entry = base + (extension == 0 ? 0 : 3);
                disassemble(currentProgram.getAddressFactory().getAddressSpace(CODE_SPACE).getAddress(2L * entry));
                var emu = emulator(entry);
                try {
                    setAcc(emu, ACC, value);
                    execute(emu);
                    requireAcc(emu, (value & 0xffffffffL) | ((long) extension << 32), "status extension update");
                } finally {
                    emu.dispose();
                }
            }
        }
        // Every possible extension nibble survives status stack transfer.
        for (int extension = 0; extension < 16; extension++) {
            verifyStackExtension(base + 6, extension, true);
            verifyStackExtension(base + 11, extension, false);
            int entry = base + 8;
            disassemble(currentProgram.getAddressFactory().getAddressSpace(CODE_SPACE).getAddress(2L * entry));
            var emu = emulator(entry);
            try {
                setAcc(emu, ACC, ((long) extension << 32) | 0x81234567L);
                execute(emu);
                require((emu.readRegister("r0").intValue() >>> 12) == extension, "status extension export");
            } finally {
                emu.dispose();
            }
        }
    }

    private void verifyStackExtension(int entry, int extension, boolean status) throws Exception {
        disassemble(currentProgram.getAddressFactory().getAddressSpace(CODE_SPACE).getAddress(2L * entry));
        var emu = emulator(entry);
        try {
            setAcc(emu, ACC, 0x81234567L);
            set(emu, "sp", 0x3eff);
            put(emu, 0x3eff, status
                ? (extension << 12) | 1 : 0xabc0 | extension);
            execute(emu);
            requireAcc(emu, ((long) extension << 32) | 0x81234567L, "stack extension import");
        } finally {
            emu.dispose();
        }
    }

    private static int signedNibble(int value) {
        return value < 8 ? value : value - 16;
    }

    private static long signed(long value) {
        return (value << 28) >> 28;
    }

    private static void set(EmulatorHelper emu, String name, long value) {
        emu.writeRegister(name, BigInteger.valueOf(value));
    }

    private static void setAcc(EmulatorHelper emu, String name, long value) {
        set(emu, name, signed(value) & CONTAINER_MASK);
    }

    private static void requireAcc(EmulatorHelper emu, long result, String message) {
        long expected = signed(result) & CONTAINER_MASK;
        long actual = emu.readRegister(ACC).longValue();
        require(expected == actual, message + ": expected " + expected + ", got " + actual);
    }

    private static void requireFlag(EmulatorHelper emu, String name, boolean value) {
        require(emu.readRegister(name).intValue() == (value ? 1 : 0), "flag " + name);
    }

    private static void verifyResultFlags(EmulatorHelper emu, long value) {
        requireFlag(emu, "Z", value == 0);
        requireFlag(emu, "M", value < 0);
        requireFlag(emu, "E", value != (int) value);
        requireFlag(emu, "N", value == 0 || (value == (int) value
            && ((value >>> 31) & 1) != ((value >>> 30) & 1)));
    }

    private void execute(EmulatorHelper emu) throws Exception {
        for (int step = 0; step < 32 && emu.readRegister(PC).intValue() != 0x8000; step++) {
            require(emu.step(monitor), "emulator: " + emu.getLastError());
        }
        require(emu.readRegister(PC).intValue() == 0x8000, "probe returned");
    }

    private void put(EmulatorHelper emu, int address, int value) {
        var data = currentProgram.getAddressFactory().getAddressSpace(DATA_SPACE);
        emu.writeMemory(data.getAddress(2L * address), new byte[]{(byte) value, (byte) (value >>> 8)});
    }

    private int get(EmulatorHelper emu, int address) {
        var data = currentProgram.getAddressFactory().getAddressSpace(DATA_SPACE);
        byte[] bytes = emu.readMemory(data.getAddress(2L * address), 2);
        return Byte.toUnsignedInt(bytes[0]) | (Byte.toUnsignedInt(bytes[1]) << 8);
    }

    private static void require(boolean condition, String message) {
        if (!condition) {
            throw new IllegalStateException(message);
        }
    }
}
