// Exercise system instructions with a fake CP0 behind the architectural userops.
//@category MIPS
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.pcoderaw.PcodeOpRaw;

public class VerifyMicroMipsSystemOperands extends GhidraScript {
    private static final long INITIAL = 0x9234567887654321L;
    private static final long WRITE = 0xaabbccddfedcba98L;
    private int cases;
    private int width;
    private Address address;
    private final long[][] cp0 = new long[32][8];
    private int syncType;
    private int condition;
    private boolean conditionValue;
    private int reservationClears;
    private int restoredMode;

    private void check(boolean ok, String message) {
        if (!ok) {
            throw new AssertionError(message);
        }
    }

    private BreakCallBack callback(String name) {
        return new BreakCallBack() {
            @Override
            public boolean pcodeCallback(PcodeOpRaw op) {
                var state = emulate.getMemoryState();
                if ("synch".equals(name)) {
                    syncType = (int) state.getValue(op.getInput(1));
                } else if ("setISAMode".equals(name)) {
                    restoredMode = (int) state.getValue(op.getInput(1));
                } else if ("getCopCondition".equals(name)) {
                    check(state.getValue(op.getInput(1)) == 2, "wrong coprocessor");
                    condition = (int) state.getValue(op.getInput(2));
                    state.setValue(op.getOutput(), conditionValue ? 1 : 0);
                } else if ("clearMicroMipsLoadLinkedReservation".equals(name)) {
                    reservationClears++;
                } else {
                    check(state.getValue(op.getInput(1)) == 0, "wrong coprocessor");
                    int reg = (int) state.getValue(op.getInput(2));
                    int sel = (int) state.getValue(op.getInput(name.startsWith("get") ? 3 : 4));
                    check(reg >= 0 && reg < 32 && sel >= 0 && sel < 8, "wrong CP0 operand");
                    if ("getCopReg".equals(name)) {
                        state.setValue(op.getOutput(), cp0[reg][sel]);
                    } else if ("getCopRegH".equals(name)) {
                        state.setValue(op.getOutput(), cp0[reg][sel] >>> 32);
                    } else {
                        long value = state.getValue(op.getInput(3));
                        if ("setCopRegH".equals(name)) {
                            cp0[reg][sel] = (cp0[reg][sel] & 0xffffffffL) | (value << 32);
                        } else if (op.getInput(3).getSize() == 4) {
                            cp0[reg][sel] = (cp0[reg][sel] & 0xffffffff00000000L) | (value & 0xffffffffL);
                        } else {
                            cp0[reg][sel] = value;
                        }
                    }
                }
                return true;
            }
        };
    }

    private EmulatorHelper instruction(int first, int second, String mnemonic) throws Exception {
        address = currentProgram.getMemory().getBlocks()[0].getStart().add(16L * cases);
        cases++;
        var order = currentProgram.getLanguage().isBigEndian() ? ByteOrder.BIG_ENDIAN : ByteOrder.LITTLE_ENDIAN;
        currentProgram.getMemory().setBytes(address, ByteBuffer.allocate(16).order(order)
            .putShort((short) first).putShort((short) second).array());
        var mode = currentProgram.getLanguage().getRegister("ISA_MODE");
        currentProgram.getProgramContext().setValue(mode, address, address.add(15), BigInteger.ONE);
        var command = new DisassembleCommand(address, new AddressSet(address, address.add(15)), false);
        check(command.applyTo(currentProgram, monitor), "disassembly failed");
        var ins = getInstructionAt(address);
        check(ins != null && ins.getMnemonicString().equals(mnemonic),
            "expected " + mnemonic + " at " + address + ": " + ins);
        for (var op : ins.getPcode()) {
            check(op.getOpcode() != PcodeOp.UNIMPLEMENTED, "unimplemented " + ins);
            if (op.getOutput() != null) {
                check(!op.getOutput().isConstant(), "constant output " + ins);
            }
        }
        var emulator = new EmulatorHelper(currentProgram);
        emulator.setContextRegister(mode, BigInteger.ONE);
        emulator.writeRegister(emulator.getPCRegister(), address.getOffset());
        emulator.writeRegister("v0", width == 32 ? WRITE & 0xffffffffL : WRITE);
        emulator.writeRegister("a3", 0xdeadbeefL);
        emulator.writeRegister("zero", 0);
        for (String name : new String[] {"getCopReg", "getCopRegH", "setCopReg", "setCopRegH",
                "synch", "getCopCondition", "clearMicroMipsLoadLinkedReservation", "setISAMode"}) {
            emulator.registerCallOtherCallback(name, callback(name));
        }
        return emulator;
    }

    private void step(EmulatorHelper emulator) throws Exception {
        check(emulator.step(monitor), "emulation failed: " + emulator.getLastError());
    }

    private long masked(long value) {
        return width == 32 ? value & 0xffffffffL : value;
    }

    private long register(EmulatorHelper emulator, String reg) {
        return masked(emulator.readRegister(reg).longValue());
    }

    private void transfer(int reg, int sel, int gpr, boolean write, boolean high, boolean wide)
            throws Exception {
        cp0[reg][sel] = INITIAL;
        int first = (wide ? 0x16 << 10 : 0) | gpr << 5 | reg;
        int second = sel << 11 | (write ? 11 : 3) << 6 | (high ? 0x34 : 0x3c);
        String mnemonic = wide ? (write ? "dmtc0" : "dmfc0")
            : high ? (write ? "mthc0" : "mfhc0") : (write ? "mtc0" : "mfc0");
        var emulator = instruction(first, second, mnemonic);
        try {
            step(emulator);
            long source = gpr == 0 ? 0 : WRITE;
            if (write) {
                long expected = wide ? source : high ? (INITIAL & 0xffffffffL) | (source << 32)
                    : (INITIAL & 0xffffffff00000000L) | (source & 0xffffffffL);
                check(cp0[reg][sel] == expected, "wrong CP0 write " + mnemonic);
            } else {
                long value = wide ? INITIAL : high ? (long)(int)(INITIAL >>> 32) : (long)(int)INITIAL;
                check(register(emulator, gpr == 0 ? "zero" : "v0") == (gpr == 0 ? 0 : masked(value)),
                    "wrong CP0 read " + mnemonic);
            }
            check(register(emulator, "a3") == 0xdeadbeefL, "unrelated GPR changed");
        } finally {
            emulator.dispose();
        }
    }

    private void interrupt(boolean enable, int gpr, int status) throws Exception {
        cp0[12][0] = Integer.toUnsignedLong(status);
        var emulator = instruction(gpr, (enable ? 0x15d : 0x11d) << 6 | 0x3c,
            enable ? "ei" : "di");
        try {
            step(emulator);
            int expected = enable ? status | 1 : status & ~1;
            check((int)cp0[12][0] == expected, "wrong Status IE transition");
            check(register(emulator, gpr == 0 ? "zero" : "v0")
                == (gpr == 0 ? 0 : masked(status)), "wrong previous Status value");
        } finally {
            emulator.dispose();
        }
    }

    private void sync(int type) throws Exception {
        syncType = -1;
        var emulator = instruction(type, 0x1ad << 6 | 0x3c, "sync");
        try {
            step(emulator);
            check(syncType == type, "wrong sync type");
        } finally {
            emulator.dispose();
        }
    }

    private void exceptionReturn(boolean noClear, boolean error) throws Exception {
        cp0[12][0] = error ? 0x7 : 0x3;
        cp0[14][0] = 0xc01L;
        cp0[30][0] = 0xd00L;
        restoredMode = -1;
        reservationClears = 0;
        var emulator = instruction(noClear ? 1 : 0, 0x3cd << 6 | 0x3c,
            noClear ? "eretnc" : "eret");
        try {
            step(emulator);
            check((cp0[12][0] & 7) == (error ? 3 : 1), "wrong exception Status");
            check(emulator.getExecutionAddress().getOffset() == (error ? 0xd00 : 0xc00),
                "wrong exception return target");
            check(reservationClears == (noClear ? 0 : 1), "wrong LL reservation handling");
            check(restoredMode == (error ? 0 : 1), "wrong restored ISA mode");
        } finally {
            emulator.dispose();
        }
    }

    private void debugReturn() throws Exception {
        cp0[23][0] = 0xc0000040L;
        cp0[24][0] = 0xe01L;
        restoredMode = -1;
        var emulator = instruction(0, 0x38d << 6 | 0x3c, "deret");
        try {
            step(emulator);
            check(cp0[23][0] == 0x80000040L, "wrong debug mode restoration");
            check(emulator.getExecutionAddress().getOffset() == 0xe00, "wrong DEPC target");
            check(restoredMode == 1, "wrong DEPC ISA mode");
        } finally {
            emulator.dispose();
        }
    }

    private void branchCondition(int cc, boolean taken, boolean onTrue) throws Exception {
        condition = -1;
        conditionValue = onTrue == taken;
        var emulator = instruction((0x10 << 10) | ((onTrue ? 0x15 : 0x14) << 5) | cc << 2,
            4, onTrue ? "bc2t" : "bc2f");
        try {
            step(emulator);
            check(condition == cc, "wrong coprocessor condition selector");
            check(emulator.getExecutionAddress().equals(address.add(taken ? 12 : 8)),
                "wrong coprocessor branch");
        } finally {
            emulator.dispose();
        }
    }

    @Override public void run() throws Exception {
        width = currentProgram.getLanguage().getLanguageDescription().getSize();
        for (int reg : new int[] {0, 12, 31}) {
            for (int sel : new int[] {0, 1, 7}) {
                for (int gpr : new int[] {0, 2}) {
                    transfer(reg, sel, gpr, false, false, false);
                    transfer(reg, sel, gpr, true, false, false);
                    transfer(reg, sel, gpr, false, true, false);
                    transfer(reg, sel, gpr, true, true, false);
                    if (width == 64) {
                        transfer(reg, sel, gpr, false, false, true);
                        transfer(reg, sel, gpr, true, false, true);
                    }
                }
            }
        }
        for (int status : new int[] {0x80000000, 0x80000001}) {
            for (int gpr : new int[] {0, 2}) {
                interrupt(false, gpr, status);
                interrupt(true, gpr, status);
            }
        }
        for (int type : new int[] {0, 4, 16, 31}) {
            sync(type);
        }
        for (boolean noClear : new boolean[] {false, true}) {
            for (boolean error : new boolean[] {false, true}) {
                exceptionReturn(noClear, error);
            }
        }
        debugReturn();
        for (int cc : new int[] {0, 1, 7}) {
            for (boolean taken : new boolean[] {false, true}) {
                branchCondition(cc, taken, true);
                branchCondition(cc, taken, false);
            }
        }
        println("MICROMIPS_SYSTEM_PASS " + currentProgram.getLanguageID() + " cases=" + cases);
    }
}
