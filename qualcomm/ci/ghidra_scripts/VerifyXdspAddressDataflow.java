import java.util.Arrays;

import ghidra.app.script.GhidraScript;
import ghidra.app.util.PseudoDisassemblerContext;
import ghidra.app.util.PseudoInstruction;
import ghidra.pcode.emu.PcodeEmulator;
import ghidra.pcode.exec.AnnotatedPcodeUseropLibrary;
import ghidra.pcode.exec.PcodeExecutorState;
import ghidra.pcode.emu.PcodeThread;
import ghidra.program.model.mem.ByteMemBufferImpl;
import ghidra.program.model.pcode.PcodeOp;

/** Check logical word addresses and dataflow without guessing physical banks. */
public class VerifyXdspAddressDataflow extends GhidraScript {
    private static final String ADJUST = "adjust";
    private static final int UNKNOWN_RESULT = 0x12345;
    private static final int LOAD_VALUE = 0xabcde;
    private static final int STORE_VALUE = 0x86420;

    public static final class Bus extends AnnotatedPcodeUseropLibrary<byte[]> {
        String operation;
        int domain;
        int address;
        int value;
        int reads;
        int writes;
        int transferAddress;
        int transferValue;

        @PcodeUserop
        public int xdsp_read_word(int space, int pointer) {
            operation = "read";
            domain = space;
            address = pointer;
            transferAddress = pointer;
            reads++;
            return LOAD_VALUE;
        }

        @PcodeUserop
        public void xdsp_write_word(int space, int pointer, int data) {
            operation = "write";
            domain = space;
            address = pointer;
            value = data;
            transferAddress = pointer;
            transferValue = data;
            writes++;
        }

        @PcodeUserop
        public int xdsp_imm8_unknown(int immediate) {
            operation = "imm8";
            value = immediate;
            return UNKNOWN_RESULT;
        }

        @PcodeUserop
        public int xdsp_step_unknown(int immediate) {
            operation = "step";
            value = immediate;
            return UNKNOWN_RESULT;
        }

        @PcodeUserop
        public int xdsp_address_unknown(int original, int delta) {
            operation = ADJUST;
            address = original;
            value = delta;
            return UNKNOWN_RESULT;
        }

        @PcodeUserop
        public int xdsp_address_set_unknown(int data) {
            operation = "set";
            value = data;
            return UNKNOWN_RESULT;
        }

        @PcodeUserop
        public int xdsp_address_read_unknown(int pointer) {
            operation = "get";
            address = pointer;
            return UNKNOWN_RESULT;
        }
    }

    private PcodeEmulator machine;
    private PcodeThread<byte[]> thread;
    private PcodeExecutorState<byte[]> state;
    private final Bus bus = new Bus();

    @Override public void run() throws Exception {
        machine = new PcodeEmulator(currentProgram.getLanguage());
        thread = machine.newThread();
        state = thread.getState();
        for (int register = 0; register < 8; register++) {
            verifyImmediate(register);
            verifyDirect(register);
            for (int other = 0; other < 8; other++) {
                verifyAddressTransfer(register, other);
                verifyIndex(register, other);
                verifyIndirect(register, other);
            }
            verifyAdjustment(register);
        }
        println("XDSP_ADDRESS_DATAFLOW_PASS");
    }

    private void write(String register, int value) {
        state.setVar(currentProgram.getRegister(register), machine.getArithmetic().fromConst(value, 4));
    }

    private int read(String register) {
        return state.inspectRegisterValue(currentProgram.getRegister(register)).getUnsignedValue().intValue();
    }

    private PcodeOp[] decode(int opcode, int extension, int width) throws Exception {
        var address = toAddr(0x40);
        var context = new PseudoDisassemblerContext(currentProgram.getProgramContext());
        context.flowStart(address);
        var language = currentProgram.getLanguage();
        byte[] bytes = {(byte) opcode, (byte) (opcode >> 8), (byte) extension, (byte) (extension >> 8)};
        var buffer = new ByteMemBufferImpl(address, bytes, language.isBigEndian());
        var prototype = language.parse(buffer, context, false);
        var insn = new PseudoInstruction(currentProgram, address, prototype, buffer, context);
        require(insn.getLength() == width, "Instruction length");
        return insn.getPcode();
    }

    private void execute(int opcode, int extension, int width) throws Exception {
        monitor.checkCancelled();
        bus.operation = null;
        thread.getExecutor().execute(Arrays.asList(decode(opcode, extension, width)), bus);
    }

    private void verifyImmediate(int register) throws Exception {
        String scalar = "R" + register;
        String address = "A" + register;
        String increment = "I" + register;
        for (int imm = 0; imm < 256; imm++) {
            execute(0x7800 | imm << 3 | register, 0, 2);
            if (imm < 128) {
                require(read(scalar) == imm && bus.operation == null, "Low immediate");
            } else {
                require(read(scalar) == UNKNOWN_RESULT && "imm8".equals(bus.operation) && bus.value == imm,
                        "Unresolved immediate sign extension");
            }
        }
        for (int value : new int[]{0, 1, 0x1234, 0xffff}) {
            execute(0xa200 | register, value, 4);
            require(read(address) == value && bus.operation == null, "Address literal");
            execute(0xa208 | register, value, 4);
            if (value <= 1) {
                require(read(increment) == value && bus.operation == null, "Known increment");
            } else {
                require(read(increment) == UNKNOWN_RESULT && "step".equals(bus.operation) && bus.value == value,
                        "Unknown increment encoding");
            }
        }
    }

    private void verifyDirect(int register) throws Exception {
        String scalar = "R" + register;
        for (int domain = 0; domain < 2; domain++) {
            int bank = domain * 0x78;
            for (int address : new int[]{0, 0x1234, 0xfffe, 0xffff}) {
                execute(0xa000 | bank | register, address, 4);
                require("read".equals(bus.operation) && bus.domain == domain && bus.address == address
                        && read(scalar) == LOAD_VALUE, "Direct logical read");
                write(scalar, STORE_VALUE);
                execute(0xa100 | bank | register, address, 4);
                require("write".equals(bus.operation) && bus.domain == domain && bus.address == address
                        && bus.value == STORE_VALUE && read(scalar) == STORE_VALUE, "Direct logical write");
            }
        }
    }

    private void verifyAddressTransfer(int address, int register) throws Exception {
        String scalar = "R" + register;
        String pointer = "A" + address;
        for (int value : new int[]{0, 1, 0x1234, 0xffff, 0x10000, 0xfffff}) {
            write(scalar, value);
            execute(0xc200 | register << 5 | address, 0, 2);
            if (value <= 0xffff) {
                require(read(pointer) == value && bus.operation == null, "Address assignment");
            } else {
                require(read(pointer) == UNKNOWN_RESULT && "set".equals(bus.operation) && bus.value == value,
                        "Unknown address assignment");
            }
            require(read(scalar) == value, "Address assignment changed source");
            write(pointer, value);
            execute(0xc300 | register << 5 | address, 0, 2);
            if (value <= 0xffff) {
                require(read(scalar) == value && bus.operation == null, "Read address");
            } else {
                require(read(scalar) == UNKNOWN_RESULT && "get".equals(bus.operation) && bus.address == value,
                        "Unknown address read");
            }
            require(read(pointer) == value, "Address read changed source");
        }
    }

    private void verifyIndex(int address, int register) throws Exception {
        String pointer = "A" + address;
        String scalar = "R" + register;
        for (int base : new int[]{0, 0x1234, 0xffff}) {
            for (int delta : new int[]{0, 1, 0x1234, 0xffff, 0x10000, 0xfffff}) {
                write(pointer, base);
                write(scalar, delta);
                execute(0xc807 | address << 6 | register << 3, 0, 2);
                checkAdjustment(pointer, base, delta);
                require(read(scalar) == delta, "Index register clobbered");
            }
        }
    }

    private void verifyAdjustment(int address) throws Exception {
        String pointer = "A" + address;
        for (int base : new int[]{0, 1, 0x1234, 0xfffe, 0xffff}) {
            for (int delta = -16; delta < 16; delta++) {
                write(pointer, base);
                execute(0xc000 | (delta & 31) << 4 | address, 0, 2);
                checkAdjustment(pointer, base, delta);
            }
        }
    }

    private void checkAdjustment(String pointer, int base, int delta) {
        long next = (long) base + delta;
        if (next >= 0 && next <= 0xffff) {
            require(read(pointer) == next && bus.operation == null, "Address adjustment");
        } else {
            require(read(pointer) == UNKNOWN_RESULT && ADJUST.equals(bus.operation)
                    && bus.address == base && bus.value == delta, "Unresolved address wrap/index");
        }
    }

    private void verifyIndirect(int address, int register) throws Exception {
        String pointer = "A" + address;
        String scalar = "R" + register;
        String increment = "I" + address;
        for (int step : new int[]{0, 1}) {
            write(pointer, 0x1234);
            write(increment, step);
            execute(0xc806 | address << 6 | register << 3, 0, 2);
            require("read".equals(bus.operation) && bus.domain == 0 && bus.address == 0x1234
                    && read(scalar) == LOAD_VALUE && read(pointer) == 0x1234 + step
                    && read(increment) == step, "Indirect load and post-modification");
            write(scalar, STORE_VALUE);
            execute(0xcc06 | address << 6 | register << 3, 0, 2);
            require("write".equals(bus.operation) && bus.domain == 0 && bus.address == 0x1234 + step
                    && bus.value == STORE_VALUE && read(pointer) == 0x1234 + 2 * step
                    && read(scalar) == STORE_VALUE && read(increment) == step, "Indirect store and post-modification");
        }
        // A transfer still occurs at the original address even if the
        // subsequent pointer update has unresolved wrapping or step semantics.
        for (int base : new int[]{0x1234, 0xffff}) {
            for (int step : new int[]{1, 2, 0xffff}) {
                if (base == 0x1234 && step == 1) {
                    continue;
                }
                write(pointer, base);
                write(increment, step);
                int reads = bus.reads;
                execute(0xc806 | address << 6 | register << 3, 0, 2);
                require(bus.reads == reads + 1 && bus.transferAddress == base
                        && read(scalar) == LOAD_VALUE && read(pointer) == UNKNOWN_RESULT
                        && ADJUST.equals(bus.operation) && bus.address == base && bus.value == step,
                        "Unresolved post-read update lost the preceding read");
                write(pointer, base);
                write(scalar, STORE_VALUE);
                int writes = bus.writes;
                execute(0xcc06 | address << 6 | register << 3, 0, 2);
                require(bus.writes == writes + 1 && bus.transferAddress == base
                        && bus.transferValue == STORE_VALUE && read(pointer) == UNKNOWN_RESULT
                        && ADJUST.equals(bus.operation) && bus.address == base && bus.value == step,
                        "Unresolved post-write update lost the preceding write");
            }
        }
        for (int mode = 0; mode < 6; mode++) {
            for (int operation : new int[]{0xc800, 0xcc00}) {
                var operations = decode(operation | address << 6 | register << 3 | mode, 0, 2);
                require(operations.length == 1 && operations[0].getOpcode() == PcodeOp.UNIMPLEMENTED,
                        "Unresolved indirect mode must not pretend to execute");
            }
        }
    }

    private static void require(boolean valid, String message) {
        if (!valid) {
            throw new IllegalStateException(message);
        }
    }
}
