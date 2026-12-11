import java.util.Arrays;
import java.util.ArrayList;
import java.util.List;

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
    private static final String LATCH = "IO_LATCH";
    private static final String ADJUST = "adjust";
    private static final int UNKNOWN_RESULT = 0x12345;
    private static final int LOAD_VALUE = 0xabcde;
    private static final int STORE_VALUE = 0x86420;
    private static final long PAYLOAD = 0x000fffff000fffffL;
    private static final long WIDE_LOAD = 0x000abcde00012345L;
    private static final long WIDE_STORE = 0x000f13570002468aL;
    private static final String[] PAIRS = {"W0", "W1", "W2", "W3", "R01", "R23", "R45", "R67"};

    public static final class Bus extends AnnotatedPcodeUseropLibrary<byte[]> {
        String operation;
        int domain;
        int address;
        int value;
        int reads;
        int writes;
        int transferAddress;
        int transferValue;
        long wideValue;
        int predicate;
        int testedPredicate;
        int selfCalls;
        int nextCalls;
        int nextMask;
        boolean msbFirst;
        int conditionalCalls;
        int conditionalKind;
        int conditionalMode;
        int conditionalPredicate;
        int conditionalStep;
        long latchInput;
        int ioChannel;
        int ioAddress;
        int ioCalls;
        int specialSelector;
        int ioUpdateCalls;
        int ioUpdateStep;
        int ioUpdateKind;
        int ioUpdatedAddress;
        boolean changeIoAddress;
        boolean replay;
        boolean replayRing;
        int ringIndex;
        final List<Integer> peripheralTrace = new ArrayList<>();
        final List<Integer> storeTrace = new ArrayList<>();

        @PcodeUserop
        public long xdsp_compare_scalar(long previous, int a, int b) {
            return Integer.compare(a << 12 >> 12, b << 12 >> 12);
        }

        @PcodeUserop
        public int xdsp_io_address_after(int pointer, int step, int channel, int kind) {
            require(pointer == ioAddress && channel == ioChannel, "I/O address update lost transaction operands");
            ioUpdateCalls++;
            ioUpdateStep = step;
            ioUpdateKind = kind;
            ioUpdatedAddress = pointer;
            return changeIoAddress ? UNKNOWN_RESULT : pointer;
        }

        @PcodeUserop
        public int xdsp_conditional_address(int original, int increment, int condition, int pred, int kind) {
            conditionalCalls++;
            conditionalMode = condition;
            conditionalPredicate = pred;
            conditionalKind = kind;
            conditionalStep = increment;
            address = original;
            return UNKNOWN_RESULT;
        }

        @PcodeUserop
        public int xdsp_latch_word_read(long token) {
            latchInput = token;
            operation = "latch read";
            return LOAD_VALUE;
        }

        @PcodeUserop
        public long xdsp_latch_word_write(long token, int payload) {
            latchInput = token;
            transferValue = payload;
            operation = "latch write";
            return WIDE_STORE;
        }

        @PcodeUserop
        public long xdsp_latch_wide_read(long token) {
            latchInput = token;
            operation = "wide latch read";
            return WIDE_LOAD;
        }

        @PcodeUserop
        public long xdsp_latch_wide_write(long token, long payload) {
            latchInput = token;
            wideValue = payload;
            operation = "wide latch write";
            return WIDE_STORE;
        }

        @PcodeUserop
        public long xdsp_io_read(long token, int pointer, int channel) {
            latchInput = token;
            ioAddress = pointer;
            ioChannel = channel;
            ioCalls++;
            operation = "IO read";
            return WIDE_LOAD;
        }

        @PcodeUserop
        public long xdsp_io_write(long token, int pointer, int channel) {
            latchInput = token;
            ioAddress = pointer;
            ioChannel = channel;
            ioCalls++;
            operation = "IO write";
            if (replay) {
                peripheralTrace.add(pointer);
            }
            return 0x123456789abcdef0L;
        }

        @PcodeUserop
        public int xdsp_special_read(long condition, int selector) {
            specialSelector = selector;
            operation = "special read";
            return LOAD_VALUE;
        }

        @PcodeUserop
        public long xdsp_condition_special_write(long previous, int selector, int payload) {
            return previous;
        }

        @PcodeUserop
        public void xdsp_special_write(int selector, int payload) {
            specialSelector = selector;
            transferValue = payload;
            operation = "special write";
        }

        @PcodeUserop
        public int xdsp_next_bit_index(int mask) {
            nextCalls++;
            nextMask = mask;
            return msbFirst ? 31 - Integer.numberOfLeadingZeros(mask) : Integer.numberOfTrailingZeros(mask);
        }

        @PcodeUserop
        public int xdsp_next_bit_empty() {
            nextCalls++;
            nextMask = 0;
            return 0xffffe;
        }

        @PcodeUserop
        public int xdsp_next_bit_alias(int mask) {
            nextCalls++;
            nextMask = mask;
            return 0x12345;
        }


        @PcodeUserop
        public long xdsp_read_wide(int space, int pointer) {
            domain = space;
            transferAddress = pointer;
            reads++;
            return WIDE_LOAD;
        }

        @PcodeUserop
        public void xdsp_write_wide(int space, int pointer, long data) {
            domain = space;
            transferAddress = pointer;
            wideValue = data;
            writes++;
        }

        @PcodeUserop
        public int xdsp_condition(long current, int condition) {
            testedPredicate = condition;
            if (replay) {
                require(condition == 4, "Unexpected comparison in original clear routine");
                return current == 0 ? 1 : 0;
            }
            return predicate;
        }

        @PcodeUserop
        public long xdsp_wide_self_unknown(long original, int condition) {
            selfCalls++;
            wideValue = original;
            testedPredicate = condition;
            return WIDE_STORE;
        }

        @PcodeUserop
        public int xdsp_read_word(int space, int pointer) {
            operation = "read";
            domain = space;
            address = pointer;
            transferAddress = pointer;
            reads++;
            if (replayRing) {
                require(space == 0 && pointer == 0x4750, "Original ring read");
                return ringIndex;
            }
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
            if (replayRing) {
                require(space == 0, "Original ring store domain");
                if (pointer == 0x4750) {
                    ringIndex = data;
                }
                storeTrace.add(pointer);
            } else if (replay) {
                require(space == 0 && data == 0, "Original clear stored unexpected payload");
                storeTrace.add(pointer);
            }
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
        state.setVar(currentProgram.getRegister("COND_STATE"), machine.getArithmetic().fromConst(0, 8));
        String[] args = getScriptArgs();
        if (args.length != 0) {
            require(args.length == 3, "Usage: --io-pair|--conditional-clear|--ring-index entry-word end-exclusive-word");
            verifyOriginal(args[0], Integer.parseUnsignedInt(args[1], 16), Integer.parseUnsignedInt(args[2], 16));
            return;
        }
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
        verifyWidePayload();
        verifyWideTransfers();
        println("XDSP_WIDE_DATAFLOW_PASS");
        verifyDestructiveBitScan();
        println("XDSP_BIT_SCAN_DATAFLOW_PASS");
        verifyPeripheralAndSpecial();
        println("XDSP_CONDITIONAL_IO_PASS");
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
                if (domain == 1 && address == 0xfffe) {
                    continue;
                }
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
        verifyConditionalTransfers(address, register, false);
        var operations = decode(0xcc07 | address << 6 | register << 3, 0, 2);
        require(operations.length == 1 && operations[0].getOpcode() == PcodeOp.UNIMPLEMENTED,
                "Unresolved mode-7 scalar store");
    }

    private void verifyConditionalTransfers(int address, int selector, boolean wide) throws Exception {
        String pointer = "A" + address;
        String increment = "I" + address;
        String scalar = "R" + selector;
        for (int mode = 0; mode < 6; mode++) {
            for (int predicate = 0; predicate <= 1; predicate++) {
                for (int step : new int[]{0, 1, 0x2001}) {
                    bus.predicate = predicate;
                    write(pointer, 0x1234);
                    write(increment, step);
                    if (wide) {
                        writeWide(selector, WIDE_STORE);
                    } else {
                        write(scalar, STORE_VALUE);
                    }
                    int before = bus.conditionalCalls;
                    int reads = bus.reads;
                    int writes = bus.writes;
                    int encoding = (wide ? 0xca00 : 0xc800) | address << 6 | selector << 3 | mode;
                    execute(encoding, 0, 2);
                    require(bus.reads == reads + predicate && bus.writes == writes, "Conditional load side effects");
                    if (predicate != 0) {
                        require(bus.transferAddress == 0x1234 && bus.domain == 0, "Conditional load address");
                    }
                    if (wide) {
                        checkWide(selector, predicate == 0 ? WIDE_STORE : WIDE_LOAD, "Conditional wide load");
                        writeWide(selector, WIDE_STORE);
                    } else {
                        require(read(scalar) == (predicate == 0 ? STORE_VALUE : LOAD_VALUE), "Conditional scalar load");
                        write(scalar, STORE_VALUE);
                    }
                    checkConditionalAddress(pointer, increment, mode, predicate, step, wide ? 2 : 0, before);
                    write(pointer, 0x1234);
                    before = bus.conditionalCalls;
                    reads = bus.reads;
                    writes = bus.writes;
                    execute(encoding | 0x0400, 0, 2);
                    require(bus.writes == writes + predicate && bus.reads == reads, "Conditional store side effects");
                    if (predicate != 0) {
                        require(bus.transferAddress == 0x1234 && bus.domain == 0, "Conditional store address");
                        if (wide) {
                            require(bus.wideValue == WIDE_STORE, "Conditional wide store value");
                        } else {
                            require(bus.transferValue == STORE_VALUE, "Conditional scalar store value");
                        }
                    }
                    if (wide) {
                        checkWide(selector, WIDE_STORE, "Conditional wide store changed source");
                    } else {
                        require(read(scalar) == STORE_VALUE, "Conditional scalar store changed source");
                    }
                    checkConditionalAddress(pointer, increment, mode, predicate, step, wide ? 3 : 1, before);
                }
            }
        }
    }

    private void checkConditionalAddress(String pointer, String increment, int mode, int predicate,
            int step, int kind, int before) {
        require(bus.conditionalCalls == before + 1 && bus.conditionalMode == mode
                && bus.testedPredicate == mode && bus.conditionalPredicate == predicate
                && bus.conditionalKind == kind && bus.conditionalStep == step && bus.address == 0x1234
                && read(pointer) == UNKNOWN_RESULT && read(increment) == step, "Opaque conditional pointer update");
    }

    private void writeWide(int selector, long value) {
        state.setVar(currentProgram.getRegister(PAIRS[selector]), machine.getArithmetic().fromConst(value, 8));
    }

    private long readWide(int selector) {
        return state.inspectRegisterValue(currentProgram.getRegister(PAIRS[selector])).getUnsignedValue().longValue();
    }

    private void checkWide(int selector, long expected, String message) {
        require(readWide(selector) == expected, message);
        if (selector >= 4) {
            int pair = 2 * (selector - 4);
            require(read("R" + pair) == (int) expected && read("R" + (pair + 1)) == (int) (expected >>> 32),
                    "Wide pair did not alias scalar register storage");
        }
    }

    private void verifyWidePayload() throws Exception {
        long[] patterns = {0, PAYLOAD, 0x0008000000000001L, 0x0000000100080000L, WIDE_STORE};
        for (int destination = 0; destination < 8; destination++) {
            for (int source = 0; source < 8; source++) {
                for (long left : patterns) {
                    for (long right : patterns) {
                        writeWide(destination, left);
                        writeWide(source, right);
                        execute(0x5a00 | destination << 3 | source, 0, 2);
                        checkWide(destination, right, "Wide move");
                        checkWide(source, right, "Wide move changed source");
                        if (destination < 4 && source < 4) {
                            verifyWideLogic(destination, source, left, right);
                        }
                    }
                }
            }
        }
        for (int pair = 0; pair < 4; pair++) {
            write("R" + (2 * pair), 0x13579);
            write("R" + (2 * pair + 1), 0x86420);
            checkWide(pair + 4, 0x0008642000013579L, "Scalar-to-wide alias");
        }
        for (int wide = 0; wide < 4; wide++) {
            for (long value : patterns) {
                writeWide(wide, value);
                execute(0x5f40 | wide << 2 | wide, 0, 2);
                checkWide(wide, PAYLOAD ^ value, "Wide complement");
                writeWide(wide, value);
                execute(0x67e0 | wide << 2 | wide, 0, 2);
                checkWide(wide, 0, "Wide self-XOR clears both lanes");
            }
            for (int scalar = 0; scalar < 8; scalar++) {
                for (long value : patterns) {
                    writeWide(wide, value);
                    execute(0x5c00 | scalar << 3 | wide << 1, 0, 2);
                    require(read("R" + scalar) == (int) value, "Low lane extraction");
                    execute(0x5c01 | scalar << 3 | wide << 1, 0, 2);
                    require(read("R" + scalar) == (int) (value >>> 32), "High lane extraction");
                    checkWide(wide, value, "Lane extraction changed wide source");
                    write("R" + scalar, 0x92345);
                    execute(0x5d00 | scalar << 3 | wide << 1, 0, 2);
                    checkWide(wide, (value & 0x000fffff00000000L) | 0x92345L, "Low lane update");
                    writeWide(wide, value);
                    execute(0x5d01 | scalar << 3 | wide << 1, 0, 2);
                    checkWide(wide, (value & 0xfffffL) | 0x0009234500000000L, "High lane update");
                    require(read("R" + scalar) == 0x92345, "Lane write changed scalar source");
                }
            }
        }
    }

    private void verifyWideLogic(int destination, int source, long left, long right) throws Exception {
        long actualLeft = destination == source ? right : left;
        for (int family = 0; family < 3; family++) {
            writeWide(destination, left);
            writeWide(source, right);
            execute(0x67c0 | family << 4 | destination << 2 | source, 0, 2);
            long expected = switch (family) {
                case 0 -> actualLeft & right;
                case 1 -> actualLeft | right;
                default -> actualLeft ^ right;
            };
            checkWide(destination, expected, "Wide logical result");
            if (destination != source) {
                checkWide(source, right, "Wide logic changed source");
            }
        }
    }

    private void verifyWideTransfers() throws Exception {
        for (int selector = 0; selector < 8; selector++) {
            for (int domain = 0; domain < 2; domain++) {
                int bank = domain * 0x78;
                for (int address : new int[]{0, 0x2411, 0xfffe, 0xffff}) {
                    if (domain == 1 && address == 0xfffe) {
                        continue;
                    }
                    int reads = bus.reads;
                    execute(0xa080 | bank | selector, address, 4);
                    checkWide(selector, WIDE_LOAD, "Direct wide load");
                    require(bus.reads == reads + 1 && bus.domain == domain && bus.transferAddress == address,
                            "Direct wide load lost logical domain/address");
                    writeWide(selector, WIDE_STORE);
                    int writes = bus.writes;
                    execute(0xa180 | bank | selector, address, 4);
                    require(bus.writes == writes + 1 && bus.domain == domain && bus.transferAddress == address
                            && bus.wideValue == WIDE_STORE, "Direct wide store");
                    checkWide(selector, WIDE_STORE, "Store changed wide source");
                }
            }
            for (int address = 0; address < 8; address++) {
                String pointer = "A" + address;
                String increment = "I" + address;
                for (int step : new int[]{0, 1, 2}) {
                    write(pointer, 0x2411);
                    write(increment, step);
                    int reads = bus.reads;
                    execute(0xca06 | address << 6 | selector << 3, 0, 2);
                    checkWide(selector, WIDE_LOAD, "Indirect wide load");
                    require(bus.reads == reads + 1 && bus.domain == 0 && bus.transferAddress == 0x2411,
                            "Indirect wide load lost original address");
                    int next = step <= 1 ? 0x2411 + step : UNKNOWN_RESULT;
                    require(read(pointer) == next, "Indirect wide load postmodify");
                    write(pointer, 0x2411);
                    writeWide(selector, WIDE_STORE);
                    int writes = bus.writes;
                    execute(0xce06 | address << 6 | selector << 3, 0, 2);
                    require(bus.writes == writes + 1 && bus.domain == 0 && bus.transferAddress == 0x2411
                            && bus.wideValue == WIDE_STORE && read(pointer) == next, "Indirect wide store");
                    checkWide(selector, WIDE_STORE, "Indirect wide store changed source");
                }
                verifyConditionalTransfers(address, selector, true);
                for (int opcode : new int[]{0xca07, 0xce07}) {
                    var operations = decode(opcode | address << 6 | selector << 3, 0, 2);
                    require(operations.length == 1 && operations[0].getOpcode() == PcodeOp.UNIMPLEMENTED,
                            "Unresolved mode-7 wide transfer");
                }
            }
        }
        verifyWideConditions();
    }

    private void verifyWideConditions() throws Exception {
        for (int destination = 0; destination < 4; destination++) {
            for (int source = 0; source < 4; source++) {
                for (int condition = 0; condition < 6; condition++) {
                    for (int predicate = 0; predicate <= 1; predicate++) {
                        writeWide(destination, WIDE_STORE);
                        writeWide(source, WIDE_LOAD);
                        bus.predicate = predicate;
                        int before = bus.selfCalls;
                        execute(0x5e00 | destination << 5 | source << 3 | condition, 0, 2);
                        require(bus.testedPredicate == condition, "Conditional wide predicate");
                        if (destination == source) {
                            require(bus.selfCalls == before + predicate, "Opaque self-operation dispatch");
                            if (predicate != 0) {
                                require(bus.wideValue == WIDE_LOAD, "Opaque self-operation input");
                            }
                            checkWide(destination, predicate == 0 ? WIDE_LOAD : WIDE_STORE,
                                    "Conditional self-operation");
                        } else {
                            checkWide(destination, predicate == 0 ? WIDE_STORE : WIDE_LOAD, "Conditional wide copy");
                            checkWide(source, WIDE_LOAD, "Conditional wide copy changed source");
                            require(bus.selfCalls == before, "Nonself copy invoked self userop");
                        }
                    }
                }
            }
        }
    }

    private void verifyDestructiveBitScan() throws Exception {
        for (int destination = 0; destination < 8; destination++) {
            for (int source = 0; source < 8; source++) {
                String input = "R" + source;
                String output = "R" + destination;
                int opcode = 0x6780 | destination << 3 | source;
                if (destination == source) {
                    write(input, 0x80001);
                    int before = bus.nextCalls;
                    execute(opcode, 0, 2);
                    require(read(output) == 0x12345 && bus.nextCalls == before + 1
                            && bus.nextMask == 0x80001, "Opaque scan alias");
                    continue;
                }
                for (int bit = 0; bit < 20; bit++) {
                    write(input, 1 << bit);
                    write(output, 0xabcde);
                    int before = bus.nextCalls;
                    execute(opcode, 0, 2);
                    require(read(input) == 0 && read(output) == bit && bus.nextCalls == before,
                            "Single-bit scan must remove the bit and return its index");
                }
                for (boolean msb : new boolean[]{false, true}) {
                    bus.msbFirst = msb;
                    int[] indices = msb ? new int[]{19, 12, 4, 0} : new int[]{0, 4, 12, 19};
                    write(input, 0x81011);
                    for (int index : indices) {
                        int old = read(input);
                        execute(opcode, 0, 2);
                        require(read(output) == index && read(input) == (old ^ (1 << index)),
                                "Destructive scan lost a set bit or its index");
                    }
                    int before = bus.nextCalls;
                    execute(opcode, 0, 2);
                    require(read(output) == 0xffffe && read(input) == 0 && bus.nextCalls == before + 1,
                            "Opaque empty sentinel must leave mask empty");
                }
            }
        }
    }

    private void writeLatch(long token) {
        state.setVar(currentProgram.getRegister(LATCH), machine.getArithmetic().fromConst(token, 8));
    }

    private long readLatch() {
        return state.inspectRegisterValue(currentProgram.getRegister(LATCH)).getUnsignedValue().longValue();
    }

    private void verifyPeripheralAndSpecial() throws Exception {
        for (int selector = 0; selector < 8; selector++) {
            for (int address : new int[]{0, 0x5200, 0xffff}) {
                execute(0xa3c0 | selector, address, 4);
                String pointer = "A" + selector;
                String increment = "I" + selector;
                require(read(pointer) == address, "Peripheral setup aliases ordinary address register");
                write(increment, 0x2001);
                for (int channel = 0; channel < 8; channel++) {
                    write("R" + selector, STORE_VALUE);
                    writeLatch(0x76543210L);
                    execute(0xa178 | selector, 0xfffe, 4);
                    require(bus.latchInput == 0x76543210L && bus.transferValue == STORE_VALUE
                            && readLatch() == WIDE_STORE, "Scalar latch write");
                    int before = bus.ioCalls;
                    int updates = bus.ioUpdateCalls;
                    // Independent register indexing must reach the same
                    // peripheral selector (corroborated by original code).
                    write("R" + selector, 1);
                    write(pointer, address);
                    int indexed = address;
                    if (address < 0xffff) {
                        execute(0xc807 | selector << 6 | selector << 3, 0, 2);
                        indexed++;
                    }
                    execute(0xf407 | selector << 6 | channel << 3, 0, 2);
                    require(bus.ioCalls == before + 1 && "IO write".equals(bus.operation)
                            && bus.latchInput == WIDE_STORE && bus.ioAddress == indexed && bus.ioChannel == channel
                            && readLatch() == 0x123456789abcdef0L, "Peripheral write consumes logical latch");
                    execute(0xf607 | selector << 6 | channel << 3, 0, 2);
                    require(bus.ioCalls == before + 2 && "IO read".equals(bus.operation)
                            && bus.latchInput == 0x123456789abcdef0L && bus.ioAddress == indexed
                            && bus.ioChannel == channel && readLatch() == WIDE_LOAD, "Peripheral read updates latch");
                    execute(0xa078 | selector, 0xfffe, 4);
                    require(bus.latchInput == WIDE_LOAD && read("R" + selector) == LOAD_VALUE,
                            "Scalar latch read uses peripheral result");
                    writeWide(selector, WIDE_LOAD);
                    execute(0xa1f8 | selector, 0xfffe, 4);
                    require(bus.latchInput == WIDE_LOAD && bus.wideValue == WIDE_LOAD
                            && readLatch() == WIDE_STORE, "Wide latch write");
                    execute(0xf407 | selector << 6 | channel << 3, 0, 2);
                    require(bus.latchInput == WIDE_STORE, "Wide latch write reaches peripheral");
                    execute(0xf607 | selector << 6 | channel << 3, 0, 2);
                    execute(0xa0f8 | selector, 0xfffe, 4);
                    require(bus.latchInput == WIDE_LOAD, "Wide latch read uses peripheral result");
                    checkWide(selector, WIDE_LOAD, "Wide latch payload");
                    require(bus.ioUpdateCalls == updates + 4 && bus.ioUpdateStep == 0x2001
                            && bus.ioUpdateKind == 0 && bus.ioUpdatedAddress == indexed
                            && read(pointer) == indexed, "I/O pointer effects preserve the opaque update");
                    bus.changeIoAddress = true;
                    execute(0xf407 | selector << 6 | channel << 3, 0, 2);
                    require(read(pointer) == UNKNOWN_RESULT && bus.ioUpdateKind == 1
                            && bus.ioUpdatedAddress == indexed, "Peripheral address update result is not discarded");
                    bus.changeIoAddress = false;
                    write(pointer, address);
                }
            }
            for (int special = 8; special < 32; special++) {
                write("R" + selector, STORE_VALUE);
                execute(0xc200 | selector << 5 | special, 0, 2);
                require("special write".equals(bus.operation) && bus.specialSelector == special
                        && bus.transferValue == STORE_VALUE && read("R" + selector) == STORE_VALUE,
                        "Special register write");
                execute(0xc300 | selector << 5 | special, 0, 2);
                require("special read".equals(bus.operation) && bus.specialSelector == special
                        && read("R" + selector) == LOAD_VALUE, "Special register read");
            }
        }
    }

    private void replayOriginal(int entry, int end) throws Exception {
        require(entry >= 0 && end > entry && end - entry <= 32, "Invalid original sequence extent");
        var language = currentProgram.getLanguage();
        int word = entry;
        while (word < end) {
            monitor.checkCancelled();
            var address = toAddr(2L * word);
            var context = new PseudoDisassemblerContext(currentProgram.getProgramContext());
            context.flowStart(address);
            byte[] bytes = new byte[4];
            int available = Math.min(4, (end - word) * 2);
            require(currentProgram.getMemory().getBytes(address, bytes, 0, available) == available,
                    "Truncated original sequence");
            var buffer = new ByteMemBufferImpl(address, bytes, language.isBigEndian());
            var prototype = language.parse(buffer, context, false);
            var instruction = new PseudoInstruction(currentProgram, address, prototype, buffer, context);
            int length = instruction.getLength();
            require(length <= available && (length == 2 || length == 4) && instruction.getFlowType().isFallthrough(),
                    "Unexpected original sequence instruction");
            thread.getExecutor().execute(Arrays.asList(instruction.getPcode()), bus);
            word += length / 2;
        }
    }

    private void verifyOriginal(String role, int entry, int end) throws Exception {
        bus.replay = true;
        write("I0", 0);
        if ("--io-pair".equals(role)) {
            writeLatch(WIDE_STORE);
            replayOriginal(entry, end);
            require(bus.peripheralTrace.equals(List.of(0x6348, 0x6349)),
                    "Original I/O pair must reach adjacent logical addresses");
            require(read("A0") == 0x6349, "Original I/O pair lost shared A selector");
        } else if ("--conditional-clear".equals(role)) {
            for (int value : new int[]{0, 1, 0xfffff}) {
                bus.storeTrace.clear();
                write("R1", 0);
                write("R2", value);
                replayOriginal(entry, end);
                List<Integer> expected = List.of();
                if (value == 0) {
                    expected = List.of(0x6014, 0x46c9);
                }
                require(bus.storeTrace.equals(expected), "Original conditional clear selected incorrect stores");
            }
        } else if ("--ring-index".equals(role)) {
            bus.replayRing = true;
            write("I1", 0);
            write("R4", STORE_VALUE);
            write("R6", LOAD_VALUE);
            for (int start = 0; start < 10; start++) {
                bus.ringIndex = start;
                bus.storeTrace.clear();
                replayOriginal(entry, end);
                int next = (start + 1) % 10;
                require(bus.ringIndex == next
                        && bus.storeTrace.equals(List.of(0x4744 + next, 0x676d + next, 0x4750)),
                        "Original ring must not overwrite adjacent flag");
            }
        } else {
            throw new IllegalArgumentException("Unknown original sequence role " + role);
        }
        println("XDSP_ORIGINAL_IO_PASS " + role);
    }

    private static void require(boolean valid, String message) {
        if (!valid) {
            throw new IllegalStateException(message);
        }
    }
}
