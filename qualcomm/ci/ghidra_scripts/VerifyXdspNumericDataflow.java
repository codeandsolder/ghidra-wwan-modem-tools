import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;
import java.util.List;
import java.util.HashMap;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.Random;
import java.util.Map;
import java.util.Set;

import ghidra.app.script.GhidraScript;
import ghidra.app.util.PseudoDisassemblerContext;
import ghidra.app.util.PseudoInstruction;
import ghidra.pcode.emu.PcodeEmulator;
import ghidra.pcode.emu.PcodeThread;
import ghidra.pcode.exec.AnnotatedPcodeUseropLibrary;
import ghidra.pcode.exec.PcodeExecutorState;
import ghidra.pcode.exec.PcodeUseropLibrary;
import ghidra.program.model.lang.Language;
import ghidra.program.model.mem.ByteMemBufferImpl;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.util.LittleEndianDataConverter;

/**
 * Test native arithmetic between explicitly opaque hardware representation
 * boundaries. The test bus implements the independently recovered normal
 * signed40 hypothesis, not a physical accumulator/flag model.
 */
public class VerifyXdspNumericDataflow extends GhidraScript {
    private static final String SH0 = "SH0";
    private static final String CONDITION = "COND_STATE";
    private static final String CALL_STATE = "CALL_STATE";
    private static final long CONDITION_TOKEN = 0x13579bdf2468ace0L;
    private static final int UNKNOWN_SCALAR = 0x54321;
    private static final long OPAQUE = 0x0000123400056789L;
    private static final long MASK20 = 0xfffffL;
    private static final int RETURN_SENTINEL = 0x7ffffffc;
    private static final BigInteger MIN40 = BigInteger.ONE.shiftLeft(39).negate();
    private static final BigInteger MAX40 = BigInteger.ONE.shiftLeft(39).subtract(BigInteger.ONE);

    public static final class NumericBus extends AnnotatedPcodeUseropLibrary<byte[]> {
        BigInteger candidate;
        int destination;
        int operation;
        int resultCalls;
        int unknownCalls;
        int numberCalls;
        long left;
        long right;
        int firstSelector;
        int secondSelector;
        int mode;
        int shift0;
        int shift1;
        Long overrideNumber;
        boolean replay;
        boolean division;
        boolean popcount;
        int popcountLow;
        int popcountHigh;
        long conditionInput;
        int conditionOpcode;
        long conditionLeft;
        long conditionRight;
        long conditionResult;
        int conditionCalls;
        int conditionReads;
        long nextCondition = CONDITION_TOKEN;
        boolean preserveCondition;
        int repeatCount;
        int repeatEnd;
        int repeatFlag;
        boolean repeatPending;
        int alternateCalls;
        int alternatePosition;
        int alternateWidth;
        int alternateCandidate;
        int alternateSource;
        boolean alternateOverride;
        int overflowCalls;

        @PcodeUserop
        public int xdsp_bitfield_alt_result(int source, int position, int width, int extracted) {
            alternateCalls++;
            alternateSource = source;
            alternatePosition = position;
            alternateWidth = width;
            alternateCandidate = extracted;
            return alternateOverride ? UNKNOWN_SCALAR : extracted;
        }

        @PcodeUserop
        public int xdsp_alu_overflow(int subtract, int lhs, int rhs) {
            overflowCalls++;
            return UNKNOWN_SCALAR;
        }

        @PcodeUserop
        public long xdsp_condition_scalar(long previous, int opcode, int lhs, int rhs, int result) {
            conditionInput = previous;
            conditionOpcode = opcode;
            conditionLeft = lhs;
            conditionRight = rhs;
            conditionResult = result;
            conditionCalls++;
            if (replay) {
                if (division && (opcode & 0xfc00) == 0x8000) {
                    return Integer.compare(sign20(result), 0);
                }
                return previous;
            }
            return preserveCondition ? previous : nextCondition;
        }

        @PcodeUserop
        public long xdsp_condition_wide(long previous, int opcode, long lhs, long rhs, long result,
                int firstShift, int secondShift) {
            conditionInput = previous;
            conditionOpcode = opcode;
            conditionLeft = lhs;
            conditionRight = rhs;
            conditionResult = result;
            shift0 = firstShift;
            shift1 = secondShift;
            conditionCalls++;
            if (replay || preserveCondition) {
                return previous;
            }
            return nextCondition;
        }

        @PcodeUserop
        public int xdsp_increment_mod_unknown(int value, int modulus) {
            left = value;
            right = modulus;
            unknownCalls++;
            return UNKNOWN_SCALAR;
        }

        @PcodeUserop
        public int xdsp_condition(long current, int condition) {
            conditionInput = current;
            conditionReads++;
            return switch (condition) {
                case 0 -> current > 0 ? 1 : 0;
                case 1 -> current < 0 ? 1 : 0;
                case 2 -> current >= 0 ? 1 : 0;
                case 3 -> current <= 0 ? 1 : 0;
                case 4 -> current == 0 ? 1 : 0;
                case 5 -> current != 0 ? 1 : 0;
                default -> throw new IllegalStateException("Unsupported predicate");
            };
        }

        private record Frame(long previous, int continuation) {}

        private final Map<Long, Frame> frames = new HashMap<>();
        long callSequence;
        int enteredCalls;
        int returnedCalls;
        int callDestination;
        int callContinuation;
        long callInput;

        @PcodeUserop
        public long xdsp_call_enter(long previous, int continuation, int destination) {
            callInput = previous;
            callDestination = destination;
            callContinuation = continuation;
            enteredCalls++;
            callSequence++;
            long token = callSequence;
            frames.put(token, new Frame(previous, continuation));
            return token;
        }

        @PcodeUserop
        public byte[] xdsp_call_leave(long previous) {
            returnedCalls++;
            callInput = previous;
            Frame frame = previous == 0 ? new Frame(0, RETURN_SENTINEL) : frames.remove(previous);
            require(frame != null, "Unknown call continuation token");
            return ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN)
                    .putInt(frame.continuation()).putLong(frame.previous()).array();
        }

        @PcodeUserop
        public int xdsp_read_word(int domain, int address) {
            if (popcount && domain == 0) {
                if (address == 0x40de) {
                    return popcountLow;
                }
                if (address == 0x40df) {
                    return popcountHigh;
                }
            }
            if (domain == 0 && address >= 0x46a3 && address < 0x46b2) {
                return (int) Math.round(Math.atan(Math.scalb(1.0, -(address - 0x46a3))) * 16384);
            }
            throw new IllegalStateException("Unexpected replay memory read " + address);
        }

        @PcodeUserop
        public long xdsp_read_wide(int domain, int address) {
            if (domain == 0 && address == 0x23ca) {
                return pack(0x7ffff);
            }
            throw new IllegalStateException("Unexpected replay wide read " + address);
        }

        @PcodeUserop
        public void xdsp_repeat_register(int rawCount, int endpoint) {
            repeatPending = true;
            repeatCount = rawCount;
            repeatEnd = endpoint;
            repeatFlag = -1;
        }

        @PcodeUserop
        public void xdsp_repeat_immediate(int rawCount, int endpoint, int flag) {
            repeatPending = true;
            repeatCount = rawCount;
            repeatEnd = endpoint;
            repeatFlag = flag;
        }

        @PcodeUserop
        public long xdsp_wide_number(long payload, int selector) {
            numberCalls++;
            firstSelector = selector;
            return overrideNumber == null ? unpack(payload) : overrideNumber;
        }

        @PcodeUserop
        public long xdsp_wide_result(byte[] littleEndian, int selector, int kind) {
            candidate = LittleEndianDataConverter.INSTANCE.getBigInteger(
                    littleEndian, littleEndian.length, true);
            destination = selector;
            operation = kind;
            resultCalls++;
            if (candidate.compareTo(MIN40) < 0 || candidate.compareTo(MAX40) > 0) {
                if (replay) {
                    throw new IllegalStateException("Replay outside normal signed40 domain: " + candidate);
                }
                return OPAQUE;
            }
            return pack(candidate.longValueExact());
        }

        @PcodeUserop
        public long xdsp_wide_mode_unknown(long a, long b, int dst, int lhs, int rhs,
                int control, int subtract, int count0, int count1) {
            unknownCalls++;
            left = a;
            right = b;
            destination = dst;
            firstSelector = lhs;
            secondSelector = rhs;
            mode = control;
            operation = subtract;
            shift0 = count0;
            shift1 = count1;
            return OPAQUE;
        }

        @PcodeUserop
        public long xdsp_wide_shift_unknown(long input, int dst, int src, int count, int bank) {
            unknownCalls++;
            left = input;
            destination = dst;
            firstSelector = src;
            shift0 = count;
            mode = bank;
            return OPAQUE;
        }

        @PcodeUserop
        public int xdsp_shift_count_unknown(int raw, int bank) {
            unknownCalls++;
            left = raw;
            mode = bank;
            return 100;
        }

        @PcodeUserop
        public int xdsp_scalar_shift_unknown(int raw, int count, int bank) {
            unknownCalls++;
            left = raw;
            shift0 = count;
            mode = bank;
            if (replay) {
                throw new IllegalStateException("Original routine reached an unresolved scalar shift: "
                        + raw + ", " + count);
            }
            return UNKNOWN_SCALAR;
        }

        @PcodeUserop
        public long xdsp_compare_scalar(long previous, int a, int b) {
            left = a;
            right = b;
            unknownCalls++;
            conditionInput = previous;
            return Integer.compare(sign20(a), sign20(b));
        }

        @PcodeUserop
        public long xdsp_compare_wide(long previous, long a, long b, int lhs, int rhs) {
            left = a;
            right = b;
            firstSelector = lhs;
            secondSelector = rhs;
            unknownCalls++;
            conditionInput = previous;
            return Long.compare(unpack(a), unpack(b));
        }

        @PcodeUserop
        public long xdsp_wide_minmax_unknown(long a, long b, int lhs, int rhs, int maximum) {
            left = a;
            right = b;
            firstSelector = lhs;
            secondSelector = rhs;
            operation = maximum;
            unknownCalls++;
            return OPAQUE;
        }
    }

    private static final class NumericMachine extends PcodeEmulator {
        NumericMachine(Language language) {
            super(language);
        }

        @Override
        protected PcodeUseropLibrary<byte[]> createUseropLibrary() {
            return new NumericBus();
        }
    }

    private PcodeEmulator machine;
    private PcodeThread<byte[]> thread;
    private PcodeExecutorState<byte[]> state;
    private NumericBus bus;
    private int cases;
    private final Map<Integer, List<PcodeOp>> decoded = new HashMap<>();

    @Override public void run() throws Exception {
        machine = new NumericMachine(currentProgram.getLanguage());
        bus = (NumericBus) machine.getUseropLibrary();
        thread = machine.newThread();
        state = thread.getState();
        write(CONDITION, 0);
        write(CALL_STATE, 0);
        String[] args = getScriptArgs();
        if (args.length == 2 && "--complex".equals(args[0])) {
            verifyOriginalComplex(Integer.parseUnsignedInt(args[1], 16));
            return;
        }
        if (args.length == 3 && "--call-return".equals(args[0])) {
            verifyOriginalCall(Integer.parseUnsignedInt(args[1], 16), Integer.parseUnsignedInt(args[2], 16));
            return;
        }
        if (args.length >= 3) {
            int entry = Integer.parseUnsignedInt(args[1], 16);
            int end = Integer.parseUnsignedInt(args[2], 16);
            int randomCases = 1000;
            if (args.length == 4) {
                randomCases = Integer.parseInt(args[3]);
            }
            verifyOriginalRoutine(args[0], entry, end, randomCases);
            return;
        }
        verifyShiftControls();
        verifyProducts();
        verifyWideOperations();
        verifyComparisons();
        verifyRepeatOperands();
        println("XDSP_NUMERIC_DATAFLOW_PASS " + cases);
        int before = cases;
        verifyConditionTransitions();
        verifyAlternateFields();
        verifyCyclicIncrement();
        verifyCyclicPeriod();
        verifyScalarShifts();
        println("XDSP_CONDITION_DATAFLOW_PASS " + (cases - before));
        before = cases;
        verifyCalls();
        println("XDSP_CALL_DATAFLOW_PASS " + (cases - before));
    }

    private static int sign20(long value) {
        return (int) value << 12 >> 12;
    }

    private static long pack(long number) {
        return (number & MASK20) | (((number >>> 20) & MASK20) << 32);
    }

    private static long unpack(long payload) {
        long packed = (payload & MASK20) | (((payload >>> 32) & MASK20) << 20);
        return packed << 24 >> 24;
    }

    private void write(String register, long value) {
        var reg = currentProgram.getRegister(register);
        state.setVar(reg, machine.getArithmetic().fromConst(value, reg.getMinimumByteSize()));
    }

    private long read(String register) {
        return state.inspectRegisterValue(currentProgram.getRegister(register)).getUnsignedValue().longValue();
    }

    private void writeWide(int selector, long payload) {
        write("W" + selector, payload);
    }

    private long readWide(int selector) {
        return read("W" + selector);
    }

    private List<PcodeOp> decode(int opcode) throws Exception {
        var existing = decoded.get(opcode);
        if (existing != null) {
            return existing;
        }
        var pcode = decode(opcode, 0, 2);
        decoded.put(opcode, pcode);
        return pcode;
    }

    private List<PcodeOp> decode(int opcode, int extension, int width) throws Exception {
        var address = toAddr(0x40);
        var context = new PseudoDisassemblerContext(currentProgram.getProgramContext());
        context.flowStart(address);
        var language = currentProgram.getLanguage();
        byte[] bytes = {(byte) opcode, (byte) (opcode >> 8), (byte) extension, (byte) (extension >> 8)};
        var buffer = new ByteMemBufferImpl(address, bytes, language.isBigEndian());
        var prototype = language.parse(buffer, context, false);
        var instruction = new PseudoInstruction(currentProgram, address, prototype, buffer, context);
        require(instruction.getLength() == width, "Numeric instruction width");
        return Arrays.asList(instruction.getPcode());
    }

    private void execute(int opcode) throws Exception {
        monitor.checkCancelled();
        thread.getExecutor().execute(decode(opcode), bus);
        cases++;
    }

    private void checkResult(int selector, int operation, BigInteger expected, int before) {
        require(bus.resultCalls == before + 1 && bus.destination == selector && bus.operation == operation
                && expected.equals(bus.candidate), "Numeric candidate or destination mismatch: " + expected
                    + " != " + bus.candidate);
        long payload = OPAQUE;
        if (expected.compareTo(MIN40) >= 0 && expected.compareTo(MAX40) <= 0) {
            payload = pack(expected.longValueExact());
        }
        require(readWide(selector) == payload, "Opaque representation result was discarded");
    }

    private void verifyShiftControls() throws Exception {
        for (int bank = 0; bank < 2; bank++) {
            String target = "SH" + bank;
            String other = "SH" + (1 - bank);
            for (int count = -32; count <= 31; count++) {
                write(other, 17);
                execute(0x5e80 | bank << 6 | (count & 63));
                require((int) read(target) == count && read(other) == 17, "Immediate shift control");
                for (int source = 0; source < 8; source++) {
                    write("R" + source, count & MASK20);
                    execute(0x5f60 | bank << 3 | source);
                    require((int) read(target) == count && read(other) == 17
                            && read("R" + source) == (count & MASK20), "Register shift control");
                }
            }
            for (int raw : new int[]{32, 0xfffdf, 0x80000, 0x7ffff}) {
                write("R0", raw);
                int before = bus.unknownCalls;
                execute(0x5f60 | bank << 3);
                require(bus.unknownCalls == before + 1 && bus.left == raw && bus.mode == bank
                        && read(target) == 100, "Unknown shift count encoding");
            }
        }
    }

    private void verifyProducts() throws Exception {
        int[][] inputs = {{0, 0}, {-1, 1}, {-524288, -524288}, {524287, -524288},
                {123456, -234567}, {524287, 524287}};
        for (int destination = 0; destination < 4; destination++) {
            for (int lhs = 0; lhs < 8; lhs++) {
                for (int rhs = 0; rhs < 8; rhs++) {
                    for (int[] input : inputs) {
                        int a = lhs == rhs ? input[1] : input[0];
                        int b = input[1];
                        write("R" + lhs, a & MASK20);
                        write("R" + rhs, b & MASK20);
                        BigInteger product = BigInteger.valueOf(a).multiply(BigInteger.valueOf(b));
                        int before = bus.resultCalls;
                        execute(0x2000 | destination << 8 | lhs << 3 | rhs);
                        checkResult(destination, 0, product, before);
                        for (int acc = 0; acc < 4; acc++) {
                            for (long initial : new long[]{0, -12345, (1L << 39) - 1}) {
                                for (int subtract = 0; subtract < 2; subtract++) {
                                    writeWide(acc, pack(initial));
                                    before = bus.resultCalls;
                                    execute(destination << 8 | acc << 11 | subtract << 10 | lhs << 3 | rhs);
                                    BigInteger expected = BigInteger.valueOf(initial);
                                    expected = subtract == 0 ? expected.add(product) : expected.subtract(product);
                                    checkResult(destination, subtract + 1, expected, before);
                                    if (destination != acc) {
                                        require(readWide(acc) == pack(initial), "MAC changed distinct accumulator");
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    private void verifyWideOperations() throws Exception {
        long[] values = {0, 1, -1, 0x123456789L, (1L << 39) - 1, -(1L << 39)};
        for (int destination = 0; destination < 4; destination++) {
            for (int source = 0; source < 4; source++) {
                for (int bank = 0; bank < 2; bank++) {
                    for (int count = -32; count <= 31; count++) {
                        write("SH" + bank, count);
                        for (long value : values) {
                            writeWide(source, pack(value));
                            int before = bus.resultCalls;
                            execute(0x6400 | destination << 4 | source << 2 | bank);
                            checkResult(destination, 5, BigInteger.valueOf(value).shiftLeft(count), before);
                            if (destination != source) {
                                require(readWide(source) == pack(value), "Shift changed distinct source");
                            }
                        }
                    }
                    writeWide(source, pack(123));
                    write("SH" + bank, 100);
                    int before = bus.unknownCalls;
                    execute(0x6400 | destination << 4 | source << 2 | bank);
                    require(readWide(destination) == OPAQUE && bus.unknownCalls == before + 1
                            && bus.left == pack(123) && bus.destination == destination
                            && bus.firstSelector == source && bus.shift0 == 100 && bus.mode == bank,
                            "Unknown wide shift lost operands");
                }
            }
            for (long value : values) {
                writeWide(destination, pack(value));
                int before = bus.resultCalls;
                execute(0x5e06 | destination << 5 | destination << 3);
                checkResult(destination, 6, BigInteger.valueOf(value).negate(), before);
            }
            verifyWideAdd(destination);
        }
        // The interpretation userop may expose additional guard bits.
        // Confirm that the p-code never truncates the mathematical candidate
        // before passing it to the independent result-representation userop.
        bus.overrideNumber = Long.MAX_VALUE;
        write(SH0, 31);
        int before = bus.resultCalls;
        execute(0x6400);
        checkResult(0, 5, BigInteger.valueOf(Long.MAX_VALUE).shiftLeft(31), before);
        bus.overrideNumber = Long.MIN_VALUE;
        before = bus.resultCalls;
        execute(0x5e06);
        checkResult(0, 6, BigInteger.valueOf(Long.MIN_VALUE).negate(), before);
        bus.overrideNumber = null;
    }

    private void verifyWideAdd(int destination) throws Exception {
        long[][] values = {{0, 0}, {-1, 1}, {0x123456789L, -0x2345678L},
                {(1L << 39) - 1, 1}, {-(1L << 39), -1}};
        for (int left = 0; left < 4; left++) {
            for (int right = 0; right < 4; right++) {
                for (int subtract = 0; subtract < 2; subtract++) {
                    for (int mode = 0; mode < 4; mode++) {
                        int opcode = 0x6800 | subtract << 8 | destination << 6 | left << 4 | right << 2 | mode;
                        for (int count : new int[]{-32, -19, -1, 0, 1, 31, 100}) {
                            write(SH0, count);
                            write("SH1", 17);
                            for (long[] valuesPair : values) {
                                long b = valuesPair[1];
                                long a = left == right ? b : valuesPair[0];
                                writeWide(left, pack(a));
                                writeWide(right, pack(b));
                                int before = bus.resultCalls;
                                int unknown = bus.unknownCalls;
                                execute(opcode);
                                if (mode == 3 || mode == 0 && count <= 31) {
                                    BigInteger rhs = BigInteger.valueOf(b).shiftLeft(mode == 3 ? 0 : count);
                                    BigInteger expected = BigInteger.valueOf(a);
                                    expected = subtract == 0 ? expected.add(rhs) : expected.subtract(rhs);
                                    checkResult(destination, 3 + subtract, expected, before);
                                    require(bus.unknownCalls == unknown, "Known mode dispatched as unknown");
                                } else {
                                    require(bus.resultCalls == before && bus.unknownCalls == unknown + 1
                                            && bus.left == pack(a) && bus.right == pack(b)
                                            && bus.destination == destination && bus.firstSelector == left
                                            && bus.secondSelector == right && bus.mode == mode
                                            && bus.operation == subtract && bus.shift0 == count && bus.shift1 == 17
                                            && readWide(destination) == OPAQUE, "Unknown wide mode lost operands");
                                }
                                if (destination != left) {
                                    require(readWide(left) == pack(a), "Wide arithmetic changed left source");
                                }
                                if (destination != right) {
                                    require(readWide(right) == pack(b), "Wide arithmetic changed right source");
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    private void verifyComparisons() throws Exception {
        for (int left = 0; left < 8; left++) {
            for (int right = 0; right < 8; right++) {
                int a = left == right ? 0x80000 : 0x12345;
                write("R" + left, a);
                write("R" + right, 0x80000);
                int before = bus.unknownCalls;
                execute(0x6540 | left << 3 | right);
                require(bus.unknownCalls == before + 1 && bus.left == a && bus.right == 0x80000,
                        "Scalar compare lost ordered operands");
                require(read("R" + left) == a && read("R" + right) == 0x80000, "Compare changed scalar data");
                for (int bank = 0; bank < 2; bank++) {
                    write("SH" + bank, -19);
                    before = bus.unknownCalls;
                    execute(0x6000 | left << 5 | right << 2 | bank);
                    require(bus.unknownCalls == before + 1 && bus.left == 0x80000
                            && bus.shift0 == -19 && bus.mode == bank && read("R" + left) == UNKNOWN_SCALAR,
                            "Opaque scalar shift lost control or result");
                    write("R" + right, 0x80000);
                }
            }
        }
        for (int left = 0; left < 4; left++) {
            for (int right = 0; right < 4; right++) {
                long a = left == right ? pack(-12345) : pack(0x123456789L);
                long b = pack(-12345);
                writeWide(left, a);
                writeWide(right, b);
                int before = bus.unknownCalls;
                execute(0x65c3 | left << 4 | right << 2);
                require(bus.unknownCalls == before + 1 && bus.left == a && bus.right == b
                        && bus.firstSelector == left && bus.secondSelector == right,
                        "Wide compare lost ordered operands");
                require(readWide(left) == a && readWide(right) == b, "Wide compare changed data");
                for (int maximum = 0; maximum < 2; maximum++) {
                    writeWide(left, a);
                    writeWide(right, b);
                    before = bus.unknownCalls;
                    execute(0x6700 | maximum << 4 | left << 2 | right);
                    require(bus.unknownCalls == before + 1 && bus.left == a && bus.right == b
                            && bus.firstSelector == left && bus.secondSelector == right
                            && bus.operation == maximum && readWide(left) == OPAQUE,
                            "Opaque wide clamp lost operands");
                    if (left != right) {
                        require(readWide(right) == b, "Wide clamp changed distinct source");
                    }
                }
            }
        }
    }

    private void verifyConditionTransitions() throws Exception {
        // A comparison produces a token, ordinary movement preserves it,
        // and every conditional consumer sees that token rather than an
        // unrelated side-channel variable in the emulator.
        for (int a : new int[]{-1, 0, 1}) {
            for (int condition = 0; condition < 6; condition++) {
                write(CONDITION, CONDITION_TOKEN);
                write("R0", a & MASK20);
                write("R1", 0);
                execute(0x6541);
                require(bus.conditionInput == CONDITION_TOKEN && read(CONDITION) == a, "Compare token");
                execute(0x7800 | 7 << 3 | 2);
                execute(0x5806 | 3 << 6 | 2 << 3);
                require(read(CONDITION) == a, "Move must preserve compare token");
                int before = bus.conditionReads;
                execute(0x5800 | 3 << 6 | 2 << 3 | condition);
                boolean expected = switch (condition) {
                    case 0 -> a > 0;
                    case 1 -> a < 0;
                    case 2 -> a >= 0;
                    case 3 -> a <= 0;
                    case 4 -> a == 0;
                    default -> a != 0;
                };
                require(bus.conditionReads == before + 1 && bus.conditionInput == a, "Predicate token");
                // Use a distinct destination to observe both predicate outcomes.
                write("R3", 99);
                execute(0x5800 | 3 << 6 | 2 << 3 | condition);
                require(read("R3") == (expected ? 7 : 99) && read(CONDITION) == a,
                        "Conditional move must consume and preserve comparison");
                write("R2", 7);
                int calls = bus.conditionCalls;
                bus.nextCondition = CONDITION_TOKEN;
                execute(0x5800 | 2 << 6 | 2 << 3 | condition);
                require(read("R2") == (expected ? 8 : 7) && bus.conditionCalls == calls + (expected ? 1 : 0),
                        "Conditional increment must only update condition when executed");
                require(read(CONDITION) == (expected ? CONDITION_TOKEN : a), "Conditional increment token");
            }
        }
        // Verify operand capture before an aliased write and opaque
        // preservation/replacement; overflow must deliver the committed result.
        for (int destination = 0; destination < 8; destination++) {
            for (int left = 0; left < 8; left++) {
                for (int right = 0; right < 8; right++) {
                    int lhs = left == right ? -17 : 30;
                    int rhs = -17;
                    for (int subtract = 0; subtract < 2; subtract++) {
                        int opcode = 0x8000 | destination << 7 | subtract << 6 | left << 3 | right;
                        for (boolean preserve : new boolean[]{true, false}) {
                            bus.preserveCondition = preserve;
                            write(CONDITION, -1);
                            write("R" + left, lhs & MASK20);
                            write("R" + right, rhs & MASK20);
                            int before = bus.conditionCalls;
                            execute(opcode);
                            int expected = (subtract == 0 ? lhs + rhs : lhs - rhs) & (int) MASK20;
                            require(bus.conditionCalls == before + 1 && bus.conditionInput == -1
                                    && bus.conditionOpcode == opcode && bus.conditionLeft == lhs
                                    && bus.conditionRight == rhs && bus.conditionResult == expected,
                                    "ALU condition lost operands or result");
                            require(read("R" + destination) == expected
                                    && read(CONDITION) == (preserve ? -1 : CONDITION_TOKEN),
                                    "ALU condition result must be committed");
                        }
                    }
                }
            }
        }
        bus.preserveCondition = false;
        write("R0", 0x7ffff);
        write("R1", 1);
        write(CONDITION, -1);
        int before = bus.overflowCalls;
        execute(0x8001);
        require(bus.overflowCalls == before + 1 && bus.conditionResult == UNKNOWN_SCALAR
                && read("R0") == UNKNOWN_SCALAR && read(CONDITION) == CONDITION_TOKEN,
                "Condition update must see opaque overflow result");
    }

    private void verifyAlternateFields() throws Exception {
        for (int position = 0; position < 20; position++) {
            for (int width = 1; width <= 20 - position; width++) {
                int extension = (width - 1) << 7 | (-position & 127);
                for (int source = 0; source < 8; source++) {
                    for (int destination = 0; destination < 8; destination++) {
                        int opcode = 0x2ac0 | destination << 3 | source;
                        var instruction = decode(opcode, extension, 4);
                        for (int value : new int[]{0, (int) MASK20, 1 << (position + width - 1), 0xabcde}) {
                            for (boolean override : new boolean[]{false, true}) {
                                bus.alternateOverride = override;
                                write("R" + source, value);
                                write(CONDITION, -1);
                                int before = bus.alternateCalls;
                                int updates = bus.conditionCalls;
                                thread.getExecutor().execute(instruction, bus);
                                int candidate = (value >>> position) & ((1 << width) - 1);
                                int expected = override ? UNKNOWN_SCALAR : candidate;
                                require(bus.alternateCalls == before + 1 && bus.alternateSource == value
                                        && bus.alternatePosition == position && bus.alternateWidth == width
                                        && bus.alternateCandidate == candidate, "Alternate bitfield candidate");
                                require(read("R" + destination) == expected && bus.conditionCalls == updates + 1
                                        && bus.conditionInput == -1 && bus.conditionOpcode == opcode
                                        && bus.conditionLeft == value && bus.conditionRight == extension
                                        && bus.conditionResult == expected && read(CONDITION) == CONDITION_TOKEN,
                                        "Alternate field result/condition");
                                if (source != destination) {
                                    require(read("R" + source) == value, "Alternate extraction changed source");
                                }
                                cases++;
                            }
                        }
                    }
                }
            }
        }
    }

    private void verifyCyclicIncrement() throws Exception {
        for (int destination = 0; destination < 8; destination++) {
            for (int source = 0; source < 8; source++) {
                for (int modulus : new int[]{0, 1, 2, 5, 10, 15, 150, 1280, 0x7ffff, 0x80000, 0xfffff}) {
                    for (int candidate : new int[]{0, 1, Math.max(0, modulus - 2),
                            Math.max(0, modulus - 1), modulus, 0xfffff}) {
                        int value = destination == source ? modulus : candidate;
                        write("R" + destination, value);
                        write("R" + source, modulus);
                        int before = bus.unknownCalls;
                        execute(0x2a40 | destination << 3 | source);
                        boolean valid = modulus < 0x80000 && value < modulus;
                        require(read("R" + destination) == (valid ? (value + 1) % modulus : UNKNOWN_SCALAR),
                                "Cyclic increment result");
                        require(bus.unknownCalls == before + (valid ? 0 : 1), "Cyclic endpoint dispatch");
                        if (!valid) {
                            require(bus.left == value && bus.right == modulus, "Cyclic endpoint lost inputs");
                        }
                        if (source != destination) {
                            require(read("R" + source) == modulus, "Cyclic increment changed modulus");
                        }
                    }
                }
            }
        }
    }

    private void verifyCyclicPeriod() throws Exception {
        for (int modulus : new int[]{1, 2, 5, 6, 10, 15, 31, 100, 150, 1280}) {
            write("R0", 0);
            write("R1", modulus);
            int before = bus.unknownCalls;
            for (int step = 1; step <= 2 * modulus; step++) {
                execute(0x2a41);
                require(read("R0") == step % modulus && read("R1") == modulus
                        && bus.unknownCalls == before, "Cyclic counter period");
            }
        }
    }

    private void verifyScalarShifts() throws Exception {
        BigInteger mask = BigInteger.valueOf(MASK20);
        for (int destination = 0; destination < 8; destination++) {
            for (int source = 0; source < 8; source++) {
                for (int bank = 0; bank < 2; bank++) {
                    for (int count = -33; count <= 32; count++) {
                        int opcode = 0x6000 | destination << 5 | source << 2 | bank;
                        for (int value : new int[]{0, 1, 3, 0x7ffff, 0x80000, 0x80001, 0xffffe, 0xfffff,
                                0x12345, 0xfedcb, 0xf, 0x10}) {
                            BigInteger mathematical = BigInteger.valueOf(value).shiftLeft(count);
                            BigInteger signed = BigInteger.valueOf(sign20(value)).shiftLeft(count);
                            boolean valid = count >= -32 && count <= 31;
                            if (count < 0) {
                                valid &= value < 0x80000;
                            } else {
                                valid &= mathematical.bitLength() <= 20 || signed.bitLength() <= 19;
                            }
                            int expected = valid ? mathematical.and(mask).intValueExact() : UNKNOWN_SCALAR;
                            write("R" + source, value);
                            write("SH" + bank, count);
                            write("SH" + (1 - bank), 13);
                            write(CONDITION, -1);
                            int unknown = bus.unknownCalls;
                            int updates = bus.conditionCalls;
                            execute(opcode);
                            require(read("R" + destination) == expected
                                    && bus.unknownCalls == unknown + (valid ? 0 : 1),
                                    "Scalar shift result or exceptional dispatch");
                            if (!valid) {
                                require(bus.left == value && bus.shift0 == count && bus.mode == bank,
                                        "Exceptional shift lost inputs");
                            }
                            require(bus.conditionCalls == updates + 1 && bus.conditionInput == -1
                                    && bus.conditionOpcode == opcode && bus.conditionLeft == value
                                    && bus.conditionRight == count && bus.conditionResult == expected
                                    && read(CONDITION) == CONDITION_TOKEN,
                                    "Scalar shift lost condition operands");
                            if (destination != source) {
                                require(read("R" + source) == value, "Scalar shift changed source");
                            }
                            require((int) read("SH" + bank) == count && read("SH" + (1 - bank)) == 13,
                                    "Scalar shift changed count control");
                        }
                    }
                }
            }
        }
    }

    private void installWords(int address, int... words) {
        byte[] code = new byte[words.length * 2];
        for (int i = 0; i < words.length; i++) {
            code[2 * i] = (byte) words[i];
            code[2 * i + 1] = (byte) (words[i] >> 8);
        }
        machine.getSharedState().setConcrete(toAddr(address), code);
    }

    private void startAt(int address) {
        thread.overrideCounter(toAddr(address));
        thread.overrideContextWithDefault();
    }

    private void stepTo(int address) throws Exception {
        monitor.checkCancelled();
        thread.stepInstruction();
        require(thread.getCounter().equals(toAddr(address)), "Call/return PC mismatch at "
                + thread.getCounter() + ", expected " + Integer.toHexString(address));
        cases++;
    }

    private void verifyCalls() throws Exception {
        int caller = 0x2000;
        int first = 0x2100;
        int second = 0x2200;
        installWords(caller, 0xf177, first / 2, 0xf1b7);
        installWords(first, 0xf177, second / 2, 0xf1b7);
        installWords(second, 0xf1b7);
        startAt(caller);
        write(CALL_STATE, 0);
        stepTo(first);
        long outer = read(CALL_STATE);
        require(outer != 0 && bus.callInput == 0 && bus.callContinuation == caller + 4
                && bus.callDestination == first, "Outer continuation");
        stepTo(second);
        long inner = read(CALL_STATE);
        require(inner != 0 && inner != outer && bus.callInput == outer
                && bus.callContinuation == first + 4 && bus.callDestination == second,
                "Nested continuation");
        stepTo(first + 4);
        require(read(CALL_STATE) == outer && bus.callInput == inner, "Inner return token");
        stepTo(caller + 4);
        require(read(CALL_STATE) == 0 && bus.callInput == outer, "Outer return token");
        stepTo(RETURN_SENTINEL);
        require(bus.frames.isEmpty(), "Call token leak");

        for (int condition = 0; condition < 6; condition++) {
            for (int comparison = -1; comparison <= 1; comparison++) {
                boolean taken = switch (condition) {
                    case 0 -> comparison > 0;
                    case 1 -> comparison < 0;
                    case 2 -> comparison >= 0;
                    case 3 -> comparison <= 0;
                    case 4 -> comparison == 0;
                    default -> comparison != 0;
                };
                write(CONDITION, comparison);
                write(CALL_STATE, 0);
                installWords(caller, 0xf147 | condition << 3, first / 2, 0xf1b7);
                installWords(first, 0xf1b7);
                startAt(caller);
                int calls = bus.enteredCalls;
                int returns = bus.returnedCalls;
                if (taken) {
                    stepTo(first);
                    require(read(CALL_STATE) != 0 && bus.enteredCalls == calls + 1
                            && bus.callContinuation == caller + 4 && bus.callDestination == first,
                            "Taken conditional call");
                    stepTo(caller + 4);
                    require(bus.returnedCalls == returns + 1, "Taken call did not return");
                } else {
                    stepTo(caller + 4);
                    require(bus.enteredCalls == calls && bus.returnedCalls == returns, "False call changed state");
                }
                require(read(CALL_STATE) == 0 && read(CONDITION) == comparison, "Conditional call state");
                installWords(caller, 0xf177, first / 2, 0xf1b7);
                installWords(first, 0xf187 | condition << 3, 0xf1b7);
                startAt(caller);
                stepTo(first);
                long token = read(CALL_STATE);
                returns = bus.returnedCalls;
                if (taken) {
                    stepTo(caller + 4);
                } else {
                    stepTo(first + 2);
                    require(read(CALL_STATE) == token && bus.returnedCalls == returns, "False return consumed token");
                    stepTo(caller + 4);
                }
                require(bus.returnedCalls == returns + 1 && read(CALL_STATE) == 0
                        && read(CONDITION) == comparison && bus.frames.isEmpty(), "Conditional return state");
            }
        }
    }

    private void verifyOriginalCall(int entryWord, int calleeWord) throws Exception {
        int entry = 2 * entryWord;
        int callee = 2 * calleeWord;
        byte[] callerBytes = new byte[6];
        byte[] calleeBytes = new byte[2];
        require(currentProgram.getMemory().getBytes(toAddr(entry), callerBytes) == callerBytes.length
                && currentProgram.getMemory().getBytes(toAddr(callee), calleeBytes) == calleeBytes.length,
                "Truncated original call/return sequence");
        machine.getSharedState().setConcrete(toAddr(entry), callerBytes);
        machine.getSharedState().setConcrete(toAddr(callee), calleeBytes);
        write(CALL_STATE, 0);
        startAt(entry);
        stepTo(callee);
        require(bus.callDestination == callee && bus.callContinuation == entry + 4 && read(CALL_STATE) != 0,
                "Original call lost continuation");
        stepTo(entry + 4);
        require(read(CALL_STATE) == 0, "Original callee failed to restore caller state");
        stepTo(RETURN_SENTINEL);
        require(bus.frames.isEmpty(), "Original call token leak");
        println("XDSP_ORIGINAL_CALL_PASS " + cases);
    }

    private void verifyOriginalComplex(int entry) throws Exception {
        // Original normalized firmware bytes are supplied by the caller;
        // the repository contains no original firmware routine.
        byte[] code = new byte[26];
        require(currentProgram.getMemory().getBytes(toAddr(2L * entry), code) == code.length,
                "Incomplete original complex helper");
        require((code[24] & 255) == 0xb7 && (code[25] & 255) == 0xf1, "Original helper return");
        write("SH1", 0);
        var instructions = new ArrayList<List<PcodeOp>>();
        for (int i = 0; i < 24; i += 2) {
            instructions.add(decode((code[i] & 255) | ((code[i + 1] & 255) << 8)));
        }
        int[][] inputs = new int[135][2];
        int[][] edges = {{0, 0}, {1, 0}, {0, 1}, {-1, 0}, {0, -1}, {250000, 250000}, {-250000, -250000}};
        System.arraycopy(edges, 0, inputs, 0, edges.length);
        Random random = new Random(0x9820e);
        for (int i = edges.length; i < inputs.length; i++) {
            inputs[i][0] = random.nextInt(500001) - 250000;
            inputs[i][1] = random.nextInt(500001) - 250000;
        }
        for (int[] input : inputs) {
            for (int k = -12; k <= 12; k++) {
                monitor.checkCancelled();
                double angle = Math.toRadians(90 - k * 1.008);
                int real = (int) (524287 * Math.cos(angle));
                int imag = (int) (524287 * Math.sin(angle));
                writeWide(0, pack(1 << 18));
                writeWide(2, (input[0] & MASK20) | ((input[1] & MASK20) << 32));
                write("R2", -real & MASK20);
                write("R3", imag & MASK20);
                write(SH0, -19);
                for (var instruction : instructions) {
                    thread.getExecutor().execute(instruction, bus);
                }
                // Independent complex multiplication, using integer rounding
                // rather than the instruction sequence's intermediate values.
                long low = ((long) input[0] * imag - (long) input[1] * real + (1 << 18)) >> 19;
                long high = ((long) input[1] * imag + (long) input[0] * real + (1 << 18)) >> 19;
                long expected = (low & MASK20) | ((high & MASK20) << 32);
                require(readWide(1) == expected, "Original complex helper disagrees with complex multiplication");
                cases++;
            }
        }
        println("XDSP_ORIGINAL_COMPLEX_PASS " + cases);
    }

    private void verifyRepeatOperands() throws Exception {
        for (int register = 0; register < 8; register++) {
            for (int count : new int[]{0, 1, 0x7ffff, 0xfffff}) {
                write("R" + register, count);
                for (int endpoint : new int[]{0, 0x1234, 0xffff}) {
                    bus.repeatPending = false;
                    thread.getExecutor().execute(decode(0xf007 | register << 3, endpoint, 4), bus);
                    require(bus.repeatPending && bus.repeatCount == count && bus.repeatEnd == endpoint
                            && bus.repeatFlag == -1, "Register repeat operands");
                    cases++;
                }
            }
        }
        for (int count = 0; count <= 255; count++) {
            for (int flag = 0; flag <= 1; flag++) {
                bus.repeatPending = false;
                thread.getExecutor().execute(decode(0xd000 | count, 0x4321 | flag << 15, 4), bus);
                require(bus.repeatPending && bus.repeatCount == count && bus.repeatEnd == 0x4321
                        && bus.repeatFlag == flag, "Immediate repeat operands");
                cases++;
            }
        }
    }

    private void resetRoutine() {
        bus.replay = true;
        write(CONDITION, 0);
        write(CALL_STATE, 0);
        bus.repeatPending = false;
        for (int register = 0; register < 8; register++) {
            write("R" + register, 0);
            write("A" + register, 0);
            write("I" + register, 0);
        }
        for (int wide = 0; wide < 4; wide++) {
            writeWide(wide, 0);
        }
        write(SH0, 0);
        write("SH1", 0);
    }

    /**
     * Execute actual native p-code and actual instruction branches. Only
     * the independent normal-domain flag and inclusive-repeat hypotheses
     * live here, outside the native processor semantics.
     */
    private void runRoutine(int entry, int end, boolean division, boolean popcount) throws Exception {
        bus.division = division;
        bus.popcount = popcount;
        thread.overrideCounter(toAddr(2L * entry));
        thread.overrideContextWithDefault();
        long repeatStart = -1;
        long repeatEnd = -1;
        int remaining = 0;
        for (int steps = 0; steps < 1000; steps++) {
            monitor.checkCancelled();
            long pc = thread.getCounter().getOffset();
            if (popcount && pc == 2L * end) {
                require(remaining == 0, "Original popcount repeat did not finish");
                return;
            }
            if (pc == RETURN_SENTINEL) {
                require(!popcount, "Unexpected return from original popcount sequence");
                return;
            }
            require(pc >= 2L * entry && pc <= 2L * end && (pc & 1) == 0,
                    "Original routine escaped at " + Long.toHexString(pc));
            bus.repeatPending = false;
            thread.stepInstruction();
            if (bus.repeatPending) {
                require(remaining == 0 && (division && bus.repeatFlag == -1
                        || popcount && bus.repeatFlag == 1 && bus.repeatCount == 7),
                        "Unsupported original repeat nesting/form");
                repeatStart = thread.getCounter().getOffset();
                repeatEnd = 2L * bus.repeatEnd;
                remaining = bus.repeatCount + 1;
                require(remaining > 0 && repeatStart <= repeatEnd && repeatEnd <= 2L * end,
                        "Original repeat extent");
            }
            if (remaining > 0 && pc == repeatEnd) {
                remaining--;
                if (remaining != 0) {
                    thread.overrideCounter(toAddr(repeatStart));
                }
            }
        }
        throw new IllegalStateException("Original routine exceeded step bound");
    }

    private void verifyOriginalRoutine(String role, int entry, int end, int randomCases) throws Exception {
        require(entry >= 0 && end >= entry && end - entry < 4096 && randomCases >= 0 && randomCases <= 10000,
                "Invalid original routine extent/case count");
        byte[] bytes = new byte[2 * (end - entry + 1)];
        require(currentProgram.getMemory().getBytes(toAddr(2L * entry), bytes) == bytes.length,
                "Incomplete original routine");
        machine.getSharedState().setConcrete(toAddr(2L * entry), bytes);
        switch (role) {
            case "--cordic" -> replayCordic(entry, end, randomCases);
            case "--divide" -> replayDivision(entry, end, randomCases);
            case "--normalize" -> replayNormalization(entry, end, randomCases);
            case "--popcount" -> replayPopcount(entry, end, randomCases);
            default -> throw new IllegalArgumentException("Unknown original routine role " + role);
        }
    }

    private record Point(int x, int y) {}

    private void replayCordic(int entry, int end, int randomCases) throws Exception {
        var inputs = new LinkedHashSet<Point>();
        int[] edges = {-1048576, -524288, -8192, 0, 8192, 524288, 1048576};
        for (int x : edges) {
            for (int y : edges) {
                inputs.add(new Point(x, y));
            }
        }
        Random rng = new Random(0x9820e);
        for (int i = 0; i < randomCases; i++) {
            inputs.add(new Point(rng.nextInt(2097153) - 1048576, rng.nextInt(2097153) - 1048576));
        }
        inputs.remove(new Point(0, 0));
        double maxError = 0;
        for (Point point : inputs) {
            resetRoutine();
            writeWide(0, pack(point.y()));
            writeWide(1, pack(point.x()));
            runRoutine(entry, end, false, false);
            int angle = sign20(read("R0"));
            double expected = Math.atan2(point.y(), point.x()) * 16384;
            maxError = Math.max(maxError, Math.abs(angle - expected));
            require(Math.abs(angle - expected) < 12, "Original CORDIC angle mismatch at " + point);
        }
        println("XDSP_ORIGINAL_CORDIC_PASS " + inputs.size() + " max_error_q14=" + maxError);
    }

    private record DivisionCase(long numerator, long divisor) {}

    private static void addDivisionCase(Set<DivisionCase> inputs, long numerator, long divisor) {
        long rounded = numerator + divisor / 2;
        if (rounded < 1L << 39 && rounded / divisor <= 0x7ffff) {
            inputs.add(new DivisionCase(numerator, divisor));
        }
    }

    private void replayDivision(int entry, int end, int randomCases) throws Exception {
        var inputs = new LinkedHashSet<DivisionCase>();
        long[] edges = {1, 2, 3, 7, 31, 255, 0x7ffff, 0x80000, 0xfffff, 0x100000,
                0x100001, 0x1fffff, 0x200000, 1L << 25, 1L << 30, (1L << 38) - 1};
        for (long divisor : edges) {
            for (int quotient : new int[]{0, 1, 2, 3, 17, 255, 0x7fffe, 0x7ffff}) {
                for (long rem : new long[]{0, divisor / 2, Math.max(0, (divisor - 1) / 2), divisor - 1}) {
                    addDivisionCase(inputs, quotient * divisor + rem, divisor);
                }
            }
        }
        Random rng = new Random(0x9820e);
        for (int i = 0; i < randomCases; i++) {
            long divisor = 1 + rng.nextLong((1L << (1 + rng.nextInt(38))) - 1);
            long quotient = rng.nextLong(1 + Math.min(0x7ffff, ((1L << 39) - 1) / divisor));
            addDivisionCase(inputs, quotient * divisor + rng.nextLong(divisor), divisor);
        }
        for (DivisionCase input : inputs) {
            resetRoutine();
            writeWide(0, pack(input.divisor()));
            writeWide(1, pack(input.numerator()));
            runRoutine(entry, end, true, false);
            long expected = (input.numerator() + input.divisor() / 2) / input.divisor();
            require(read("R4") == expected, "Original rounded division mismatch at " + input);
        }
        println("XDSP_ORIGINAL_DIVISION_PASS " + inputs.size());
    }

    private void replayNormalization(int entry, int end, int randomCases) throws Exception {
        var inputs = new LinkedHashSet<Long>();
        inputs.add(0L);
        inputs.add((1L << 39) - 1);
        for (int bit = 0; bit < 39; bit++) {
            for (int delta = -1; delta <= 1; delta++) {
                inputs.add((1L << bit) + delta);
            }
        }
        Random rng = new Random(0x9820e);
        for (int i = 0; i < randomCases; i++) {
            inputs.add(rng.nextLong(1L << 39));
        }
        for (long value : inputs) {
            resetRoutine();
            writeWide(0, pack(value));
            runRoutine(entry, end, false, false);
            int expected = -Math.max(0, 64 - Long.numberOfLeadingZeros(value) - 19);
            require((int) read(SH0) == expected, "Original normalization mismatch at " + value);
        }
        println("XDSP_ORIGINAL_NORMALIZATION_PASS " + inputs.size());
    }

    private void replayPopcount(int entry, int end, int randomCases) throws Exception {
        var inputs = new LinkedHashSet<Integer>();
        for (int value = 0; value < 256; value++) {
            inputs.add(value);
            inputs.add(value << 8);
            inputs.add(value | value << 8);
            inputs.add(value | (255 - value) << 8);
        }
        Random rng = new Random(0x9820e);
        for (int i = 0; i < randomCases; i++) {
            inputs.add(rng.nextInt(65536));
        }
        for (int value : inputs) {
            resetRoutine();
            bus.popcountLow = value & 255;
            bus.popcountHigh = value >>> 8;
            runRoutine(entry, end, false, true);
            require(read("R3") == Integer.bitCount(value), "Original two-byte population count mismatch");
            require(read("R1") == 0, "Original population count failed to consume second byte");
        }
        println("XDSP_ORIGINAL_POPCOUNT_PASS " + inputs.size());
    }

    private static void require(boolean valid, String message) {
        if (!valid) {
            throw new IllegalStateException(message);
        }
    }
}
