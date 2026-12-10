import java.math.BigInteger;

import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.util.PseudoDisassemblerContext;
import ghidra.app.util.PseudoInstruction;
import ghidra.pcode.exec.PcodeUseropLibrary;
import ghidra.program.model.mem.ByteMemBufferImpl;
import ghidra.pcode.emu.PcodeEmulator;
import ghidra.pcode.exec.AnnotatedPcodeUseropLibrary;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.pcode.PcodeOp;

public class VerifyMtkModemImport extends GhidraScript {
    private static final String DATA_SPACE = "DMEM";
    @Override public void run() throws Exception {
        String group = getScriptArgs()[0];
        boolean scq16 = "SCQ16".equals(group);
        var memory = currentProgram.getMemory();
        var factory = currentProgram.getAddressFactory();
        var pmem = factory.getAddressSpace("PMEM");
        var dmem = factory.getAddressSpace(DATA_SPACE);
        if (!"MTK_MODEM_MD32:LE:32:default".equals(currentProgram.getLanguageID().toString())
                || memory.getBlock("VECTOR_TABLE").isExecute()
                || !memory.getBlock("RESIDENT_CODE").isExecute()
                || !memory.getBlock("OVERLAY_CODE").getStart().equals(
                    pmem.getAddress("RAKE".equals(group) ? 0x5180 : 0x20100))
                || !memory.getBlock("LOCAL_DATA").getStart().equals(dmem.getAddress(0))) {
            throw new IllegalStateException("Incorrect MD32 import layout");
        }
        Address entry = pmem.getAddress(0x80);
        if (!disassemble(entry)
                || !"sethi".equals(getInstructionAt(entry).getMnemonicString())
                || !"or".equals(getInstructionAt(entry.add(4)).getMnemonicString())
                || !"j16".equals(getInstructionAt(entry.add(10)).getMnemonicString())) {
            throw new IllegalStateException("Incorrect normalized instruction bytes");
        }
        if (scq16 && !memory.getBlock("SHARED_DATA").getStart().equals(
                dmem.getAddress(0xa9a00000L))) {
            throw new IllegalStateException("Incorrect SCQ16 shared data");
        }
        if (getSymbolAt(entry) == null) {
            throw new IllegalStateException("Missing reset entry");
        }
        verifyInterruptReturn(pmem.getAddress(0x8c));
        verifyDelayWidths(pmem.getAddress(0x90));
        verifyPairedDelay(pmem.getAddress(0xb8));
        verifyIo(pmem.getAddress(0xd0));
        verifyByteStore(pmem.getAddress(0xdc));
        verifyPairs(pmem.getAddress(0xe0));
        verifyNestedLoops(pmem.getAddress(0x180));
        verifyDelayedLoops(pmem.getAddress(0x1a0));
        verifyAlternativeLoops(pmem.getAddress(0x200));
        verifyLeadingBitsLoop(pmem.getAddress(0x214));
        verifyFieldUpdate(pmem.getAddress(0x220));
        verifyMinMax(pmem.getAddress(0x250));
        verifyRoundOperands(pmem.getAddress(0x268));
        verifyPostModifiedLoads(entry, scq16);
        verifyPostModifiedStores(entry, scq16);
        if ("RAKE".equals(group)) {
            verifyArithmetic(pmem.getAddress(0x100));
            verifyCompilerArithmetic(pmem.getAddress(0x144));
            verifyExtensionAndRotates(pmem.getAddress(0x270));
            verifyScalarFields(entry);
            verifyPackedLanes(entry);
            verifyOrShift(entry);
            verifyCompactOrShift(entry);
            verifyLinkedRead(entry);
        }
        if (scq16) {
            verifyVu(pmem.getAddress(0x100));
            verifyScqScalar(pmem.getAddress(0x10c));
            verifyPackedExponent(pmem.getAddress(0x120));
            verifyOpaqueVector(pmem.getAddress(0x130));
            verifyBitOperations(pmem.getAddress(0x150));
            verifyWaitOperations(pmem.getAddress(0x194));
            verifyVectorPopcount(pmem.getAddress(0x270), pmem.getAddress(0x280));
            verifyVectorTransfers(pmem.getAddress(0x298));
            verifyVectorClear(pmem.getAddress(0x2b0));
            verifyVectorElements(pmem.getAddress(0x2c8));
            verifyVectorAddresses(pmem.getAddress(0x2e8));
        }
        println("MTK_MODEM_IMPORT_OK " + group);
    }

    private static BigInteger unsignedWord(int value) {
        return BigInteger.valueOf(Integer.toUnsignedLong(value));
    }

    private void verifyArithmetic(Address start) throws Exception {
        disassemble(start);
        int[] values = {0, 1, -1, 0x7fffffff, 0x80000000, 0x80000001, 0x12345678};
        // Normal and extended forms, including immediate sign extension and
        // destination aliasing. Expected values are computed as exact integers.
        String[] mnemonics = {"addx", "subx", "addx", "subx", "sdiv", "udiv",
            "add", "sub", "add", "sub", "addx", "subx"};
        for (int i = 0; i < mnemonics.length; i++) {
            var instruction = getInstructionAt(start.add(4L * i));
            if (instruction == null || !mnemonics[i].equals(instruction.getMnemonicString())
                    || instruction.getLength() != 4) {
                throw new IllegalStateException("Incorrect arithmetic decode: " + instruction);
            }
        }
        verifyArithmeticForms(start, values, mnemonics);
        verifyArithmeticChains(start);
        verifyDivision(start, values);
        verifyExceptionalDivision(start);
    }

    private void verifyArithmeticForms(Address start, int[] values, String... mnemonics) throws Exception {
        BigInteger modulus = BigInteger.ONE.shiftLeft(32);
        for (int i : new int[] {0, 1, 2, 3, 6, 7, 8, 9, 10, 11}) {
            boolean subtract = mnemonics[i].startsWith("sub");
            boolean extended = mnemonics[i].endsWith("x");
            for (int lhs : values) {
                for (int rhs : values) {
                    for (int incoming = 0; incoming < 2; incoming++) {
                        int actualRhs = switch (i) {
                            case 2 -> -1;
                            case 3, 8, 9 -> 1;
                            default -> rhs;
                        };
                        BigInteger left = unsignedWord(lhs);
                        BigInteger right = unsignedWord(actualRhs)
                            .add(BigInteger.valueOf(extended ? incoming : 0));
                        BigInteger exact = subtract ? left.subtract(right) : left.add(right);
                        int expectedFlag = subtract ? (exact.signum() < 0 ? 1 : 0)
                            : (exact.compareTo(modulus) >= 0 ? 1 : 0);
                        var emu = new EmulatorHelper(currentProgram);
                        try {
                            emu.writeRegister("r2", left);
                            emu.writeRegister("r3", unsignedWord(rhs));
                            emu.writeRegister("ac", BigInteger.valueOf(incoming));
                            emu.writeRegister(emu.getPCRegister(),
                                BigInteger.valueOf(start.add(4L * i).getOffset()));
                            String destination = switch (i) {
                                case 10 -> "r2";
                                case 11 -> "r3";
                                default -> "r1";
                            };
                            if (!emu.step(monitor)
                                    || emu.readRegister(destination).intValue() != exact.intValue()
                                    || emu.readRegister("ac").intValue() != expectedFlag) {
                                throw new IllegalStateException("Arithmetic result mismatch at form " + i
                                    + " lhs=" + lhs + " rhs=" + actualRhs + " incoming=" + incoming);
                            }
                        } finally {
                            emu.dispose();
                        }
                    }
                }
            }
        }
    }

    private void verifyArithmeticChains(Address start) throws Exception {
        // Verify actual 64-bit chains rather than just isolated flag operations.
        for (boolean subtract : new boolean[] {false, true}) {
            for (long lhs : new long[] {0, 1, -1, 0xffffffffL, Long.MIN_VALUE, Long.MAX_VALUE}) {
                for (long rhs : new long[] {0, 1, -1, 0xffffffffL, Long.MIN_VALUE, Long.MAX_VALUE}) {
                    var emu = new EmulatorHelper(currentProgram);
                    try {
                        emu.writeRegister("r2", unsignedWord((int) lhs));
                        emu.writeRegister("r3", unsignedWord((int) rhs));
                        emu.writeRegister("r4", unsignedWord((int) (lhs >>> 32)));
                        emu.writeRegister("r5", unsignedWord((int) (rhs >>> 32)));
                        emu.writeRegister(emu.getPCRegister(), BigInteger.valueOf(
                            start.add(subtract ? 56 : 48).getOffset()));
                        long expected = subtract ? lhs - rhs : lhs + rhs;
                        if (!emu.step(monitor) || !emu.step(monitor)) {
                            throw new IllegalStateException("Arithmetic chain failed: " + emu.getLastError());
                        }
                        long actual = (emu.readRegister("r4").longValue() << 32)
                            | Integer.toUnsignedLong(emu.readRegister("r1").intValue());
                        if (actual != expected) {
                            throw new IllegalStateException("64-bit arithmetic chain mismatch");
                        }
                    } finally {
                        emu.dispose();
                    }
                }
            }
        }
    }

    private void verifyDivision(Address start, int... values) throws Exception {
        for (boolean signed : new boolean[] {false, true}) {
            for (int numerator : values) {
                for (int divisor : values) {
                    if (divisor == 0 || (signed && numerator == Integer.MIN_VALUE && divisor == -1)) {
                        continue; // Exceptional hardware behavior is still opaque.
                    }
                    var emu = new EmulatorHelper(currentProgram);
                    try {
                        emu.writeRegister("r1", unsignedWord(numerator));
                        emu.writeRegister("r2", unsignedWord(divisor));
                        emu.writeRegister("ac", BigInteger.ONE);
                        emu.writeRegister(emu.getPCRegister(), BigInteger.valueOf(
                            start.add(signed ? 16 : 20).getOffset()));
                        int quotient = signed ? numerator / divisor : Integer.divideUnsigned(numerator, divisor);
                        int remainder = signed ? numerator % divisor : Integer.remainderUnsigned(numerator, divisor);
                        if (!emu.step(monitor) || emu.readRegister("a0l").intValue() != quotient
                                || emu.readRegister("a0h").intValue() != remainder
                                || emu.readRegister("r1").intValue() != numerator
                                || emu.readRegister("r2").intValue() != divisor
                                || emu.readRegister("ac").intValue() != 1) {
                            throw new IllegalStateException("Division result mismatch");
                        }
                    } finally {
                        emu.dispose();
                    }
                }
            }
        }
    }

    public static final class DivisionExceptionProbe extends AnnotatedPcodeUseropLibrary<byte[]> {
        int calls;
        int dividend;
        int divisor;
        int signed;

        @PcodeUserop
        public long division_exception_unknown(int a, int b, byte mode) {
            calls++;
            dividend = a;
            divisor = b;
            signed = mode;
            // Deliberately arbitrary oracle output; this tests dispatch, not
            // the unknown hardware quotient or remainder.
            return 0x1234567887654321L;
        }
    }

    private void verifyExceptionalDivision(Address start) throws Exception {
        var machine = new PcodeEmulator(currentProgram.getLanguage());
        var thread = machine.newThread();
        var probe = new DivisionExceptionProbe();
        for (int[] test : new int[][] {{1, -7, 0}, {0, 7, 0}, {1, Integer.MIN_VALUE, -1}}) {
            thread.getState().setVar(currentProgram.getRegister("r1"), machine.getArithmetic().fromConst(test[1], 4));
            thread.getState().setVar(currentProgram.getRegister("r2"), machine.getArithmetic().fromConst(test[2], 4));
            int previous = probe.calls;
            var instruction = getInstructionAt(start.add(test[0] == 1 ? 16 : 20));
            thread.getExecutor().execute(java.util.Arrays.asList(instruction.getPcode()), probe);
            var result = thread.getState().inspectRegisterValue(currentProgram.getRegister("a0"));
            if (probe.calls != previous + 1 || probe.dividend != test[1] || probe.divisor != test[2]
                    || probe.signed != test[0] || result.getUnsignedValue().longValue() != 0x1234567887654321L) {
                throw new IllegalStateException("Exceptional division lost its operands or opaque result");
            }
        }
    }

    private void verifyCompilerArithmetic(Address start) throws Exception {
        long[] values = {0, 1, -1, 0xffffffffL, Long.MIN_VALUE, Long.MAX_VALUE};
        for (int form = 0; form < 4; form++) {
            Address entry = start.add(form * 12L);
            disassemble(entry);
            for (long lhs : values) {
                for (long rhs : values) {
                    var emu = new EmulatorHelper(currentProgram);
                    try {
                        emu.writeRegister("r3", unsignedWord((int) lhs));
                        emu.writeRegister("r4", unsignedWord((int) (lhs >>> 32)));
                        emu.writeRegister("r5", unsignedWord((int) rhs));
                        emu.writeRegister("r6", unsignedWord((int) (rhs >>> 32)));
                        emu.writeRegister("r15", BigInteger.valueOf(0x40000000L));
                        emu.writeRegister(emu.getPCRegister(), BigInteger.valueOf(entry.getOffset()));
                        long expected = switch (form) {
                            case 0 -> lhs + rhs;
                            case 1 -> lhs - rhs;
                            case 2 -> lhs + 1;
                            default -> lhs - 1;
                        };
                        if (!emu.step(monitor)
                                || emu.readRegister("pc").longValue() != 0x40000000L
                                || ((emu.readRegister("r2").longValue() << 32)
                                    | Integer.toUnsignedLong(emu.readRegister("r1").intValue())) != expected) {
                            throw new IllegalStateException("Vendor-compiled arithmetic return mismatch, form " + form);
                        }
                    } finally {
                        emu.dispose();
                    }
                }
            }
        }
        Address entry = start.add(48);
        disassemble(entry);
        var emu = new EmulatorHelper(currentProgram);
        try {
            emu.writeRegister("r3", unsignedWord(-17));
            emu.writeRegister("r4", unsignedWord(5));
            emu.writeRegister("r15", BigInteger.valueOf(0x40000000L));
            emu.writeRegister(emu.getPCRegister(), BigInteger.valueOf(entry.getOffset()));
            if (!emu.step(monitor) || emu.readRegister("r1").intValue() != -3
                    || emu.readRegister("pc").longValue() != 0x40000000L) {
                throw new IllegalStateException("Vendor-compiled signed quotient return mismatch");
            }
        } finally {
            emu.dispose();
        }
    }

    public static final class ExtendExceptionProbe extends AnnotatedPcodeUseropLibrary<byte[]> {
        int calls;
        int source;
        int width;

        @PcodeUserop
        public int scalar_extend_unknown(int value, int control) {
            calls++;
            source = value;
            width = control;
            return 0x87654321;
        }
    }

    private void verifyExtensionAndRotates(Address start) throws Exception {
        disassemble(start);
        String[] mnemonics = {"xtd", "ror", "rol", "xtd"};
        for (int i = 0; i < mnemonics.length; i++) {
            var instruction = getInstructionAt(start.add(i * 4L));
            if (instruction == null || !mnemonics[i].equals(instruction.getMnemonicString())
                    || instruction.getLength() != 4) {
                throw new IllegalStateException("Incorrect extension/rotate decode at " + start.add(i * 4L));
            }
        }
        int[] words = {0, 1, -1, 0x7fffffff, 0x80000000, 0x81234567, 0x5555aaaa};
        var emu = new EmulatorHelper(currentProgram);
        try {
            for (int word : words) {
                for (int width = 1; width <= 32; width++) {
                    // Independent signed-field reference, including width 32.
                    long mask = (1L << width) - 1;
                    long field = Integer.toUnsignedLong(word) & mask;
                    long sign = 1L << (width - 1);
                    int expected = (int) ((field ^ sign) - sign);
                    verifyScalarResult(emu, start, word, width, "r1", expected);
                }
                for (int count = -33; count <= 65; count++) {
                    verifyScalarResult(emu, start.add(4), word, count, "r2", Integer.rotateRight(word, count));
                    verifyScalarResult(emu, start.add(8), word, count, "r1", Integer.rotateLeft(word, count));
                }
                for (int count : new int[] {Integer.MIN_VALUE, Integer.MAX_VALUE}) {
                    verifyScalarResult(emu, start.add(4), word, count, "r2", Integer.rotateRight(word, count));
                    verifyScalarResult(emu, start.add(8), word, count, "r1", Integer.rotateLeft(word, count));
                }
            }
        } finally {
            emu.dispose();
        }
        verifyExceptionalExtension(start);
    }

    private void verifyScalarResult(EmulatorHelper emu, Address address, int word, int control,
            String destination, int expected) throws Exception {
        emu.writeRegister("r1", unsignedWord(word));
        emu.writeRegister("r2", unsignedWord(control));
        emu.writeRegister(emu.getPCRegister(), BigInteger.valueOf(address.getOffset()));
        if (!emu.step(monitor) || emu.readRegister(destination).intValue() != expected) {
            throw new IllegalStateException("Scalar arithmetic mismatch at " + address
                + " source=" + word + " control=" + control);
        }
    }

    private void verifyExceptionalExtension(Address start) throws Exception {
        var machine = new PcodeEmulator(currentProgram.getLanguage());
        var thread = machine.newThread();
        var probe = new ExtendExceptionProbe();
        var source = currentProgram.getRegister("r1");
        var control = currentProgram.getRegister("r2");
        for (int[] test : new int[][] {{0, 0}, {0, 33}, {0, -1}, {12, 0}}) {
            thread.getState().setVar(source, machine.getArithmetic().fromConst(0x12345678, 4));
            thread.getState().setVar(control, machine.getArithmetic().fromConst(test[1], 4));
            int previous = probe.calls;
            var instruction = getInstructionAt(start.add(test[0]));
            thread.getExecutor().execute(java.util.Arrays.asList(instruction.getPcode()), probe);
            var result = thread.getState().inspectRegisterValue(source);
            if (probe.calls != previous + 1 || probe.source != 0x12345678 || probe.width != test[1]
                    || result.getUnsignedValue().intValue() != 0x87654321) {
                throw new IllegalStateException("Unknown extension width lost source/control/result");
            }
        }
    }

    private void verifyDelayWidths(Address base) throws Exception {
        int[] firstWidths = {2, 2, 4, 4};
        int[] secondWidths = {2, 4, 2, 4};
        for (int i = 0; i < firstWidths.length; i++) {
            Address start = base.add(0x10L * i);
            disassemble(start);
            var first = getInstructionAt(start.add(2));
            var second = getInstructionAt(start.add(2L + firstWidths[i]));
            if (first == null || second == null || !first.isInDelaySlot()
                    || !second.isInDelaySlot() || first.getLength() != firstWidths[i]
                    || second.getLength() != secondWidths[i]) {
                throw new IllegalStateException("Incorrect MD32 delayed return at " + start);
            }
        }
    }

    private void verifyPairedDelay(Address start) throws Exception {
        disassemble(start);
        var first = getInstructionAt(start.add(2));
        var second = getInstructionAt(start.add(6));
        if (first == null || second == null || first.getLength() != 4 || second.getLength() != 2
                || !first.isInDelaySlot() || !second.isInDelaySlot()) {
            throw new IllegalStateException("Incorrect native pair as first delay instruction");
        }
    }

    private void verifyByteStore(Address start) throws Exception {
        disassemble(start);
        var insn = getInstructionAt(start);
        var r1 = currentProgram.getRegister("r1");
        for (var op : insn.getPcode()) {
            if (op.getOpcode() == PcodeOp.STORE && op.getInput(2).getSize() == 1
                    && op.getInput(2).getAddress().equals(r1.getAddress())) {
                return;
            }
        }
        throw new IllegalStateException("MD32 byte store did not read the low register byte");
    }

    private void verifyIo(Address start) throws Exception {
        disassemble(start);
        var read = getInstructionAt(start.add(4));
        var bit = getInstructionAt(start.add(8));
        var write = getInstructionAt(start.add(10));
        if (read == null || bit == null || write == null
                || !"ior16".equals(read.getMnemonicString())
                || !"bset16".equals(bit.getMnemonicString().replace("_", ""))
                || !"iow16".equals(write.getMnemonicString().replace("_", ""))
                || !bit.isInDelaySlot() || !write.isInDelaySlot()) {
            throw new IllegalStateException("Incorrect compact I/O decoding");
        }
        // Verify the 3-bit register fields, not just opcode names.
        if (!"r6".equals(read.getDefaultOperandRepresentation(0))
                || !"r6".equals(write.getDefaultOperandRepresentation(0))) {
            throw new IllegalStateException("Incorrect compact I/O operand mapping");
        }
    }

    private void verifyPairs(Address start) throws Exception {
        disassemble(start);
        var pair = getInstructionAt(start);
        if (pair == null || pair.getLength() != 4 || !pair.toString().contains("||")) {
            throw new IllegalStateException("Incorrect native MD32 pair decoding");
        }
        var old = currentProgram.getRegister("old_r1");
        boolean storeOldValue = false;
        for (var op : pair.getPcode()) {
            if (op.getOpcode() == PcodeOp.STORE && op.getInput(2).isRegister()
                    && op.getInput(2).getAddress().equals(old.getAddress())) {
                storeOldValue = true;
            }
        }
        if (!storeOldValue) {
            throw new IllegalStateException("MD32 pair store used the newly written register");
        }
        Address branch = start.add(8);
        disassemble(branch);
        var relative = getInstructionAt(branch);
        if (relative.getLength() != 4 || relative.getFlows().length != 1
                || !relative.getFlows()[0].equals(branch.add(6))) {
            throw new IllegalStateException("MD32 pair-relative target was not pair-based");
        }
        Address delayed = start.add(16);
        disassemble(delayed);
        var first = getInstructionAt(delayed.add(4));
        var second = getInstructionAt(delayed.add(8));
        if (first == null || second == null || !first.isInDelaySlot()
                || !second.isInDelaySlot() || first.getLength() != 4 || second.getLength() != 4) {
            throw new IllegalStateException("Incorrect paired delayed return");
        }
    }

    private void verifyVu(Address start) throws Exception {
        disassemble(start);
        var read = getInstructionAt(start);
        var write = getInstructionAt(start.add(4));
        var pair = getInstructionAt(start.add(8));
        if (read == null || write == null || pair == null
                || !"vread".equals(read.getMnemonicString())
                || !"vwrite".equals(write.getMnemonicString())
                || !"r1".equals(read.getDefaultOperandRepresentation(0))
                || !"r7".equals(write.getDefaultOperandRepresentation(2))
                || read.getScalar(1).getUnsignedValue() != 2
                || read.getScalar(2).getUnsignedValue() != 15
                || write.getScalar(0).getUnsignedValue() != 6
                || write.getScalar(1).getUnsignedValue() != 1
                || !pair.toString().contains("bset16") || !pair.toString().contains("j16")) {
            throw new IllegalStateException("Incorrect SCQ16 vector-register or high ALU class decode");
        }
    }
    private void verifyScqScalar(Address start) throws Exception {
        disassemble(start);
        var half = getInstructionAt(start);
        var word = getInstructionAt(start.add(4));
        var unsigned = getInstructionAt(start.add(8));
        var signed = getInstructionAt(start.add(12));
        if (half == null || word == null || unsigned == null || signed == null
                || !"addsh".equals(half.getMnemonicString())
                || !"addsh".equals(word.getMnemonicString())
                || half.getScalar(3).getUnsignedValue() != 1
                || word.getScalar(3).getUnsignedValue() != 2
                || !"fxtu".equals(unsigned.getMnemonicString())
                || !"fxts".equals(signed.getMnemonicString())
                || unsigned.getScalar(2).getUnsignedValue() != 1
                || unsigned.getScalar(3).getUnsignedValue() != 16
                || signed.getScalar(2).getUnsignedValue() != 5
                || signed.getScalar(3).getUnsignedValue() != 10) {
            throw new IllegalStateException("Incorrect SCQ16 scalar extension decoding");
        }
    }

    private void verifyPackedExponent(Address start) throws Exception {
        disassemble(start);
        // Model the sign/exponent packing used by the firmware's fixed-to-float
        // routine. Test both signs and the complete five-bit exponent field.
        for (long sign : new long[] {0, 0x8000}) {
            for (long exponent = 0; exponent < 32; exponent++) {
                var emu = new EmulatorHelper(currentProgram);
                try {
                    emu.writeRegister("r1", BigInteger.valueOf(sign | 0x123));
                    emu.writeRegister("r7", BigInteger.valueOf(exponent));
                    emu.writeRegister(emu.getPCRegister(), BigInteger.valueOf(start.getOffset()));
                    if (!emu.step(monitor) || !emu.step(monitor)) {
                        throw new IllegalStateException("SCQ16 packing emulator: " + emu.getLastError());
                    }
                    int expected = (short) (sign | (exponent << 10) | 0x123);
                    if (emu.readRegister("r1").intValue() != expected) {
                        throw new IllegalStateException("Incorrect packed exponent/sign extension");
                    }
                } finally {
                    emu.dispose();
                }
            }
        }
    }

    private void verifyOpaqueVector(Address start) throws Exception {
        disassemble(start);
        var operation = getInstructionAt(start.add(4));
        var read = getInstructionAt(start.add(8));
        var delayed = getInstructionAt(start.add(14));
        var second = getInstructionAt(start.add(18));
        if (operation == null || operation.getLength() != 4
                || !"vop_unknown".equals(operation.getMnemonicString())
                || read == null || !"vread".equals(read.getMnemonicString())
                || delayed == null || delayed.getLength() != 4 || !delayed.isInDelaySlot()
                || second == null || !second.isInDelaySlot()) {
            throw new IllegalStateException("SCQ16 opaque vector operation lost scalar flow or delay width");
        }
        for (var op : operation.getPcode()) {
            if (op.getOpcode() == PcodeOp.CALLOTHER && op.getInput(1).isConstant()
                    && op.getInput(1).getOffset() == 0x40000044L) {
                return;
            }
        }
        throw new IllegalStateException("SCQ16 opaque operation did not retain the original instruction word");
    }

    private void verifyBitOperations(Address start) throws Exception {
        disassemble(start);
        for (int bit : new int[] {0, 5, 16, 31}) {
            for (int input : new int[] {0, -1, 0x55aa55aa}) {
                for (int operation = 0; operation < 8; operation++) {
                    if (operation >= 4 && bit != 31) {
                        continue; // immediate test uses bit 31
                    }
                    var emu = new EmulatorHelper(currentProgram);
                    try {
                        emu.writeRegister("r1", BigInteger.valueOf(Integer.toUnsignedLong(input)));
                        emu.writeRegister("r7", BigInteger.valueOf(bit));
                        emu.writeRegister(emu.getPCRegister(),
                            BigInteger.valueOf(start.add(operation * 4L).getOffset()));
                        if (!emu.step(monitor)) {
                            throw new IllegalStateException("MD32 bit emulator: " + emu.getLastError());
                        }
                        int mask = 1 << bit;
                        int expected = switch (operation % 4) {
                            case 0 -> input | mask;
                            case 1 -> input & ~mask;
                            case 2 -> input ^ mask;
                            default -> (input & mask) == 0 ? 0 : 1;
                        };
                        if (emu.readRegister("r1").intValue() != expected) {
                            throw new IllegalStateException("Incorrect MD32 bit operation " + operation);
                        }
                    } finally {
                        emu.dispose();
                    }
                }
            }
        }
    }

    private void verifyLoopEdge(Address end, Address start) {
        var instruction = getInstructionAt(end);
        if (instruction == null || !java.util.Arrays.asList(instruction.getFlows()).contains(start)) {
            throw new IllegalStateException("Missing hardware loop edge " + end + " -> " + start);
        }
    }

    private void executeLoop(Address entry, int middleCount, int... expected) throws Exception {
        var emu = new EmulatorHelper(currentProgram);
        try {
            for (String register : new String[] {"r1", "r2", "r3", "r4", "r5",
                    "ls0", "le0", "lc0", "ls1", "le1", "lc1", "ls2", "le2", "lc2"}) {
                emu.writeRegister(register, BigInteger.ZERO);
            }
            emu.writeRegister("r6", BigInteger.valueOf(middleCount));
            emu.writeRegister("r15", BigInteger.valueOf(0x40000000L));
            emu.writeRegister(emu.getPCRegister(), BigInteger.valueOf(entry.getOffset()));
            for (int step = 0; step < 200
                    && emu.readRegister("pc").longValue() != 0x40000000L; step++) {
                if (!emu.step(monitor)) {
                    throw new IllegalStateException("Loop emulator: " + emu.getLastError());
                }
            }
            if (emu.readRegister("pc").longValue() != 0x40000000L) {
                throw new IllegalStateException("Loop did not return");
            }
            for (int i = 0; i < expected.length; i++) {
                if (emu.readRegister("r" + (i + 1)).intValue() != expected[i]) {
                    throw new IllegalStateException("Incorrect loop iteration count in r" + (i + 1));
                }
            }
        } finally {
            emu.dispose();
        }
    }

    private void verifyNestedLoops(Address start) throws Exception {
        // Decode the endpoint first, as happens for alternate entry paths.
        // The loop edge must be present even before decoding its setup.
        disassemble(start.add(16));
        verifyLoopEdge(start.add(16), start.add(4));
        disassemble(start);
        verifyLoopEdge(start.add(12), start.add(12));
        verifyLoopEdge(start.add(14), start.add(8));
        verifyLoopEdge(start.add(16), start.add(4));
        for (int middleCount : new int[] {1, 2, 5}) {
            executeLoop(start, middleCount, 8 * middleCount, 2 * middleCount, 2);
        }
    }

    private void verifyAlternativeLoops(Address start) throws Exception {
        // Enter through either setup; the shared endpoint must choose the
        // active loop's body rather than the other setup's body.
        disassemble(start.add(16));
        disassemble(start);
        disassemble(start.add(8));
        executeLoop(start, 0, 2, 2, 2);
        executeLoop(start.add(8), 0, 6, 3, 3);
    }

    private void verifyLeadingBitsLoop(Address entry) throws Exception {
        disassemble(entry);
        verifyLoopEdge(entry.add(6), entry.add(4));
        for (int run = 1; run <= 32; run++) {
            int value = 0;
            if (run < 32) {
                value = 1 << (31 - run);
            }
            executeLoop(entry, value, 3, run);
            executeLoop(entry, ~value, 3, run);
        }
    }

    private void verifyDelayedLoops(Address start) throws Exception {
        for (int i = 0; i < 4; i++) {
            Address entry = start.add(i * 0x18L);
            int firstWidth = (i & 2) != 0 ? 4 : 2;
            int secondWidth = (i & 1) != 0 ? 4 : 2;
            Address body = entry.add(4 + firstWidth + secondWidth);
            disassemble(body.add(2));
            verifyLoopEdge(body.add(2), body);
            disassemble(entry);
            var first = getInstructionAt(entry.add(4));
            var second = getInstructionAt(entry.add(4 + firstWidth));
            if (first == null || second == null || !first.isInDelaySlot() || !second.isInDelaySlot()
                    || first.getLength() != firstWidth || second.getLength() != secondWidth) {
                throw new IllegalStateException("Incorrect loop delay width at " + entry);
            }
            verifyLoopEdge(body.add(2), body);
            executeLoop(entry, 0, 3, 3, 0, 1, 1);
        }
    }

    private void verifyInterruptReturn(Address start) throws Exception {
        disassemble(start);
        var emu = new EmulatorHelper(currentProgram);
        try {
            emu.writeRegister("ipc", BigInteger.valueOf(0x80));
            emu.writeRegister("isr", BigInteger.valueOf(0xa507));
            emu.writeRegister("sr", BigInteger.ZERO);
            emu.writeRegister(emu.getPCRegister(), BigInteger.valueOf(start.getOffset()));
            if (!emu.step(monitor)
                    || emu.readRegister("pc").intValue() != 0x80
                    || emu.readRegister("sr").intValue() != 0xa507) {
                throw new IllegalStateException("RTI did not restore saved interrupt PC and status");
            }
        } finally {
            emu.dispose();
        }
    }

    private void verifyWaitOperations(Address start) throws Exception {
        disassemble(start);
        var sync = getInstructionAt(start);
        var wait = getInstructionAt(start.add(4));
        var end = getInstructionAt(start.add(8));
        if (sync == null || wait == null || end == null
                || !"vsync".equals(sync.getMnemonicString()) || !"wait".equals(wait.getMnemonicString())
                || !sync.getFallThrough().equals(start.add(4)) || !wait.getFallThrough().equals(start.add(8))) {
            throw new IllegalStateException("SCQ16 wait operation lost resume control flow");
        }
    }

    private PcodeOp[] decodeScalar(Address address, int word, int bytes) throws Exception {
        return decodeScalar(address, word, bytes, false);
    }

    private PcodeOp[] decodeScalar(Address address, int word, int bytes, boolean vectorProfile) throws Exception {
        byte[] instruction = new byte[8];
        for (int i = 0; i < bytes; i++) {
            instruction[i] = (byte) (word >>> (8 * (bytes - 1 - i)));
        }
        var context = new PseudoDisassemblerContext(currentProgram.getProgramContext());
        context.flowStart(address);
        context.setValue(context.getBaseContextRegister(), BigInteger.ZERO);
        if (vectorProfile) {
            context.setValue(currentProgram.getRegister("scq16"), BigInteger.ONE);
        }
        var language = currentProgram.getLanguage();
        var buffer = new ByteMemBufferImpl(address, instruction, language.isBigEndian());
        return new PseudoInstruction(currentProgram, address, language.parse(buffer, context, false),
            buffer, context).getPcode();
    }

    private void verifyScalarFields(Address address) throws Exception {
        var machine = new PcodeEmulator(currentProgram.getLanguage());
        var thread = machine.newThread();
        var dst = currentProgram.getRegister("r1");
        var src = currentProgram.getRegister("r2");
        // The vendor compiler's independently folded matrix confirmed all
        // controls with these inputs, including zero and crossing widths.
        int[][] inputs = {{0x81234567, 0x89abcdef}, {-1, 0x12345678}, {1, Integer.MIN_VALUE}};
        for (int width = 0; width < 32; width++) {
            for (int position = 0; position < 32; position++) {
                monitor.checkCancelled();
                var unsigned = decodeScalar(address, 0x20200021 | width << 14 | position << 9, 4);
                var signed = decodeScalar(address, 0x20200121 | width << 14 | position << 9, 4);
                var insert = decodeScalar(address, 0x20100021 | width << 13 | position << 8, 4);
                var immediate = decodeScalar(address, 0x20400ff1 | width << 17 | position << 12, 4);
                for (int[] input : inputs) {
                    int old = input[0];
                    int value = input[1];
                    long bits = 0;
                    long mask = 0;
                    boolean valid = width + position <= 32;
                    if (valid) {
                        for (int bit = 0; bit < width; bit++) {
                            bits |= (long) ((value >>> (position + bit)) & 1) << bit;
                            mask |= 1L << (position + bit);
                        }
                    }
                    int expectedSigned = (int) bits;
                    if (valid && width > 0 && (bits & (1L << (width - 1))) != 0) {
                        expectedSigned -= (int) (1L << width);
                    } else if (width == 0 && position > 0) {
                        expectedSigned = -((value >>> (position - 1)) & 1);
                    }
                    int expectedInsert = old;
                    int expectedImmediate = old;
                    if (valid) {
                        for (int bit = 0; bit < width; bit++) {
                            int target = 1 << (position + bit);
                            expectedInsert = (value & (1 << bit)) != 0
                                ? expectedInsert | target : expectedInsert & ~target;
                        }
                        expectedImmediate = (old & ~(int) mask)
                            | (int) ((0xffL << position) & mask);
                    }
                    PcodeOp[][] operations = {unsigned, signed, insert, immediate};
                    int[] expected = {(int) bits, expectedSigned, expectedInsert, expectedImmediate};
                    for (int op = 0; op < operations.length; op++) {
                        thread.getState().setVar(dst, machine.getArithmetic().fromConst(old, 4));
                        thread.getState().setVar(src, machine.getArithmetic().fromConst(value, 4));
                        thread.getExecutor().execute(java.util.Arrays.asList(operations[op]), PcodeUseropLibrary.nil());
                        int actual = thread.getState().inspectRegisterValue(dst).getUnsignedValue().intValue();
                        if (actual != expected[op]) {
                            throw new IllegalStateException("Field result mismatch: operation " + op
                                + " width " + width + " position " + position);
                        }
                    }
                }
            }
        }
        println("MD32_FIELD_MATRIX_PASS 12288");
    }

    private static int laneExtremum(int lhs, int rhs, boolean maximum) {
        short lowA = (short) lhs;
        short lowB = (short) rhs;
        short highA = (short) (lhs >>> 16);
        short highB = (short) (rhs >>> 16);
        int low = maximum ? Math.max(lowA, lowB) : Math.min(lowA, lowB);
        int high = maximum ? Math.max(highA, highB) : Math.min(highA, highB);
        return (high << 16) | (low & 0xffff);
    }

    private void verifyPackedLanes(Address address) throws Exception {
        var machine = new PcodeEmulator(currentProgram.getLanguage());
        var thread = machine.newThread();
        int[] values = {0, -1, 0x80007fff, 0x7fff8000, 0xffff0001, 0x0001ffff};
        for (boolean maximum : new boolean[] {false, true}) {
            for (int destination : new int[] {1, 2, 3, 0}) {
                int reg = destination == 0 ? 1 : destination;
                int word = destination == 0 ? (maximum ? 0xc621 : 0xc721)
                    : (maximum ? 0x20005210 : 0x20007210) | destination;
                var operations = decodeScalar(address, word, destination == 0 ? 2 : 4);
                for (int lhs : values) {
                    for (int rhs : values) {
                        thread.getState().setVar(currentProgram.getRegister("r1"),
                            machine.getArithmetic().fromConst(lhs, 4));
                        thread.getState().setVar(currentProgram.getRegister("r2"),
                            machine.getArithmetic().fromConst(rhs, 4));
                        thread.getExecutor().execute(java.util.Arrays.asList(operations), PcodeUseropLibrary.nil());
                        int actual = thread.getState().inspectRegisterValue(currentProgram.getRegister("r" + reg))
                            .getUnsignedValue().intValue();
                        if (actual != laneExtremum(lhs, rhs, maximum)) {
                            throw new IllegalStateException("Packed signed lane min/max mismatch");
                        }
                    }
                }
            }
        }
        println("MD32_PACKED_LANES_PASS");
    }

    private void verifyOrShift(Address address) throws Exception {
        var machine = new PcodeEmulator(currentProgram.getLanguage());
        var thread = machine.newThread();
        var left = currentProgram.getRegister("r1");
        var right = currentProgram.getRegister("r2");
        int[][] inputs = {{0x81234567, 0x76543210}, {0, -1}, {-1, 0}, {0x55555555, 0xaaaaaaaa}};
        for (int shift = 0; shift < 32; shift++) {
            for (int destination : new int[] {1, 2, 3}) {
                var operations = decodeScalar(address, 0x20020210 | shift << 12 | destination, 4);
                for (int[] input : inputs) {
                    thread.getState().setVar(left, machine.getArithmetic().fromConst(input[0], 4));
                    thread.getState().setVar(right, machine.getArithmetic().fromConst(input[1], 4));
                    thread.getExecutor().execute(java.util.Arrays.asList(operations), PcodeUseropLibrary.nil());
                    int actual = thread.getState().inspectRegisterValue(currentProgram.getRegister("r" + destination))
                        .getUnsignedValue().intValue();
                    if (actual != (input[0] | (input[1] << shift))) {
                        throw new IllegalStateException("Shifted OR mismatch");
                    }
                }
            }
        }
        println("MD32_OR_SHIFT_PASS");
    }

    public static final class ScalarMemoryProbe extends AnnotatedPcodeUseropLibrary<byte[]> {
        int calls;
        int original;
        int loaded;
        int updated;

        @PcodeUserop
        public int post_load_alias_unknown(int base, int value, int next) {
            calls++;
            original = base;
            loaded = value;
            updated = next;
            // Deliberately unrelated result: validate opaque dispatch,
            // not unverified silicon writeback priority.
            return 0x76543210;
        }

        @PcodeUserop
        public int linked_read_unknown(int address) {
            calls++;
            original = address;
            return 0x89abcdef;
        }
    }

    private record PostLoadForm(int fullPrefix, int compactPrefix, int scale, int result) {
        int compact(int destination, int base, int displacement) {
            int immediate = (displacement / scale) & 7;
            if (scale == 4) {
                return compactPrefix | immediate << 7 | (base - 1) << 4 | destination;
            }
            return compactPrefix | immediate << 6 | (base - 1) << 3 | (destination - 1);
        }

        int wide(int destination, int base, int displacement) {
            return fullPrefix | (displacement & 0xfff) << 8 | destination << 4 | base;
        }
    }

    private void verifyPostModifiedLoads(Address address, boolean vectorProfile) throws Exception {
        var machine = new PcodeEmulator(currentProgram.getLanguage());
        var thread = machine.newThread();
        var state = thread.getState();
        var memory = currentProgram.getAddressFactory().getAddressSpace(DATA_SPACE);
        var original = memory.getAddress(0x1234);
        state.setInt(original, 0x80fedcba);
        var forms = new PostLoadForm[] {
            new PostLoadForm(0x06800000, 0xfe00, 1, 0xba),
            new PostLoadForm(0x06900000, 0xee00, 2, 0xdcba),
            new PostLoadForm(0x06a00000, 0xfc00, 1, (byte) 0xba),
            new PostLoadForm(0x06b00000, 0xec00, 2, (short) 0xdcba),
            new PostLoadForm(0x06c00000, 0xb000, 4, 0x80fedcba)
        };
        var probe = new ScalarMemoryProbe();
        for (var form : forms) {
            for (int base : new int[] {1, 2, 8}) {
                for (int destination : new int[] {1, 2, 8}) {
                    for (int offset : new int[] {-4, -1, 0, 3}) {
                        monitor.checkCancelled();
                        int displacement = offset * form.scale();
                        for (boolean compact : new boolean[] {false, true}) {
                            int word = form.wide(destination, base, displacement);
                            int bytes = 4;
                            if (compact) {
                                word = form.compact(destination, base, displacement);
                                bytes = 2;
                            }
                            var baseRegister = currentProgram.getRegister("r" + base);
                            var resultRegister = currentProgram.getRegister("r" + destination);
                            state.setVar(resultRegister, machine.getArithmetic().fromConst(0xdeadbeef, 4));
                            state.setVar(baseRegister, machine.getArithmetic().fromConst(original.getOffset(), 4));
                            int before = probe.calls;
                            var pcode = decodeScalar(address, word, bytes, vectorProfile);
                            thread.getExecutor().execute(java.util.Arrays.asList(pcode), probe);
                            int result = state.inspectRegisterValue(resultRegister).getUnsignedValue().intValue();
                            int next = (int) original.getOffset() + displacement;
                            if (base == destination) {
                                if (probe.calls != before + 1 || probe.original != original.getOffset()
                                        || probe.loaded != form.result() || probe.updated != next
                                        || result != 0x76543210) {
                                    throw new IllegalStateException("Aliased post-load lost original pointer or data");
                                }
                            } else if (probe.calls != before || result != form.result()
                                    || state.inspectRegisterValue(baseRegister).getUnsignedValue().intValue() != next) {
                                throw new IllegalStateException("Post-modified load result or pointer mismatch");
                            }
                            if (state.inspectInt(original) != 0x80fedcba) {
                                throw new IllegalStateException("Post-modified load changed memory");
                            }
                        }
                    }
                }
            }
        }
        // Vendor assembled mv16 r3,#0 | lw16 r1,(r2+=#4).
        int pair = vectorProfile ? 0x2c01b091 : 0x4c01b091;
        state.setVar(currentProgram.getRegister("r2"), machine.getArithmetic().fromConst(original.getOffset(), 4));
        state.setVar(currentProgram.getRegister("r3"), machine.getArithmetic().fromConst(99, 4));
        thread.getExecutor().execute(java.util.Arrays.asList(decodeScalar(address, pair, 4, vectorProfile)),
            PcodeUseropLibrary.nil());
        if (state.inspectRegisterValue(currentProgram.getRegister("r1")).getUnsignedValue().intValue() != 0x80fedcba
                || state.inspectRegisterValue(currentProgram.getRegister("r2")).getUnsignedValue().intValue() != 0x1238
                || state.inspectRegisterValue(currentProgram.getRegister("r3")).getUnsignedValue().intValue() != 0) {
            throw new IllegalStateException("Paired post-modified load lost a slot result");
        }
        println("MD32_POST_LOAD_PASS");
    }

    private record PostStoreForm(int fullPrefix, int compactPrefix, int size) {
        int compact(int source, int base, int offset) {
            int immediate = (offset / size) & 7;
            if (size == 4) {
                return compactPrefix | immediate << 7 | (base - 1) << 4 | source;
            }
            return compactPrefix | immediate << 7 | source << 3 | (base - 1);
        }

        int wide(int source, int base, int offset) {
            return fullPrefix | (offset & 0xfff) << 8 | source << 4 | base;
        }
    }

    private void verifyPostModifiedStores(Address address, boolean vectorProfile) throws Exception {
        var machine = new PcodeEmulator(currentProgram.getLanguage());
        var thread = machine.newThread();
        var state = thread.getState();
        var memory = currentProgram.getAddressFactory().getAddressSpace(DATA_SPACE);
        var original = memory.getAddress(0x1234);
        var forms = new PostStoreForm[] {
            new PostStoreForm(0x06d00000, 0xf800, 1),
            new PostStoreForm(0x06e00000, 0xe800, 2),
            new PostStoreForm(0x06f00000, 0xb400, 4)
        };
        for (var form : forms) {
            for (int base : new int[] {1, 2, 8}) {
                for (int source : new int[] {1, 2, 8}) {
                    for (int step : new int[] {-4, -1, 0, 3}) {
                        monitor.checkCancelled();
                        int offset = step * form.size();
                        for (boolean compact : new boolean[] {false, true}) {
                            int word = form.wide(source, base, offset);
                            int bytes = 4;
                            if (compact) {
                                word = form.compact(source, base, offset);
                                bytes = 2;
                            }
                            var baseRegister = currentProgram.getRegister("r" + base);
                            var sourceRegister = currentProgram.getRegister("r" + source);
                            state.setInt(original, 0x11223344);
                            state.setVar(sourceRegister, machine.getArithmetic().fromConst(0x80fedcba, 4));
                            state.setVar(baseRegister, machine.getArithmetic().fromConst(original.getOffset(), 4));
                            int value = 0x80fedcba;
                            if (base == source) {
                                value = (int) original.getOffset();
                            }
                            thread.getExecutor().execute(java.util.Arrays.asList(
                                decodeScalar(address, word, bytes, vectorProfile)), PcodeUseropLibrary.nil());
                            int expected = 0x11223344;
                            // Independent byte-level reference also checks
                            // the untouched bytes of narrow stores.
                            for (int b = 0; b < form.size(); b++) {
                                int mask = 0xff << (8 * b);
                                expected = (expected & ~mask) | (value & mask);
                            }
                            if (state.inspectInt(original) != expected
                                    || state.inspectRegisterValue(baseRegister).getUnsignedValue().intValue()
                                        != (int) original.getOffset() + offset) {
                                throw new IllegalStateException("Post-modified store data or pointer mismatch");
                            }
                            if (source != base && state.inspectRegisterValue(sourceRegister).getUnsignedValue()
                                    .intValue() != value) {
                                throw new IllegalStateException("Post-modified store changed source");
                            }
                        }
                    }
                }
            }
        }
        println("MD32_POST_STORE_PASS");
    }

    private void verifyCompactOrShift(Address address) throws Exception {
        var machine = new PcodeEmulator(currentProgram.getLanguage());
        var thread = machine.newThread();
        var state = thread.getState();
        int[][] inputs = {{0x81234567, 0x76543210}, {0, -1}, {0x55555555, 0xaaaaaaaa}};
        for (int destination = 1; destination <= 8; destination++) {
            for (int source = 1; source <= 8; source++) {
                for (int shift = 0; shift < 16; shift++) {
                    monitor.checkCancelled();
                    int word = 0xd000 | shift << 6 | (source - 1) << 3 | (destination - 1);
                    var operations = decodeScalar(address, word, 2);
                    var dst = currentProgram.getRegister("r" + destination);
                    var src = currentProgram.getRegister("r" + source);
                    for (int[] input : inputs) {
                        int left = input[0];
                        if (destination == source) {
                            left = input[1];
                        }
                        state.setVar(dst, machine.getArithmetic().fromConst(input[0], 4));
                        state.setVar(src, machine.getArithmetic().fromConst(input[1], 4));
                        thread.getExecutor().execute(java.util.Arrays.asList(operations), PcodeUseropLibrary.nil());
                        int actual = state.inspectRegisterValue(dst).getUnsignedValue().intValue();
                        if (actual != (left | (input[1] << shift))) {
                            throw new IllegalStateException("Compact shifted OR mismatch");
                        }
                    }
                }
            }
        }
        // Vendor assembled osl16 r1,r2,#7 | sw16 r1,#0(r3).
        // The store consumes the pre-pair r1 value, not the new ALU result.
        var location = currentProgram.getAddressFactory().getAddressSpace(DATA_SPACE).getAddress(0x1234);
        state.setVar(currentProgram.getRegister("r1"), machine.getArithmetic().fromConst(0x81234567, 4));
        state.setVar(currentProgram.getRegister("r2"), machine.getArithmetic().fromConst(0x76543210, 4));
        state.setVar(currentProgram.getRegister("r3"), machine.getArithmetic().fromConst(location.getOffset(), 4));
        thread.getExecutor().execute(java.util.Arrays.asList(decodeScalar(address, 0x68e42c21, 4)), PcodeUseropLibrary.nil());
        if (state.inspectInt(location) != 0x81234567
                || state.inspectRegisterValue(currentProgram.getRegister("r1")).getUnsignedValue().intValue()
                    != 0xab3b4d67) {
            throw new IllegalStateException("Paired OSL did not preserve original store source");
        }
        println("MD32_COMPACT_OR_SHIFT_PASS");
    }

    private void verifyLinkedRead(Address address) throws Exception {
        var machine = new PcodeEmulator(currentProgram.getLanguage());
        var thread = machine.newThread();
        var state = thread.getState();
        var probe = new ScalarMemoryProbe();
        for (int destination : new int[] {1, 2, 15}) {
            for (int base : new int[] {1, 2, 15}) {
                var out = currentProgram.getRegister("r" + destination);
                var pointer = currentProgram.getRegister("r" + base);
                state.setVar(out, machine.getArithmetic().fromConst(0xdeadbeef, 4));
                state.setVar(pointer, machine.getArithmetic().fromConst(0x12345678, 4));
                int before = probe.calls;
                var operations = decodeScalar(address, 0x07000000 | destination << 4 | base, 4);
                thread.getExecutor().execute(java.util.Arrays.asList(operations), probe);
                if (probe.calls != before + 1 || probe.original != 0x12345678
                        || state.inspectRegisterValue(out).getUnsignedValue().intValue() != 0x89abcdef) {
                    throw new IllegalStateException("Linked read lost input or destination");
                }
            }
        }
        println("MD32_LINKED_READ_PASS");
    }

    private void verifyFieldUpdate(Address start) throws Exception {
        disassemble(start);
        int[] widths = {1, 4, 6, 7, 8, 10, 16, 16, 24, 31, 31, 16};
        int[] starts = {6, 16, 0, 8, 24, 22, 0, 16, 8, 0, 1, 8};
        int[] values = {0, -1, 0x12345678, 0x89abcdef, Integer.MIN_VALUE, Integer.MAX_VALUE};
        for (int i = 0; i < widths.length; i++) {
            for (int dst : values) {
                for (int src : values) {
                    var emu = new EmulatorHelper(currentProgram);
                    try {
                        emu.writeRegister("r1", BigInteger.valueOf(Integer.toUnsignedLong(dst)));
                        emu.writeRegister("r6", BigInteger.valueOf(Integer.toUnsignedLong(src)));
                        emu.writeRegister(emu.getPCRegister(), BigInteger.valueOf(start.add(4L * i).getOffset()));
                        // Independent bit-by-bit reference, including register aliasing.
                        int input = i == widths.length - 1 ? dst : src;
                        int expected = dst;
                        for (int bit = 0; bit < widths[i]; bit++) {
                            int mask = 1 << (starts[i] + bit);
                            expected = (input & (1 << bit)) != 0 ? expected | mask : expected & ~mask;
                        }
                        if (!emu.step(monitor) || emu.readRegister("r1").intValue() != expected) {
                            throw new IllegalStateException("Incorrect field update at " + start.add(4L * i));
                        }
                    } finally {
                        emu.dispose();
                    }
                }
            }
        }
    }

    private void verifyMinMax(Address start) throws Exception {
        disassemble(start);
        int[] values = {Integer.MIN_VALUE, -32768, -1, 0, 1, 32767, Integer.MAX_VALUE};
        for (int i = 0; i < 6; i++) {
            for (int lhs : values) {
                for (int rhs : values) {
                    var emu = new EmulatorHelper(currentProgram);
                    try {
                        emu.writeRegister("r6", BigInteger.valueOf(Integer.toUnsignedLong(lhs)));
                        emu.writeRegister("r7", BigInteger.valueOf(Integer.toUnsignedLong(rhs)));
                        emu.writeRegister(emu.getPCRegister(), BigInteger.valueOf(start.add(4L * i).getOffset()));
                        String dst = new String[] {"r1", "r6", "r7"}[i % 3];
                        int expected = i < 3 ? Math.max(lhs, rhs) : Math.min(lhs, rhs);
                        if (!emu.step(monitor) || emu.readRegister(dst).intValue() != expected) {
                            throw new IllegalStateException("Incorrect signed min/max at " + start.add(4L * i));
                        }
                    } finally {
                        emu.dispose();
                    }
                }
            }
        }
    }

    private void verifyRoundOperands(Address start) throws Exception {
        disassemble(start);
        for (int i = 0; i < 2; i++) {
            Address address = start.add(4L * i);
            var insn = getInstructionAt(address);
            if (insn == null || !insn.getMnemonicString().equals(i == 0 ? "rnds" : "rndu")
                    || !address.add(4).equals(insn.getFallThrough())) {
                throw new IllegalStateException("Rounding operation lost scalar flow");
            }
            var reg = currentProgram.getRegister(i == 0 ? "r8" : "r1");
            boolean found = false;
            for (var op : insn.getPcode()) {
                if (op.getOpcode() == PcodeOp.CALLOTHER && op.getInput(1).getAddress().equals(reg.getAddress())
                        && op.getInput(2).getOffset() == (i == 0 ? 0x20f : 0x20d)
                        && op.getInput(3).getOffset() == (i == 0 ? 1 : 0)
                        && op.getOutput().getAddress().equals(reg.getAddress())) {
                    found = true;
                }
            }
            if (!found) {
                throw new IllegalStateException("Rounding operation lost source/control/result");
            }
        }
    }

    /** Test backing state for the explicitly decoded logical register interface.
     *  This is not a silicon emulator: unsupported operations fail closed. */
    public static final class VectorState extends AnnotatedPcodeUseropLibrary<byte[]> {
        final int[][] registers = new int[16][16];
        int fallback;
        int[] transfer;
        final int[] vrf = new int[4096];
        record Element(int format, int slot, int index) {}
        final java.util.Map<Element, Integer> elements = new java.util.HashMap<>();

        @PcodeUserop
        public int vu_read(int bank, int index) {
            return registers[bank][index];
        }

        @PcodeUserop
        public void vu_write(int bank, int index, int value) {
            registers[bank][index] = value;
        }

        @PcodeUserop
        public int vu_mask_count_unknown(int mask, int count, int control) {
            fallback++;
            return 0x12345678;
        }

        @PcodeUserop
        public void vu_vrf_write(int index, int value) {
            vrf[index] = value;
        }

        @PcodeUserop
        public int vu_element_read(int format, int slot, int index) {
            return elements.get(new Element(format, slot, index));
        }

        @PcodeUserop
        public void vu_element_write(int format, int slot, int index, int value) {
            elements.put(new Element(format, slot, index), value);
        }

        @PcodeUserop
        public void vu_indexed_load_unknown(int stream, int count, int addressA, int addressB,
                int control, int pointerA, int pointerB) {
            transfer = new int[] {0x92, stream, count, addressA, addressB, control, pointerA, pointerB};
        }

        @PcodeUserop
        public void vu_indexed_store_unknown(int stream, int count, int addressA, int addressB,
                int control, int pointerA, int pointerB) {
            transfer = new int[] {0x93, stream, count, addressA, addressB, control, pointerA, pointerB};
        }

        @PcodeUserop
        public void vu_transfer_unknown(int count, int addressA, int addressB,
                int control, int pointerA, int pointerB) {
            transfer = new int[] {0xfc, count, addressA, addressB, control, pointerA, pointerB};
        }

        @PcodeUserop
        public void vu_load_unknown(int opcode, int stream, int count, int address,
                int control, int pointer) {
            transfer = new int[] {opcode, stream, count, address, control, pointer};
        }

        @PcodeUserop
        public void vu_store_unknown(int opcode, int stream, int count, int address,
                int control, int pointer) {
            transfer = new int[] {opcode, stream, count, address, control, pointer};
        }
    }

    private void verifyVectorPopcount(Address start, Address stock) throws Exception {
        disassemble(start);
        disassemble(stock);
        var machine = new PcodeEmulator(currentProgram.getLanguage());
        var thread = machine.newThread();
        var state = new VectorState();
        // Each bitmap has a distinct pattern. Compare against an independent
        // bit-by-bit count, including partial words and the entire 256 bits.
        for (int bank = 10; bank <= 11; bank++) {
            for (int index = 0; index < 16; index++) {
                state.registers[bank][index] = 0x13579bdf * (index + 1) ^ (bank << index);
            }
        }
        for (int mask = 0; mask < 4; mask++) {
            var instruction = getInstructionAt(start.add(mask * 4L));
            if (instruction == null || !"vpopcnt".equals(instruction.getMnemonicString())) {
                throw new IllegalStateException("Incorrect vector population-count decode");
            }
            for (int length = 1; length <= 256; length++) {
                state.registers[6][mask + 1] = length;
                state.registers[0][mask + 8] = -1;
                int expected = 0;
                for (int bit = 0; bit < length; bit++) {
                    int word = state.registers[10 + mask / 2][mask % 2 * 8 + bit / 32];
                    expected += (word >>> (bit % 32)) & 1;
                }
                thread.getExecutor().execute(java.util.Arrays.asList(instruction.getPcode()), state);
                if (state.registers[0][mask + 8] != expected || state.fallback != 0) {
                    throw new IllegalStateException("Incorrect mask population count");
                }
            }
            for (int control : new int[] {0, 257, 0x10000020}) {
                int previous = state.fallback;
                state.registers[6][mask + 1] = control;
                thread.getExecutor().execute(java.util.Arrays.asList(instruction.getPcode()), state);
                if (state.fallback != previous + 1 || state.registers[0][mask + 8] != 0x12345678) {
                    throw new IllegalStateException("Unsupported count mode did not remain opaque");
                }
            }
            state.fallback = 0;
        }
        // Execute actual scalar setup + vector count + result read together.
        var scalar = currentProgram.getRegister("r3");
        var result = currentProgram.getRegister("r1");
        for (int word : new int[] {0, -1, 0x80000000, 0x12345678, 0xaaaaaaaa}) {
            thread.getState().setVar(scalar, machine.getArithmetic().fromConst(word, 4));
            for (int offset : new int[] {0, 2, 6, 10, 14}) {
                var instruction = getInstructionAt(stock.add(offset));
                thread.getExecutor().execute(java.util.Arrays.asList(instruction.getPcode()), state);
            }
            var value = thread.getState().inspectRegisterValue(result).getUnsignedValue();
            if (value.intValue() != Integer.bitCount(word)) {
                throw new IllegalStateException("Stock bitmap count did not produce the scalar result");
            }
        }
    }

    private void verifyVectorTransfers(Address start) throws Exception {
        disassemble(start);
        var machine = new PcodeEmulator(currentProgram.getLanguage());
        var thread = machine.newThread();
        var state = new VectorState();
        for (int i = 0; i < 4; i++) {
            int opcode = new int[] {0x82, 0x83, 0x8a, 0x8b}[i];
            int stream = 31 - i;
            int count = 7 - i;
            int address = 6 - i;
            state.registers[6][count] = 0x50000020 + i;
            state.registers[8][address] = 0x39000000 + i * 32;
            var instruction = getInstructionAt(start.add(i * 4L));
            if (instruction == null || !instruction.getMnemonicString().equals(
                    ((opcode & 1) == 0 ? "vload" : "vstore") + Integer.toHexString(opcode))) {
                throw new IllegalStateException("Incorrect vector transfer decode");
            }
            thread.getExecutor().execute(java.util.Arrays.asList(instruction.getPcode()), state);
            int[] expected = {opcode, stream, count, address,
                state.registers[6][count], state.registers[8][address]};
            if (!java.util.Arrays.equals(state.transfer, expected)) {
                throw new IllegalStateException("Vector transfer lost register selectors or control values");
            }
        }
    }

    private void verifyVectorClear(Address start) throws Exception {
        disassemble(start);
        var machine = new PcodeEmulator(currentProgram.getLanguage());
        var thread = machine.newThread();
        var state = new VectorState();
        int[][] cases = {{0, 1}, {3, 128}, {2, 256}, {24, 1024}, {0, 2048}, {31, 128}};
        for (int i = 0; i < cases.length; i++) {
            for (int index = 0; index < state.vrf.length; index++) {
                state.vrf[index] = index + 1;
            }
            var instruction = getInstructionAt(start.add(i * 4L));
            if (instruction == null || !"vzero".equals(instruction.getMnemonicString())) {
                throw new IllegalStateException("Incorrect vector clear decode");
            }
            thread.getExecutor().execute(java.util.Arrays.asList(instruction.getPcode()), state);
            int begin = cases[i][0] * 128;
            int end = begin + cases[i][1];
            for (int index = 0; index < state.vrf.length; index++) {
                int expected = index >= begin && index < end ? 0 : index + 1;
                if (state.vrf[index] != expected) {
                    throw new IllegalStateException("Vector clear corrupted element " + index);
                }
            }
        }
    }

    private void verifyVectorElements(Address start) throws Exception {
        disassemble(start);
        var machine = new PcodeEmulator(currentProgram.getLanguage());
        var thread = machine.newThread();
        var state = new VectorState();

        // Distinct formats remain separate until their physical relationship is known.
        var c1Direct = new VectorState.Element(0xc1, 5, 7);
        var wordDirect = new VectorState.Element(0x41, 30, 31);
        for (int value : new int[] {0, 0x80000000, -1, 0x12345678, 0x87654321}) {
            state.elements.put(c1Direct, value);
            state.registers[0][3] = 0x10203040;
            executeVector(thread, state, start, "vget_c1");
            if (state.registers[1][3] != value || state.registers[0][3] != 0x10203040) {
                throw new IllegalStateException("Bank 1 element read selected the wrong scalar register");
            }

            // Write a different value and verify only the selected logical element changes.
            state.registers[1][3] = ~value;
            state.elements.put(new VectorState.Element(0xc1, 5, 8), 0x11223344);
            executeVector(thread, state, start.add(4), "vput_c1");
            if (state.elements.get(c1Direct) != ~value
                    || state.elements.get(new VectorState.Element(0xc1, 5, 8)) != 0x11223344) {
                throw new IllegalStateException("Scalar to vector move changed the wrong element");
            }

            // Index and destination alias. Read the original index before overwriting it.
            int index = 97;
            state.registers[1][1] = index;
            state.elements.put(new VectorState.Element(0xc1, 7, index), value);
            executeVector(thread, state, start.add(8), "vgetx_c1");
            if (state.registers[1][1] != value) {
                throw new IllegalStateException("Indirect move lost the original aliased index");
            }
            // Index and scalar source alias too, with an index outside the five-bit immediate field.
            state.registers[0][0] = 63;
            executeVector(thread, state, start.add(12), "vputx_c1");
            if (state.elements.get(new VectorState.Element(0xc1, 7, 63)) != 63) {
                throw new IllegalStateException("Indirect move truncated the scalar index or source");
            }

            state.elements.put(wordDirect, value);
            state.registers[0][15] = 0x11223344;
            executeVector(thread, state, start.add(16), "vget_41");
            if (state.registers[2][15] != value || state.registers[0][15] != 0x11223344) {
                throw new IllegalStateException("Bank 2 element read selected the wrong scalar register");
            }
            state.registers[2][15] = ~value;
            executeVector(thread, state, start.add(20), "vput_41");
            if (state.elements.get(wordDirect) != ~value) {
                throw new IllegalStateException("Bank 2 element write lost its scalar source");
            }

            // Different index and value banks; use full 32-bit index data, not a truncated selector.
            state.registers[1][15] = 0x12345678;
            var indirect = new VectorState.Element(0x41, 31, 0x12345678);
            state.elements.put(indirect, value);
            executeVector(thread, state, start.add(24), "vgetx_41");
            if (state.registers[2][14] != value) {
                throw new IllegalStateException("Bank 2 indirect read lost its index");
            }
            state.registers[2][14] = ~value;
            executeVector(thread, state, start.add(28), "vputx_41");
            if (state.elements.get(indirect) != ~value
                    || state.registers[1][15] != 0x12345678) {
                throw new IllegalStateException("Bank 2 indirect write changed index state or wrong element");
            }
        }
    }

    private void executeVector(ghidra.pcode.emu.PcodeThread<byte[]> thread, VectorState state,
            Address address, String mnemonic) throws Exception {
        var instruction = getInstructionAt(address);
        if (instruction == null || !mnemonic.equals(instruction.getMnemonicString())) {
            throw new IllegalStateException("Incorrect vector decode at " + address);
        }
        thread.getExecutor().execute(java.util.Arrays.asList(instruction.getPcode()), state);
    }

    private void verifyVectorAddresses(Address start) throws Exception {
        disassemble(start);
        var machine = new PcodeEmulator(currentProgram.getLanguage());
        var thread = machine.newThread();
        var state = new VectorState();
        for (int i = 0; i < 8; i++) {
            state.registers[8][i] = 0xa0000000 + i * 0x1004;
            state.registers[6][i] = 0x20000000 + i * 17;
        }
        var original = state.registers[8].clone();
        executeVector(thread, state, start, "vmovaddr");
        executeVector(thread, state, start.add(4), "vmovaddr");
        original[0] = original[1];
        original[7] = original[6];
        if (!java.util.Arrays.equals(original, state.registers[8])) {
            throw new IllegalStateException("Address copies lost descriptor bits or changed unrelated registers");
        }

        executeVector(thread, state, start.add(8), "vload92");
        int[] load = {0x92, 31, 7, 7, 6, 0x20000077, original[7], original[6]};
        if (!java.util.Arrays.equals(load, state.transfer)) {
            throw new IllegalStateException("Two-address load lost operands or copied descriptor");
        }
        executeVector(thread, state, start.add(12), "vstore93");
        int[] store = {0x93, 28, 5, 6, 1, 0x20000055, original[6], original[1]};
        if (!java.util.Arrays.equals(store, state.transfer)) {
            throw new IllegalStateException("Two-address store lost operands");
        }
        executeVector(thread, state, start.add(16), "vtransferfc");
        int[] transfer = {0xfc, 6, 3, 4, 0x20000066, original[3], original[4]};
        if (!java.util.Arrays.equals(transfer, state.transfer)) {
            throw new IllegalStateException("Two-address transfer lost count or either address");
        }
    }

}
