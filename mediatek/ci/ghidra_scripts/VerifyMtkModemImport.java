import java.math.BigInteger;

import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.pcode.PcodeOp;

public class VerifyMtkModemImport extends GhidraScript {
    @Override public void run() throws Exception {
        String group = getScriptArgs()[0];
        var memory = currentProgram.getMemory();
        var factory = currentProgram.getAddressFactory();
        var pmem = factory.getAddressSpace("PMEM");
        var dmem = factory.getAddressSpace("DMEM");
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
        if ("SCQ16".equals(group) && !memory.getBlock("SHARED_DATA").getStart().equals(
                dmem.getAddress(0xa9a00000L))) {
            throw new IllegalStateException("Incorrect SCQ16 shared data");
        }
        if (getSymbolAt(entry) == null) {
            throw new IllegalStateException("Missing reset entry");
        }
        verifyDelayWidths(pmem.getAddress(0x90));
        verifyPairedDelay(pmem.getAddress(0xb8));
        verifyIo(pmem.getAddress(0xd0));
        verifyByteStore(pmem.getAddress(0xdc));
        verifyPairs(pmem.getAddress(0xe0));
        if ("SCQ16".equals(group)) {
            verifyVu(pmem.getAddress(0x100));
            verifyScqScalar(pmem.getAddress(0x10c));
            verifyPackedExponent(pmem.getAddress(0x120));
            verifyOpaqueVector(pmem.getAddress(0x130));
            verifyBitOperations(pmem.getAddress(0x150));
        }
        println("MTK_MODEM_IMPORT_OK " + group);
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
                    && op.getInput(1).getOffset() == 0x400000d0L) {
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

}
