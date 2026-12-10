import ghidra.app.script.GhidraScript;

public class VerifyDbmdxImport extends GhidraScript {
    @Override public void run() throws Exception {
        var pm = currentProgram.getAddressFactory().getAddressSpace("PMEM");
        var dm = currentProgram.getAddressFactory().getAddressSpace("DMEM");
        var mem = currentProgram.getMemory();
        var entry = pm.getAddress(0x100, true);
        var data = dm.getAddress(0x100, true);
        var highData = dm.getAddress(0x0501c000, true);
        var vector = pm.getAddress(0, true);
        if (pm.getAddressableUnitSize() != 2 || dm.getAddressableUnitSize() != 2
                || mem.getBlocks().length != 4
                || Short.toUnsignedInt(mem.getShort(entry)) != 0x1234
                || Short.toUnsignedInt(mem.getShort(entry.add(2))) != 0x0e00
                || Short.toUnsignedInt(mem.getShort(data)) != 0xbeef
                || Short.toUnsignedInt(mem.getShort(highData)) != 0x41
                || mem.getBlock(highData).getSize() != 6
                || mem.getBlock(entry).isExecute()
                || mem.getBlock(entry).isWrite()
                || !mem.getBlock(data).isWrite()
                || getInstructionAt(vector) != null) {
            throw new IllegalStateException("DBMDx word memory or permissions mismatch");
        }
        var references = currentProgram.getReferenceManager().getReferencesFrom(vector);
        if (references.length != 1 || !references[0].getToAddress().equals(entry)) {
            throw new IllegalStateException("DBMDx reset reference mismatch");
        }
        // Decode the reset instruction explicitly; the remainder is still data-only.
        var decoded = new ghidra.app.util.PseudoDisassembler(currentProgram).disassemble(vector);
        if (!"br".equals(decoded.getMnemonicString()) || decoded.getLength() != 4
                || decoded.getFlows().length != 1 || !decoded.getFlows()[0].equals(entry)) {
            throw new IllegalStateException("DBMDx reset branch decoder mismatch: " + decoded);
        }
        var decoder = new ghidra.app.util.PseudoDisassembler(currentProgram);
        verifyFlow(decoder, pm.getAddress(0x103, true), entry, false, 8);
        verifyFlow(decoder, pm.getAddress(0x107, true), entry, true, 8);
        verifyFlow(decoder, pm.getAddress(0x10b, true), entry, true, 4);
        var ret = decoder.disassemble(pm.getAddress(0x10d, true));
        if (!ret.getFlowType().isTerminal() || ret.getLength() != 2) {
            throw new IllegalStateException("DBMDx return decoder mismatch: " + ret);
        }
        var io = decoder.disassemble(pm.getAddress(0x112, true));
        var direct = decoder.disassemble(pm.getAddress(0x114, true));
        if (!"read_io".equals(io.getMnemonicString()) || io.getLength() != 4
                || !"read_direct".equals(direct.getMnemonicString()) || direct.getLength() != 8) {
            throw new IllegalStateException("DBMDx access decoder mismatch");
        }
        var dataRefs = currentProgram.getReferenceManager().getReferencesFrom(pm.getAddress(0x114, true));
        if (dataRefs.length != 1 || !dataRefs[0].getToAddress().equals(data)
                || !dataRefs[0].getReferenceType().isRead()) {
            throw new IllegalStateException("DBMDx direct data reference mismatch");
        }
        verifyDelayedBranch(decoder, pm.getAddress(0x118, true), entry, "br_rel_cond", 6);
        verifyDelayedBranch(decoder, pm.getAddress(0x11b, true), entry, "br_abs_delayed", 8);
        verifyArithmetic(decoder, pm.getAddress(0x11f, true), "extract_bits", 4, 1, 9, 8, 13);
        verifyArithmetic(decoder, pm.getAddress(0x121, true), "shift_bits", 4, 3, 9, 14);
        verifyArithmetic(decoder, pm.getAddress(0x123, true), "shift_bits", 4, 0, 8, 0xffff);
        verifyArithmetic(decoder, pm.getAddress(0x125, true), "and_imm", 8, 0, 0, 0xff003fffL);
        verifyArithmetic(decoder, pm.getAddress(0x129, true), "or_imm", 8, 0, 0, 0x40000000L);
        verifyArithmetic(decoder, pm.getAddress(0x12d, true), "clear_imm", 8, 0, 6, 0x0800);
        verifyArithmetic(decoder, pm.getAddress(0x131, true), "read_slot", 2, 0x171);
        verifyArithmetic(decoder, pm.getAddress(0x132, true), "write_slot_ext", 4, 0x171, 9);
        verifyArithmetic(decoder, pm.getAddress(0x134, true), "write_slot", 2, 0x212);
        verifyArithmetic(decoder, pm.getAddress(0x135, true), "clear_imm16", 4, 8, 0x3fff);
        verifyArithmetic(decoder, pm.getAddress(0x137, true), "mov_sel", 2, 8, 16);
        verifyArithmetic(decoder, pm.getAddress(0x138, true), "push_sel", 2, 8);
        verifyArithmetic(decoder, pm.getAddress(0x139, true), "pop_sel", 2, 8);
        verifyArithmetic(decoder, pm.getAddress(0x13a, true), "imm16_sel", 4, 8, 0x1234);
        verifyArithmetic(decoder, pm.getAddress(0x13c, true), "cmp_imm32", 8, 0x07a0, 254);
        verifyArithmetic(decoder, pm.getAddress(0x140, true), "merge_reg", 4, 1, 2, 1);
        println("DBMDX_MAP_FIXTURE_PASS");
    }

    private void verifyArithmetic(ghidra.app.util.PseudoDisassembler decoder,
                                  ghidra.program.model.address.Address source,
                                  String mnemonic, int length, long... values) throws Exception {
        var instruction = decoder.disassemble(source);
        if (!mnemonic.equals(instruction.getMnemonicString()) || instruction.getLength() != length
                || instruction.getNumOperands() != values.length) {
            throw new IllegalStateException("DBMDx arithmetic decode mismatch: " + instruction);
        }
        for (int i = 0; i < values.length; i++) {
            var operands = instruction.getOpObjects(i);
            if (operands.length != 1
                    || !(operands[0] instanceof ghidra.program.model.scalar.Scalar scalar)
                    || scalar.getUnsignedValue() != values[i]) {
                throw new IllegalStateException("DBMDx arithmetic operand mismatch: " + instruction
                    + " operand " + i + " " + java.util.Arrays.toString(operands));
            }
        }
    }

    private void verifyDelayedBranch(ghidra.app.util.PseudoDisassembler decoder,
                                     ghidra.program.model.address.Address source,
                                     ghidra.program.model.address.Address target,
                                     String mnemonic, int length) throws Exception {
        var instruction = decoder.disassemble(source);
        var operands = instruction.getOpObjects(1);
        if (!mnemonic.equals(instruction.getMnemonicString()) || instruction.getLength() != length
                || operands.length != 1
                || !(operands[0] instanceof ghidra.program.model.address.Address addr
                        && addr.equals(target)
                    || operands[0] instanceof ghidra.program.model.scalar.Scalar scalar
                        && scalar.getUnsignedValue() == target.getAddressableWordOffset())) {
            throw new IllegalStateException("DBMDx delayed branch mismatch: " + instruction
                + " " + java.util.Arrays.toString(operands));
        }
    }

    private void verifyFlow(ghidra.app.util.PseudoDisassembler decoder,
                            ghidra.program.model.address.Address source,
                            ghidra.program.model.address.Address target,
                            boolean call, int length) throws Exception {
        var instruction = decoder.disassemble(source);
        if (instruction.getLength() != length || instruction.getFlows().length != 1
                || !instruction.getFlows()[0].equals(target)
                || instruction.getFlowType().isCall() != call
                || instruction.getFlowType().isJump() == call) {
            throw new IllegalStateException("DBMDx flow mismatch: " + instruction);
        }
    }
}
