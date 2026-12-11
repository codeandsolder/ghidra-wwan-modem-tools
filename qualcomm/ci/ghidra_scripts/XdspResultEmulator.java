import java.math.BigInteger;

import ghidra.pcode.emu.PcodeEmulator;
import ghidra.pcode.emu.PcodeThread;
import ghidra.pcode.exec.AnnotatedPcodeUseropLibrary;
import ghidra.pcode.exec.PcodeUseropLibrary;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;

/** Result-only fixture emulator. Condition effects are deliberately ignored;
 * independent condition/dataflow tests exercise both preservation and updates.
 */
public final class XdspResultEmulator {
    public static final class ResultBus extends AnnotatedPcodeUseropLibrary<byte[]> {
        @PcodeUserop
        public long xdsp_condition_scalar(long previous, int opcode, int left, int right, int result) {
            return previous;
        }
    }

    private static final class Machine extends PcodeEmulator {
        Machine(Language language) {
            super(language);
        }

        @Override
        protected PcodeUseropLibrary<byte[]> createUseropLibrary() {
            return new ResultBus();
        }
    }

    private final Program program;
    private final PcodeEmulator machine;
    private final PcodeThread<byte[]> thread;

    public XdspResultEmulator(Program program) throws Exception {
        this.program = program;
        machine = new Machine(program.getLanguage());
        long length = program.getMaxAddress().subtract(program.getMinAddress()) + 1;
        if (length <= 0 || length > 1024 * 1024) {
            throw new IllegalArgumentException("Invalid XDSP result fixture extent");
        }
        byte[] bytes = new byte[(int) length];
        if (program.getMemory().getBytes(program.getMinAddress(), bytes) != bytes.length) {
            throw new IllegalArgumentException("Truncated XDSP result fixture");
        }
        machine.getSharedState().setConcrete(program.getMinAddress(), bytes);
        thread = machine.newThread();
        writeRegister("COND_STATE", 0);
    }

    public Register getPCRegister() {
        return program.getLanguage().getProgramCounter();
    }

    public void writeRegister(String name, long value) {
        writeRegister(program.getRegister(name), value);
    }

    public void writeRegister(Register register, long value) {
        if (register.equals(getPCRegister())) {
            thread.overrideCounter(program.getAddressFactory().getDefaultAddressSpace().getAddress(value));
            thread.overrideContextWithDefault();
        } else {
            thread.getState().setVar(register, machine.getArithmetic().fromConst(value, register.getMinimumByteSize()));
        }
    }

    public BigInteger readRegister(String name) {
        return thread.getState().inspectRegisterValue(program.getRegister(name)).getUnsignedValue();
    }

    public Address getExecutionAddress() {
        return thread.getCounter();
    }

    public void step(TaskMonitor monitor) throws Exception {
        monitor.checkCancelled();
        thread.stepInstruction();
    }
}
