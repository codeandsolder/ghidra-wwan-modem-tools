package mtk_mddb.ghidra.modem;

import java.math.BigInteger;

import ghidra.app.util.PseudoDisassembler;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.InsufficientBytesException;
import ghidra.program.model.lang.UnknownContextException;
import ghidra.program.model.lang.UnknownInstructionException;
import ghidra.program.model.listing.ContextChangeException;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Set non-flowing instruction context for variable-width two-instruction delay slots. */
public final class Md32DelayContext {
    private Md32DelayContext() {}

    public static int apply(Program program, boolean vectorProfile, TaskMonitor monitor)
            throws CancelledException, MemoryAccessException, ContextChangeException {
        var context = program.getProgramContext();
        var selector = context.getRegister("delay2_long_first");
        if (selector == null) {
            throw new IllegalArgumentException("Expected modem MD32 delay context");
        }
        var decoder = new PseudoDisassembler(program);
        int changed = 0;
        for (MemoryBlock block : program.getMemory().getBlocks()) {
            if (!block.isExecute() || !block.isInitialized()) {
                continue;
            }
            byte[] data = new byte[Math.toIntExact(block.getSize())];
            if (block.getBytes(block.getStart(), data) != data.length) {
                throw new MemoryAccessException("Short MD32 instruction block");
            }
            for (int offset = 0; offset + 4 <= data.length; offset += 2) {
                monitor.checkCancelled();
                int halfword = (Byte.toUnsignedInt(data[offset]) << 8)
                    | Byte.toUnsignedInt(data[offset + 1]);
                int second = (Byte.toUnsignedInt(data[offset + 2]) << 8)
                    | Byte.toUnsignedInt(data[offset + 3]);
                int length = delayedInstructionLength(halfword, second, vectorProfile);
                int first = offset + length;
                if (length == 0 || first + 4 > data.length) {
                    continue;
                }
                Address address = block.getStart().add(offset);
                // A possible opcode inside an immediate can only affect this non-flowing
                // bit if the decoder subsequently treats that address as an instruction.
                // Ask the language itself for the width; do not guess at unknown VU opcodes.
                try {
                    var next = decoder.disassemble(block.getStart().add(first));
                    if (next != null && next.getLength() == 4) {
                        context.setValue(selector, address, address, BigInteger.ONE);
                        changed++;
                    }
                } catch (InsufficientBytesException | UnknownInstructionException | UnknownContextException e) {
                    // Unknown first delay instruction: retain the base decoder's limitation.
                    continue;
                }
            }
        }
        return changed;
    }

    private static int delayedInstructionLength(int halfword, int second, boolean vectorProfile) {
        if ((halfword & 0xfff0) == 0xa020) {
            return 2;
        }
        boolean pair = vectorProfile ? (halfword & 0xe000) == 0x2000
            : (halfword & 0xc000) == 0x4000;
        if (pair && (second & 0x7ff0) == 0x2020) {
            return 4;
        }
        int prefix = halfword >>> 4;
        return prefix == 0x14c || prefix == 0x14e ? 4 : 0;
    }
}
