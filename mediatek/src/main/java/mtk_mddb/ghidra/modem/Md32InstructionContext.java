package mtk_mddb.ghidra.modem;

import java.math.BigInteger;
import java.util.BitSet;
import java.util.HashMap;
import java.util.HashSet;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.ContextChangeException;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Recover non-flowing instruction context before disassembly, independent of entry order. */
public final class Md32InstructionContext {
    private Md32InstructionContext() {}

    public static int apply(Program program, boolean vectorProfile, TaskMonitor monitor)
            throws CancelledException, MemoryAccessException, ContextChangeException {
        var context = program.getProgramContext();
        var selector = context.getRegister("delay2_long_first");
        var secondSelector = context.getRegister("delay2_long_second");
        if (selector == null || secondSelector == null) {
            throw new IllegalArgumentException("Expected modem MD32 delay context");
        }
        var loopEnd = context.getRegister("end_of_loop");
        var loopBack = context.getRegister("loop_back");
        var loopDynamic = context.getRegister("loop_dynamic");
        if (loopEnd == null || loopBack == null || loopDynamic == null) {
            throw new IllegalArgumentException("Expected modem MD32 loop context");
        }
        int changed = 0;
        for (MemoryBlock block : program.getMemory().getBlocks()) {
            if (!block.isExecute() || !block.isInitialized()) {
                continue;
            }
            byte[] data = new byte[Math.toIntExact(block.getSize())];
            if (block.getBytes(block.getStart(), data) != data.length) {
                throw new MemoryAccessException("Short MD32 instruction block");
            }
            // The executable sections are Harvard PMEM instruction streams.
            // Recover boundaries even for opaque VU instructions. Only mark loop
            // endpoints derived from complete structurally aligned instructions.
            var boundaries = new BitSet(data.length);
            for (int offset = 0; offset + 2 <= data.length; offset += instructionWidth(data[offset])) {
                monitor.checkCancelled();
                if (offset + instructionWidth(data[offset]) <= data.length) {
                    boundaries.set(offset);
                }
            }
            var backEdges = new HashMap<Integer, Integer>();
            var ambiguous = new HashSet<Integer>();
            for (int offset = boundaries.nextSetBit(0); offset >= 0; offset = boundaries.nextSetBit(offset + 1)) {
                monitor.checkCancelled();
                if (instructionWidth(data[offset]) != 4) {
                    continue;
                }
                int prefix = (Byte.toUnsignedInt(data[offset]) << 4)
                    | (Byte.toUnsignedInt(data[offset + 1]) >>> 4);
                boolean delayed = prefix == 0x14c || prefix == 0x14e;
                if (!delayed && prefix != 0x1cc && prefix != 0x1ce) {
                    continue;
                }
                if (!vectorProfile && (prefix == 0x14e || prefix == 0x1ce)
                        && (data[offset + 3] & 0xf0) != 0) {
                    continue; // Reserved register-count nibble in MS15E30.
                }
                int end = offset + ((data[offset + 1] & 15) << 8)
                    + Byte.toUnsignedInt(data[offset + 2]);
                int body = offset + 4;
                if (delayed) {
                    if (!boundaries.get(body)) {
                        continue;
                    }
                    body += instructionWidth(data[body]);
                    if (!boundaries.get(body)) {
                        continue;
                    }
                    body += instructionWidth(data[body]);
                }
                if (body > end || !boundaries.get(body) || !boundaries.get(end)) {
                    continue;
                }
                int delta = end - body;
                Integer previous = backEdges.putIfAbsent(end, delta);
                if (previous != null && previous != delta) {
                    ambiguous.add(end);
                }
            }
            for (var edge : backEdges.entrySet()) {
                Address address = block.getStart().add(edge.getKey());
                context.setValue(loopEnd, address, address, BigInteger.ONE);
                context.setValue(loopBack, address, address, BigInteger.valueOf(edge.getValue()));
                if (ambiguous.contains(edge.getKey())) {
                    context.setValue(loopDynamic, address, address, BigInteger.ONE);
                }
            }
            for (int offset = 0; offset + 4 <= data.length; offset += 2) {
                monitor.checkCancelled();
                int halfword = (Byte.toUnsignedInt(data[offset]) << 8)
                    | Byte.toUnsignedInt(data[offset + 1]);
                int second = (Byte.toUnsignedInt(data[offset + 2]) << 8)
                    | Byte.toUnsignedInt(data[offset + 3]);
                int length = delayedInstructionLength(halfword, second, vectorProfile);
                int first = offset + length;
                if (length == 0 || first + 2 > data.length) {
                    continue;
                }
                // Both profiles use the high bit of the first halfword as
                // the length tag. Unknown arithmetic opcodes do not alter
                // instruction width. A candidate inside a different instruction
                // can only set these non-flowing bits at its own address.
                int firstWidth = instructionWidth(data[first]);
                int secondOffset = first + firstWidth;
                if (secondOffset + 2 > data.length) {
                    continue;
                }
                int secondWidth = instructionWidth(data[secondOffset]);
                if (secondOffset + secondWidth > data.length) {
                    continue;
                }
                Address address = block.getStart().add(offset);
                if (firstWidth == 4) {
                    context.setValue(selector, address, address, BigInteger.ONE);
                    changed++;
                }
                if (secondWidth == 4) {
                    context.setValue(secondSelector, address, address, BigInteger.ONE);
                }
            }
        }
        return changed;
    }

    private static int instructionWidth(byte firstByte) {
        return (firstByte & 0x80) != 0 ? 2 : 4;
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
        return prefix == 0x14c || (prefix == 0x14e
            && (vectorProfile || (second & 0xf0) == 0)) ? 4 : 0;
    }
}
