package mtk_mddb.ghidra.gnss;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import ghidra.program.model.address.AddressFactory;
import ghidra.program.model.lang.Register;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;

/** Instruction-local P-code memory address evidence, independent of mnemonic formatting. */
public final class GnssMemoryAccess {
    public enum AddressKind { ABSOLUTE, PAGE_RELATIVE, DYNAMIC }

    public record Access(String space, boolean write, AddressKind kind, long wordOffset, int bytes) {}

    // Affine expression in the runtime PAGE register. Non-affine addresses remain dynamic.
    private record Expression(long scale, long constant) {
        boolean fits(int bytes) {
            return bytes > 0 && bytes <= 4 && scale >= 0 && constant >= 0
                && scale * 255 + constant <= mask(bytes);
        }
    }

    private GnssMemoryAccess() {}

    public static List<Access> analyze(PcodeOp[] ops, AddressFactory factory, Register page) {
        var accesses = new ArrayList<Access>();
        List<Map<Varnode, Expression>> states = propagate(ops, factory, page);
        for (int i = 0; i < ops.length; i++) {
            Map<Varnode, Expression> values = states.get(i);
            if (values == null) {
                continue;
            }
            PcodeOp op = ops[i];
            int opcode = op.getOpcode();
            if (opcode == PcodeOp.LOAD || opcode == PcodeOp.STORE) {
                var space = factory.getAddressSpace((int) op.getInput(0).getOffset());
                if (space != null && ("DATA".equals(space.getName()) || "CODE".equals(space.getName()))) {
                    Expression address = value(op.getInput(1), values, page);
                    boolean write = opcode == PcodeOp.STORE;
                    int bytes = write ? op.getInput(2).getSize() : op.getOutput().getSize();
                    AddressKind kind = AddressKind.DYNAMIC;
                    long offset = -1;
                    if (address != null && address.scale() == 0) {
                        kind = AddressKind.ABSOLUTE;
                        offset = address.constant();
                    } else if (address != null && "DATA".equals(space.getName())
                            && address.scale() == 256 && address.constant() < 256) {
                        kind = AddressKind.PAGE_RELATIVE;
                        offset = address.constant();
                    }
                    accesses.add(new Access(space.getName(), write, kind, offset, bytes));
                }
            }
        }
        return List.copyOf(accesses);
    }

    // Meet identical expressions across all reachable instruction-local P-code paths.
    // Unknown values are absent from the map; joining a new path only removes facts.
    private static List<Map<Varnode, Expression>> propagate(PcodeOp[] ops, AddressFactory factory,
            Register page) {
        List<Map<Varnode, Expression>> states = new ArrayList<>();
        for (int i = 0; i < ops.length; i++) {
            states.add(null);
        }
        if (ops.length == 0) {
            return states;
        }
        states.set(0, Map.of());
        var queue = new ArrayDeque<Integer>();
        queue.add(0);
        Varnode pageNode = new Varnode(page.getAddress(), page.getMinimumByteSize());
        while (!queue.isEmpty()) {
            int index = queue.removeFirst();
            var values = new HashMap<>(states.get(index));
            PcodeOp op = ops[index];
            if (op.getOpcode() == PcodeOp.STORE) {
                var space = factory.getAddressSpace((int) op.getInput(0).getOffset());
                if (space != null && space.isRegisterSpace()) {
                    values.clear();
                }
            }
            Varnode output = op.getOutput();
            if (output != null) {
                Expression expression = evaluate(op, values, page);
                values.keySet().removeIf(output::intersects);
                if (output.isRegister() && output.intersects(pageNode)) {
                    values.clear();
                }
                if (output.isUnique() && expression != null) {
                    values.put(output, expression);
                }
            }
            int opcode = op.getOpcode();
            if (opcode == PcodeOp.BRANCH || opcode == PcodeOp.CBRANCH) {
                Varnode target = op.getInput(0);
                if (target.isConstant()) {
                    merge(states, queue, index + (int) target.getOffset(), values);
                }
            }
            if (opcode != PcodeOp.BRANCH && opcode != PcodeOp.BRANCHIND
                    && opcode != PcodeOp.RETURN) {
                merge(states, queue, index + 1, values);
            }
        }
        return states;
    }

    private static void merge(List<Map<Varnode, Expression>> states, ArrayDeque<Integer> queue,
            int index, Map<Varnode, Expression> incoming) {
        if (index < 0 || index >= states.size()) {
            return;
        }
        var previous = states.get(index);
        if (previous == null) {
            states.set(index, Map.copyOf(incoming));
            queue.add(index);
            return;
        }
        var joined = new HashMap<>(previous);
        joined.entrySet().removeIf(entry -> !entry.getValue().equals(incoming.get(entry.getKey())));
        if (!joined.equals(previous)) {
            states.set(index, Map.copyOf(joined));
            queue.add(index);
        }
    }

    private static long mask(int bytes) {
        return (1L << (8 * bytes)) - 1;
    }

    private static Expression value(Varnode node, Map<Varnode, Expression> values, Register page) {
        if (node.getSize() > 4) {
            return null;
        }
        if (node.isConstant()) {
            return new Expression(0, node.getOffset() & mask(node.getSize()));
        }
        if (node.isRegister() && node.getAddress().equals(page.getAddress())
                && node.getSize() == page.getMinimumByteSize()) {
            return new Expression(1, 0);
        }
        return values.get(node);
    }

    private static Expression evaluate(PcodeOp op, Map<Varnode, Expression> values, Register page) {
        int bytes = op.getOutput().getSize();
        if (bytes > 4 || op.getNumInputs() == 0) {
            return null;
        }
        Expression a = value(op.getInput(0), values, page);
        if (a == null) {
            return null;
        }
        int opcode = op.getOpcode();
        if (opcode == PcodeOp.COPY || opcode == PcodeOp.INT_ZEXT) {
            return a.fits(bytes) ? a : null;
        }
        if (op.getNumInputs() != 2) {
            return null;
        }
        Expression b = value(op.getInput(1), values, page);
        if (b == null) {
            return null;
        }
        Expression result = switch (opcode) {
            case PcodeOp.INT_ADD -> new Expression(a.scale() + b.scale(), a.constant() + b.constant());
            case PcodeOp.INT_SUB -> new Expression(a.scale() - b.scale(), a.constant() - b.constant());
            case PcodeOp.INT_LEFT -> b.scale() == 0 && b.constant() < 32
                ? new Expression(a.scale() << b.constant(), a.constant() << b.constant()) : null;
            case PcodeOp.INT_OR -> a.scale() == 0 && b.scale() == 0
                ? new Expression(0, a.constant() | b.constant()) : null;
            case PcodeOp.INT_AND -> a.scale() == 0 && b.scale() == 0
                ? new Expression(0, a.constant() & b.constant()) : null;
            default -> null;
        };
        if (result == null) {
            return null;
        }
        if (result.scale() == 0) {
            return new Expression(0, result.constant() & mask(bytes));
        }
        return result.fits(bytes) ? result : null;
    }
}
