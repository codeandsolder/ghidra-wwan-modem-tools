package mtk_mddb.core;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Cross-build-corroborated TL3 arithmetic and short variable-address operands.
 * A candidate index is not a disassembly: program words can also be operands.
 * Numeric selectors deliberately preserve the unresolved register aliases.
 */
public final class DbmdxArithmetic {
    public enum Operation { EXTRACT, SHIFT, AND, OR, CLEAR }
    public record Arithmetic(long sourceWord, Operation operation, int instructionWords,
                             int sourceSelector, int destinationSelector, Long immediate,
                             Integer startBit, Integer width, Integer shift) {}
    public enum VariableOperation { SHORT_READ, SHORT_WRITE, LONG_WRITE }
    public record VariableAccess(long sourceWord, VariableOperation operation, int instructionWords,
                                 int slot, Integer selector) {}
    public record DiagnosticVariable(long sourceWord, int slot, long callWord, long callTarget,
                                     long pointerWord, long formatWord, String label, String format) {}
    /** Candidate same-register update: new = (old & preserveMask) | setMask.
     * Masks are 32-bit bus values, not the width of the DSP accumulators. */
    public record MaskUpdate(long readWord, long writeWord, DbmdxRegisterAccess.Form form,
                             long address, String diagnosticBank, Long bankOffset,
                             long preserveMask, long setMask, List<Long> operationWords) {}
    public record Report(List<Arithmetic> arithmetic, List<VariableAccess> variables,
                         List<DiagnosticVariable> diagnosticVariables, List<MaskUpdate> maskUpdates) {}
    private static final Pattern SCALAR_FORMAT = Pattern.compile(
        "([A-Za-z][A-Za-z0-9_ .-]*?) *[:=] *%[0-9]*[duXx]\\s*");
    private static final String PLL_FORMAT = " = %9d (%d x %d / %d)\n";

    private DbmdxArithmetic() {}

    private static int word(ByteBuffer b, int i) {
        return Short.toUnsignedInt(b.getShort(i * 2));
    }

    private static long wide(ByteBuffer b, int i) {
        return ((long) word(b, i) << 16) | word(b, i + 1);
    }

    private static Arithmetic arithmetic(ByteBuffer b, int i, int count, long address) {
        if (i + 1 >= count) {
            return null;
        }
        int op = word(b, i);
        int operand = word(b, i + 1);
        int src = operand & 15;
        int dst = (operand >>> 4) & 7;
        if ((op & 0xfff8) == 0xff00 && (operand & 0x180) == 0x180) {
            int width = ((op & 7) << 2) | (operand >>> 14);
            int start = (operand >>> 9) & 31;
            // Width-zero and out-of-range forms are not corroborated.
            if (width > 0 && start + width <= 32) {
                return new Arithmetic(address, Operation.EXTRACT, 2, src, dst,
                    null, start, width, null);
            }
        }
        if ((op & 0xfff8) == 0xff88 && (operand & 0x1f80) == 0x0f80) {
            int shift = ((op & 7) << 3) | (operand >>> 13);
            return new Arithmetic(address, Operation.SHIFT, 2, src, dst,
                null, null, null, (shift ^ 32) - 32);
        }
        // The short clear form has a separate selector encoding for the
        // four full accumulators. Same-selector read/write sequences establish
        // 8fe0 -> 0 and 8fec -> 8; preserve the remaining class layout.
        if ((op & 0xfff0) == 0x8fe0) {
            int raw = op & 15;
            if (raw < 8 || raw >= 12) {
                int reg = raw < 8 ? raw : raw - 4;
                return new Arithmetic(address, Operation.CLEAR, 2, reg, reg,
                    (long) operand, null, null, null);
            }
        }
        if (i + 3 < count && (operand & 0xff80) == 0x0180) {
            Operation operation = switch (op) {
                case 0xfc00 -> Operation.AND;
                case 0xfc08 -> Operation.OR;
                case 0xfc28 -> Operation.CLEAR;
                default -> null;
            };
            if (operation != null) {
                return new Arithmetic(address, operation, 4, src, dst,
                    wide(b, i + 2), null, null, null);
            }
        }
        return null;
    }

    private static VariableAccess variable(ByteBuffer b, int i, int count, long address) {
        int op = word(b, i);
        // Raw short-slot candidates have overlapping selector classes; preserve
        // the ten-bit operand without claiming a register alias. Extended writes
        // retain their explicit selector.
        if ((op & 0xfc00) == 0x6000) {
            return new VariableAccess(address, VariableOperation.SHORT_READ, 1, op & 0x3ff, null);
        }
        if ((op & 0xfc00) == 0x3000) {
            return new VariableAccess(address, VariableOperation.SHORT_WRITE, 1, op & 0x3ff, null);
        }
        if ((op & 0xffe0) == 0xff20 && i + 1 < count) {
            int operand = word(b, i + 1);
            if ((operand & 0x7f0) == 0x5c0) {
                int slot = ((op & 31) << 5) | (operand >>> 11);
                return new VariableAccess(address, VariableOperation.LONG_WRITE, 2, slot, operand & 15);
            }
        }
        return null;
    }

    private static final long BUS_MASK = 0xffffffffL;
    private record Mask(long preserve, long set, List<Long> operations) {
        Mask apply(Arithmetic operation) {
            long immediate = operation.immediate();
            long nextPreserve;
            long nextSet;
            switch (operation.operation()) {
                case AND -> {
                    nextPreserve = preserve & immediate;
                    nextSet = set & immediate;
                }
                case OR -> {
                    nextPreserve = preserve & ~immediate;
                    nextSet = set | immediate;
                }
                case CLEAR -> {
                    nextPreserve = preserve & ~immediate;
                    nextSet = set & ~immediate;
                }
                default -> throw new IllegalArgumentException("Not a bitwise mask");
            }
            List<Long> chain = new ArrayList<>(operations);
            chain.add(operation.sourceWord());
            return new Mask(nextPreserve & BUS_MASK, nextSet & BUS_MASK, List.copyOf(chain));
        }
    }

    /** Follow only contiguous decoded 32-bit mask operations from a resolved
     * read to a write. No implicit aliasing between selector classes, no
     * propagation across an unknown instruction, address clobber or branch.
     */
    private static List<MaskUpdate> maskUpdates(List<Arithmetic> operations,
                                                  List<DbmdxRegisterAccess.Access> accesses) {
        Map<Long, Arithmetic> arithmetic = new HashMap<>();
        Map<Long, DbmdxRegisterAccess.Access> io = new HashMap<>();
        for (Arithmetic op : operations) {
            if (op.immediate() != null) {
                arithmetic.put(op.sourceWord(), op);
            }
        }
        for (var access : accesses) {
            io.put(access.sourceWord(), access);
        }
        List<MaskUpdate> result = new ArrayList<>();
        for (var read : accesses) {
            if (read.literalAddress() == null || read.direction() != DbmdxRegisterAccess.Direction.READ
                    || read.addressSelector() != null && read.addressSelector() == read.valueSelector()) {
                continue;
            }
            Map<Integer, Mask> values = new HashMap<>();
            values.put(read.valueSelector(), new Mask(BUS_MASK, 0, List.of()));
            long cursor = read.sourceWord() + (read.form() == DbmdxRegisterAccess.Form.DIRECT_DATA ? 4 : 2);
            boolean validAddress = true;
            // Each iteration advances by the width of a decoded operation.
            // Stop at any other instruction, including other memory accesses.
            Arithmetic operation = arithmetic.get(cursor);
            while (operation != null) {
                if (read.addressSelector() != null && operation.destinationSelector() == read.addressSelector()) {
                    validAddress = false;
                    break;
                }
                var value = values.get(operation.sourceSelector());
                if (value == null) {
                    values.remove(operation.destinationSelector());
                } else {
                    values.put(operation.destinationSelector(), value.apply(operation));
                }
                cursor += operation.instructionWords();
                operation = arithmetic.get(cursor);
            }
            if (!validAddress) {
                continue;
            }
            var write = io.get(cursor);
            if (write == null || write.direction() != DbmdxRegisterAccess.Direction.WRITE
                    || read.form() != write.form()) {
                continue;
            }
            boolean sameAddress = write.literalAddress() != null
                ? read.literalAddress().equals(write.literalAddress())
                : read.addressSelector() != null && read.addressSelector().equals(write.addressSelector());
            Mask value = values.get(write.valueSelector());
            if (sameAddress && value != null && !value.operations().isEmpty()) {
                result.add(new MaskUpdate(read.sourceWord(), write.sourceWord(), read.form(),
                    read.literalAddress(), read.diagnosticBank(), read.bankOffset(),
                    value.preserve(), value.set(), value.operations()));
            }
        }
        return List.copyOf(result);
    }

    private record Pointer(long address, int words) {}

    private static Pointer diagnosticPointer(ByteBuffer b, int i, int count) {
        if (i + 1 >= count) {
            return null;
        }
        if (word(b, i) == 0x5e08) {
            return new Pointer(word(b, i + 1), 2);
        }
        if (i + 3 < count && word(b, i) == 0xfc48 && word(b, i + 1) == 0x0188) {
            return new Pointer(wide(b, i + 2), 4);
        }
        return null;
    }

    private static String diagnosticString(byte[] source, DbmdxFirmware.Image image, long address) {
        var b = ByteBuffer.wrap(source).order(ByteOrder.LITTLE_ENDIAN);
        for (var segment : image.segments()) {
            if (segment.space() != DbmdxFirmware.Space.DATA || address < segment.wordAddress()
                    || address >= segment.endWordExclusive()) {
                continue;
            }
            int start = (int) (address - segment.wordAddress());
            StringBuilder result = new StringBuilder();
            for (int i = start; i < segment.wordCount() && i - start < 128; i++) {
                int value = Short.toUnsignedInt(b.getShort(segment.fileOffset() + 2 * i));
                if (value == 0) {
                    return result.toString();
                }
                if (value != '\n' && value != '\r' && value != '\t' && (value < 32 || value > 126)) {
                    return null;
                }
                result.append((char) value);
            }
        }
        return null;
    }

    /** Delayed scalar logger calls in all three images carry the load, call,
     * push, string pointer and push. The PLL line has a separate multi-argument
     * form. Do not assign arbitrary strings near a load to its variable. */
    private static DiagnosticVariable diagnostic(byte[] source, DbmdxFirmware.Image image,
                                                 ByteBuffer b, int i, int count, long base,
                                                 Map<Long, DbmdxFirmware.Branch> calls) {
        if (i + 2 >= count || (word(b, i) & 0xfc00) != 0x6000) {
            return null;
        }
        boolean pll = word(b, i + 1) == 0x5e48;
        int callIndex = i + (pll ? 2 : 1);
        var call = calls.get(base + callIndex);
        if (call == null) {
            return null;
        }
        int afterCall = callIndex + call.instructionWords();
        if (afterCall >= count || !pll && word(b, afterCall) != 0x5e48) {
            return null;
        }
        int pointerIndex = afterCall + (pll ? 0 : 1);
        Pointer pointer = diagnosticPointer(b, pointerIndex, count);
        if (pointer == null) {
            return null;
        }
        int push = pointerIndex + pointer.words();
        if (push >= count || word(b, push) != (pll ? 0x5e50 : 0x5e48)
                || pll && (push + 1 >= count || word(b, push + 1) != 0x5e48)) {
            return null;
        }
        String format = diagnosticString(source, image, pointer.address());
        if (format == null) {
            return null;
        }
        String label;
        if (pll) {
            if (!PLL_FORMAT.equals(format)) {
                return null;
            }
            label = "PLL frequency (multi-argument clock diagnostic)";
        } else {
            var match = SCALAR_FORMAT.matcher(format);
            if (!match.matches()) {
                return null;
            }
            label = match.group(1).strip();
        }
        return new DiagnosticVariable(base + i, word(b, i) & 0x3ff, base + callIndex,
            call.targetWord(), base + pointerIndex, pointer.address(), label, format);
    }

    public static Report inspect(byte[] source, DbmdxFirmware.Image image) {
        List<Arithmetic> operations = new ArrayList<>();
        List<VariableAccess> variables = new ArrayList<>();
        List<DiagnosticVariable> diagnostics = new ArrayList<>();
        Map<Long, DbmdxFirmware.Branch> calls = new HashMap<>();
        for (var branch : DbmdxFirmware.branchCandidates(source, image)) {
            if (branch.mapped() && branch.effect() == DbmdxFirmware.FlowEffect.CALL
                    && Integer.valueOf(3).equals(branch.candidateDelayInstructions())) {
                calls.put(branch.sourceWord(), branch);
            }
        }
        for (var segment : image.segments()) {
            if (segment.space() != DbmdxFirmware.Space.PROGRAM) {
                continue;
            }
            var b = ByteBuffer.wrap(DbmdxFirmware.extract(source, segment)).order(ByteOrder.LITTLE_ENDIAN);
            for (int i = 0; i < segment.wordCount(); i++) {
                long address = segment.wordAddress() + i;
                var arithmetic = arithmetic(b, i, segment.wordCount(), address);
                if (arithmetic != null) {
                    operations.add(arithmetic);
                }
                var variable = variable(b, i, segment.wordCount(), address);
                if (variable != null) {
                    variables.add(variable);
                    if (variable.operation() == VariableOperation.SHORT_READ) {
                        var diagnostic = diagnostic(source, image, b, i, segment.wordCount(),
                            segment.wordAddress(), calls);
                        if (diagnostic != null) {
                            diagnostics.add(diagnostic);
                        }
                    }
                }
            }
        }
        return new Report(List.copyOf(operations), List.copyOf(variables), List.copyOf(diagnostics),
            maskUpdates(operations, DbmdxRegisterAccess.inspect(source, image)));
    }
}
