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
    /** F908–F90F candidate two-source bitfield merge. Exact operation on
     * overlapping input bits is not established (OR, XOR and add agree on disjoint masks). */
    public record RegisterMerge(long sourceWord, int firstSelector, int secondSelector, int destinationSelector) {}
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
    /** Bit masks partition the 32-bit bus value. An unresolved bit can depend
     * on an input other than the old register bit, or on an unmodeled alias.
     * It is not necessarily a bit that changed. */
    public record FieldUpdate(long readWord, long writeWord, DbmdxRegisterAccess.Form form,
                              long address, String diagnosticBank, Long bankOffset,
                              long preserveMask, long setMask, long zeroMask, long unresolvedMask,
                              List<Long> operationWords) {}
    public record Report(List<Arithmetic> arithmetic, List<VariableAccess> variables,
                         List<DiagnosticVariable> diagnosticVariables, List<MaskUpdate> maskUpdates,
                         List<RegisterMerge> registerMerges, List<FieldUpdate> fieldUpdates) {}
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

    private static RegisterMerge registerMerge(ByteBuffer b, int i, int count, long address) {
        if (i + 1 >= count) {
            return null;
        }
        int op = word(b, i);
        int selector = word(b, i + 1);
        if ((op & 0xfff8) == 0xf908 && (selector & 0xff80) == 0x0180) {
            return new RegisterMerge(address, op & 7, selector & 15, (selector >>> 4) & 7);
        }
        return null;
    }

    private static final long BUS_MASK = 0xffffffffL;
    private static final Bits UNKNOWN = new Bits(0, 0, 0, false, List.of());
    private static final Bits READ = new Bits(BUS_MASK, 0, 0, true, List.of());

    private record Bits(long preserve, long one, long zero, boolean fromRead, List<Long> operations) {
        long unresolved() {
            return BUS_MASK & ~(preserve | one | zero);
        }

        Bits apply(Arithmetic operation) {
            if (operation.immediate() == null) {
                // Shift/extract operands are recognized, but their extension
                // and saturation semantics are not yet established. Preserve
                // the other registers and forget all bits of this result.
                return new Bits(0, 0, 0, fromRead, append(operations, List.of(), operation.sourceWord()));
            }
            long mask = operation.immediate();
            long keep;
            long set;
            switch (operation.operation()) {
                case AND -> {
                    keep = mask;
                    set = 0;
                }
                case OR -> {
                    keep = BUS_MASK & ~mask;
                    set = mask;
                }
                case CLEAR -> {
                    keep = BUS_MASK & ~mask;
                    set = 0;
                }
                default -> throw new IllegalArgumentException("Not a bitwise mask");
            }
            return new Bits(preserve & keep, (one & keep) | set,
                (zero & keep) | (BUS_MASK & ~(keep | set)), fromRead,
                append(operations, List.of(), operation.sourceWord()));
        }

        Bits merge(Bits other, long address) {
            // The candidates exhibit disjoint field replacement. Do not infer
            // OR rather than XOR/add when both sources might have a one.
            if ((BUS_MASK & ~zero & ~other.zero) != 0) {
                return null;
            }
            return new Bits(preserve | other.preserve, one | other.one, zero & other.zero,
                fromRead || other.fromRead, append(operations, other.operations, address));
        }
    }

    private static List<Long> append(List<Long> first, List<Long> second, long address) {
        var words = new java.util.TreeSet<>(first);
        words.addAll(second);
        words.add(address);
        return List.copyOf(words);
    }

    private static boolean sameRegister(DbmdxRegisterAccess.Access anchor,
                                        DbmdxRegisterAccess.Access access) {
        if (anchor.form() != access.form()) {
            return false;
        }
        return access.literalAddress() != null
            ? anchor.literalAddress().equals(access.literalAddress())
            : anchor.addressSelector() != null && anchor.addressSelector().equals(access.addressSelector());
    }

    private static int accessWords(DbmdxRegisterAccess.Access access) {
        return access.form() == DbmdxRegisterAccess.Form.DIRECT_DATA ? 4 : 2;
    }

    private record Trace(FieldUpdate update, long nextWord) {}

    /** Interpret contiguous mask and disjoint merge candidates. Treat all
     * other inputs as unknown. Do not infer register aliases, propagate
     * through unknown instructions, or change the address selector. */
    private static Trace trace(DbmdxRegisterAccess.Access anchor, DbmdxRegisterAccess.Access read,
                               Map<Long, Arithmetic> arithmetic, Map<Long, RegisterMerge> merges,
                               Map<Long, DbmdxRegisterAccess.Access> io, long end) {
        Map<Integer, Bits> values = new HashMap<>();
        values.put(read.valueSelector(), READ);
        long cursor = read.sourceWord() + accessWords(read);
        while (cursor < end) {
            var operation = arithmetic.get(cursor);
            var merge = merges.get(cursor);
            int destination;
            Bits next;
            int width;
            if (operation != null) {
                destination = operation.destinationSelector();
                next = values.getOrDefault(operation.sourceSelector(), UNKNOWN).apply(operation);
                width = operation.instructionWords();
            } else if (merge != null) {
                destination = merge.destinationSelector();
                next = values.getOrDefault(merge.firstSelector(), UNKNOWN)
                    .merge(values.getOrDefault(merge.secondSelector(), UNKNOWN), cursor);
                width = 2;
            } else {
                break;
            }
            if (Integer.valueOf(destination).equals(anchor.addressSelector()) || cursor + width > end
                    || next == null) {
                return null;
            }
            values.put(destination, next);
            cursor += width;
        }
        var write = io.get(cursor);
        if (write == null || cursor + accessWords(write) > end
                || write.direction() != DbmdxRegisterAccess.Direction.WRITE || !sameRegister(anchor, write)) {
            return null;
        }
        Bits result = values.get(write.valueSelector());
        if (result == null || !result.fromRead() || result.operations().isEmpty()) {
            return null;
        }
        return new Trace(new FieldUpdate(read.sourceWord(), write.sourceWord(), write.form(),
            anchor.literalAddress(), anchor.diagnosticBank(), anchor.bankOffset(),
            result.preserve(), result.one(), result.zero(), result.unresolved(), result.operations()),
            cursor + accessWords(write));
    }

    private static List<FieldUpdate> fieldUpdates(DbmdxFirmware.Image image, List<Arithmetic> operations,
                                                  List<RegisterMerge> merges,
                                                  List<DbmdxRegisterAccess.Access> accesses) {
        Map<Long, Arithmetic> arithmetic = new HashMap<>();
        Map<Long, RegisterMerge> mergeIndex = new HashMap<>();
        Map<Long, DbmdxRegisterAccess.Access> io = new HashMap<>();
        for (Arithmetic op : operations) {
            arithmetic.put(op.sourceWord(), op);
        }
        for (var merge : merges) {
            mergeIndex.put(merge.sourceWord(), merge);
        }
        for (var access : accesses) {
            io.put(access.sourceWord(), access);
        }
        List<FieldUpdate> result = new ArrayList<>();
        for (var anchor : accesses) {
            if (anchor.literalAddress() == null || anchor.direction() != DbmdxRegisterAccess.Direction.READ
                    || Integer.valueOf(anchor.valueSelector()).equals(anchor.addressSelector())) {
                continue;
            }
            long end = image.segments().stream()
                .filter(s -> s.space() == DbmdxFirmware.Space.PROGRAM
                    && anchor.sourceWord() >= s.wordAddress() && anchor.sourceWord() < s.endWordExclusive())
                .mapToLong(DbmdxFirmware.Segment::endWordExclusive).findFirst().orElse(anchor.sourceWord());
            var read = anchor;
            while (read != null && read.sourceWord() < end) {
                var trace = trace(anchor, read, arithmetic, mergeIndex, io, end);
                if (trace == null) {
                    break;
                }
                result.add(trace.update());
                // A fresh read immediately after a completed write can reuse
                // the unchanged address register. Restart value provenance.
                read = io.get(trace.nextWord());
                if (read == null || read.literalAddress() != null
                        || read.direction() != DbmdxRegisterAccess.Direction.READ
                        || !sameRegister(anchor, read)
                        || Integer.valueOf(read.valueSelector()).equals(anchor.addressSelector())) {
                    break;
                }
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
        List<RegisterMerge> merges = new ArrayList<>();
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
                var merge = registerMerge(b, i, segment.wordCount(), address);
                if (merge != null) {
                    merges.add(merge);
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
        var fields = fieldUpdates(image, operations, merges, DbmdxRegisterAccess.inspect(source, image));
        var masks = fields.stream().filter(f -> f.unresolvedMask() == 0)
            .map(f -> new MaskUpdate(f.readWord(), f.writeWord(), f.form(), f.address(),
                f.diagnosticBank(), f.bankOffset(), f.preserveMask(), f.setMask(), f.operationWords())).toList();
        return new Report(List.copyOf(operations), List.copyOf(variables), List.copyOf(diagnostics),
            masks, List.copyOf(merges), fields);
    }
}
