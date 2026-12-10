package mtk_mddb.core;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** Partial instruction-boundary and delayed-call evidence, not an execution model.
 * Selector numbers are local to instruction families until aliases are established. */
public final class DbmdxOperands {
    public enum Kind { MOVE, PUSH, POP, IMMEDIATE16, IMMEDIATE32, COMPARE32,
        ARITHMETIC, REGISTER_MERGE, VARIABLE_READ, VARIABLE_WRITE, REGISTER_ACCESS }
    public record Operand(long sourceWord, int instructionWords, int opcode, Kind kind,
                          Integer sourceSelector, Integer destinationSelector,
                          Integer predicate, Long immediate, Integer slot, Integer encodedSelector,
                          Integer secondSourceSelector) {}
    public record DelayPacket(long callWord, long targetWord, int expectedInstructions,
                              List<Operand> instructions, boolean complete, long nextWord) {}
    public record LiteralChoice(long callWord, long targetWord, int slot,
                                List<String> labels, int selector, long predicateZeroValue,
                                long predicateOneValue, Long precedingCompareWord,
                                Long precedingCompareValue) {}
    public record NamedResult(long callWord, long targetWord, long writeWord, int slot,
                              List<String> labels, List<Long> immediateArguments) {}
    public record Report(List<Operand> operands, List<DelayPacket> delayedCalls,
                         List<LiteralChoice> literalChoices, List<NamedResult> namedResults) {}

    private DbmdxOperands() {}

    private static int word(ByteBuffer b, int i) {
        return Short.toUnsignedInt(b.getShort(i * 2));
    }

    private static long wide(ByteBuffer b, int i) {
        return ((long) word(b, i) << 16) | word(b, i + 1);
    }

    private static Operand decode(ByteBuffer b, int i, int count, long address) {
        int op = word(b, i);
        if ((op & 0xfc00) == 0x5800) {
            return new Operand(address, 1, op, Kind.MOVE, op & 31, (op >>> 5) & 31,
                null, null, null, null, null);
        }
        if ((op & 0xffe0) == 0x5e40 || (op & 0xffe0) == 0x5e60) {
            boolean push = (op & 0x20) == 0;
            return new Operand(address, 1, op, push ? Kind.PUSH : Kind.POP,
                push ? op & 31 : null, push ? null : op & 31, null, null, null, null, null);
        }
        if ((op & 0xffe0) == 0x5e00 && i + 1 < count) {
            return new Operand(address, 2, op, Kind.IMMEDIATE16, null, op & 31,
                null, (long) word(b, i + 1), null, null, null);
        }
        if (i + 3 < count) {
            int selector = word(b, i + 1);
            if (op == 0xfc48 && (selector & 0xfe60) == 0) {
                return new Operand(address, 4, op, Kind.IMMEDIATE32, null, selector & 31,
                    (selector >>> 7) & 3, wide(b, i + 2), null, selector, null);
            }
            if (op == 0xfc38 && (selector & 0xef80) == 0x0780) {
                return new Operand(address, 4, op, Kind.COMPARE32, null, null,
                    null, wide(b, i + 2), null, selector, null);
            }
        }
        return null;
    }

    private static DelayPacket packet(DbmdxFirmware.Branch call, Map<Long, Operand> operands,
                                      long segmentEnd) {
        long cursor = call.sourceWord() + call.instructionWords();
        List<Operand> instructions = new ArrayList<>();
        int count = call.candidateDelayInstructions();
        while (instructions.size() < count && cursor < segmentEnd) {
            Operand instruction = operands.get(cursor);
            if (instruction == null || cursor + instruction.instructionWords() > segmentEnd) {
                break;
            }
            instructions.add(instruction);
            cursor += instruction.instructionWords();
        }
        return new DelayPacket(call.sourceWord(), call.targetWord(), count,
            List.copyOf(instructions), instructions.size() == count, cursor);
    }

    private static LiteralChoice choice(DelayPacket packet, Map<Long, Operand> operands,
                                         Map<Integer, List<String>> names) {
        if (!packet.complete() || packet.instructions().size() != 3) {
            return null;
        }
        Operand a = packet.instructions().get(0);
        Operand b = packet.instructions().get(1);
        Operand store = packet.instructions().get(2);
        if (a.kind() != Kind.IMMEDIATE32 || b.kind() != Kind.IMMEDIATE32
                || store.kind() != Kind.VARIABLE_WRITE || store.instructionWords() != 2
                || !a.destinationSelector().equals(b.destinationSelector())
                || !a.destinationSelector().equals(store.sourceSelector())
                || a.predicate() > 1 || b.predicate() > 1 || a.predicate().equals(b.predicate())) {
            return null;
        }
        Operand compare = operands.get(packet.callWord() - 4);
        if (compare != null && compare.kind() != Kind.COMPARE32) {
            compare = null;
        }
        return new LiteralChoice(packet.callWord(), packet.targetWord(), store.slot(),
            names.getOrDefault(store.slot(), List.of()), store.sourceSelector(),
            a.predicate() == 0 ? a.immediate() : b.immediate(),
            a.predicate() == 1 ? a.immediate() : b.immediate(),
            compare == null ? null : compare.sourceWord(), compare == null ? null : compare.immediate());
    }

    private static NamedResult namedResult(DelayPacket packet, Map<Long, Operand> operands,
                                           Map<Integer, List<String>> names) {
        if (!packet.complete()) {
            return null;
        }
        Operand store = operands.get(packet.nextWord());
        if (store == null || store.kind() != Kind.VARIABLE_WRITE || !names.containsKey(store.slot())) {
            return null;
        }
        List<Long> values = packet.instructions().stream()
            .filter(o -> o.kind() == Kind.IMMEDIATE16 || o.kind() == Kind.IMMEDIATE32)
            .map(Operand::immediate).toList();
        if (values.isEmpty()) {
            return null;
        }
        return new NamedResult(packet.callWord(), packet.targetWord(), store.sourceWord(),
            store.slot(), names.get(store.slot()), values);
    }

    public static Report inspect(byte[] source, DbmdxFirmware.Image image, DbmdxArithmetic.Report arithmetic) {
        Map<Long, Operand> known = new HashMap<>();
        for (var a : arithmetic.arithmetic()) {
            known.put(a.sourceWord(), new Operand(a.sourceWord(), a.instructionWords(), 0,
                Kind.ARITHMETIC, a.sourceSelector(), a.destinationSelector(), null, a.immediate(), null, null, null));
        }
        for (var merge : arithmetic.registerMerges()) {
            known.put(merge.sourceWord(), new Operand(merge.sourceWord(), 2, 0,
                Kind.REGISTER_MERGE, merge.firstSelector(), merge.destinationSelector(),
                null, null, null, null, merge.secondSelector()));
        }
        for (var v : arithmetic.variables()) {
            boolean read = v.operation() == DbmdxArithmetic.VariableOperation.SHORT_READ;
            known.put(v.sourceWord(), new Operand(v.sourceWord(), v.instructionWords(), 0,
                read ? Kind.VARIABLE_READ : Kind.VARIABLE_WRITE, read ? null : v.selector(),
                read ? v.selector() : null, null, null, v.slot(), null, null));
        }
        for (var a : DbmdxRegisterAccess.inspect(source, image)) {
            int width = a.form() == DbmdxRegisterAccess.Form.DIRECT_DATA ? 4 : 2;
            known.put(a.sourceWord(), new Operand(a.sourceWord(), width, 0,
                Kind.REGISTER_ACCESS, null, null, null, null, null, null, null));
        }
        Map<Integer, List<String>> names = new HashMap<>();
        for (var d : arithmetic.diagnosticVariables()) {
            names.computeIfAbsent(d.slot(), ignored -> new ArrayList<>()).add(d.label());
        }
        names.replaceAll((slot, labels) -> labels.stream().distinct().sorted().toList());
        List<Operand> decoded = new ArrayList<>();
        List<DelayPacket> packets = new ArrayList<>();
        List<LiteralChoice> choices = new ArrayList<>();
        List<NamedResult> results = new ArrayList<>();
        Map<DbmdxFirmware.Segment, List<DbmdxFirmware.Branch>> calls = new HashMap<>();
        for (var call : DbmdxFirmware.branchCandidates(source, image)) {
            if (call.mapped() && call.effect() == DbmdxFirmware.FlowEffect.CALL
                    && call.candidateDelayInstructions() != null) {
                var region = image.segmentAt(DbmdxFirmware.Space.PROGRAM, call.sourceWord(), 1);
                calls.computeIfAbsent(region, ignored -> new ArrayList<>()).add(call);
            }
        }
        for (var s : image.segments()) {
            if (s.space() != DbmdxFirmware.Space.PROGRAM) {
                continue;
            }
            var b = ByteBuffer.wrap(DbmdxFirmware.extract(source, s)).order(ByteOrder.LITTLE_ENDIAN);
            Map<Long, Operand> local = new HashMap<>();
            for (int i = 0; i < s.wordCount(); i++) {
                long address = s.wordAddress() + i;
                Operand operand = decode(b, i, s.wordCount(), address);
                if (operand != null) {
                    decoded.add(operand);
                } else {
                    var existing = known.get(address);
                    if (existing != null && i + existing.instructionWords() <= s.wordCount()) {
                        operand = new Operand(address, existing.instructionWords(), word(b, i),
                            existing.kind(), existing.sourceSelector(), existing.destinationSelector(),
                            existing.predicate(), existing.immediate(), existing.slot(), existing.encodedSelector(),
                            existing.secondSourceSelector());
                    }
                }
                if (operand != null) {
                    local.put(address, operand);
                }
            }
            for (var call : calls.getOrDefault(s, List.of())) {
                var packet = packet(call, local, s.endWordExclusive());
                packets.add(packet);
                var choice = choice(packet, local, names);
                if (choice != null) {
                    choices.add(choice);
                }
                var result = namedResult(packet, local, names);
                if (result != null) {
                    results.add(result);
                }
            }
        }
        return new Report(List.copyOf(decoded), List.copyOf(packets),
            List.copyOf(choices), List.copyOf(results));
    }
}
