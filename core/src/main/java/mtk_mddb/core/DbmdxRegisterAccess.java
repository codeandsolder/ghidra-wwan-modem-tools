package mtk_mddb.core;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.List;

/** Evidence-backed, raw word-position index of DBMD8 access instruction families. */
public final class DbmdxRegisterAccess {
    public enum Form { INDIRECT_PERIPHERAL, DIRECT_DATA }
    public enum Direction { READ, WRITE }
    public record Access(long sourceWord, Form form, Direction direction, int valueSelector,
                         Integer addressSelector, Long literalAddress, Long literalValue,
                         String diagnosticBank, Long bankOffset, boolean mappedData) {}

    private DbmdxRegisterAccess() {}

    private static int word(ByteBuffer b, int index) {
        return Short.toUnsignedInt(b.getShort(index * 2));
    }

    private static long wide(ByteBuffer b, int index) {
        return ((long) word(b, index) << 16) | word(b, index + 1);
    }

    private record Literal(int selector, long value, int words, boolean wide) {}

    /**
     * Decode only the contiguous, corroborated literal forms. The small literal
     * is recorded only where signed and unsigned interpretations agree.
     */
    private static Literal previousLiteral(ByteBuffer b, int end) {
        if (end >= 4 && word(b, end - 4) == 0xfc48
                && (word(b, end - 3) & 0xfff0) == 0x0180) {
            return new Literal(word(b, end - 3) & 15, wide(b, end - 2), 4, true);
        }
        if (end >= 2 && (word(b, end - 2) & 0xfff8) == 0x5e00
                && word(b, end - 1) < 0x8000) {
            return new Literal(word(b, end - 2) & 7, word(b, end - 1), 2, false);
        }
        if (end >= 1 && (word(b, end - 1) & 0xe300) == 0x2300
                && (word(b, end - 1) & 0x80) == 0) {
            int instruction = word(b, end - 1);
            return new Literal((instruction >> 10) & 7, instruction & 0xff, 1, false);
        }
        return null;
    }

    private record Operands(Long address, Long value) {}

    private static Operands contiguousOperands(ByteBuffer b, int start, Integer addressSelector,
                                                int valueSelector, Direction direction) {
        Long address = null;
        Long value = null;
        boolean addressSeen = false;
        int cursor = start;
        // An address and a value can be loaded in either order. Never propagate
        // through unclassified instructions or across unknown control flow.
        for (int n = 0; n < 2; n++) {
            Literal literal = previousLiteral(b, cursor);
            if (literal == null) {
                break;
            }
            if (addressSelector != null && literal.selector() == addressSelector && !addressSeen) {
                addressSeen = true;
                if (literal.wide()) {
                    address = literal.value();
                }
            }
            if (direction == Direction.WRITE && literal.selector() == valueSelector && value == null) {
                value = literal.value();
            }
            cursor -= literal.words();
        }
        return new Operands(address, value);
    }

    private static boolean mappedData(DbmdxFirmware.Image image, long address) {
        return image.segments().stream().anyMatch(segment -> segment.space() == DbmdxFirmware.Space.DATA
            && segment.wordAddress() <= address && address < segment.endWordExclusive());
    }

    private static Access access(DbmdxFirmware.Image image, List<DbmdxFirmware.DiagnosticBank> banks,
                                 long source, Form form, Direction direction, int valueSelector,
                                 Integer addressSelector, Long address, Long value) {
        boolean mapped = address != null && form == Form.DIRECT_DATA && mappedData(image, address);
        String bankName = null;
        Long bankOffset = null;
        var bus = form == Form.INDIRECT_PERIPHERAL ? DbmdxFirmware.DumpBus.PERIPHERAL
            : DbmdxFirmware.DumpBus.AUDIO;
        if (address != null && !mapped) {
            for (var bank : banks) {
                if (bank.bus() == bus && address >= bank.base() && address - bank.base() < bank.dumpLimit()) {
                    bankName = bank.name();
                    bankOffset = address - bank.base();
                    break;
                }
            }
        }
        return new Access(source, form, direction, valueSelector, addressSelector, address,
            value, bankName, bankOffset, mapped);
    }

    public static List<Access> inspect(byte[] source, DbmdxFirmware.Image image) {
        List<Access> result = new ArrayList<>();
        var banks = DbmdxFirmware.diagnosticBanks(source, image);
        for (var segment : image.segments()) {
            if (segment.space() != DbmdxFirmware.Space.PROGRAM) {
                continue;
            }
            var b = ByteBuffer.wrap(DbmdxFirmware.extract(source, segment)).order(ByteOrder.LITTLE_ENDIAN);
            for (int i = 0; i + 1 < segment.wordCount(); i++) {
                int opcode = word(b, i);
                int selector = word(b, i + 1);
                int group = selector & 0xfff8;
                if ((opcode & 0xfff8) == 0xfa40 && (group == 0x01c0 || group == 0x05c0)) {
                    Direction direction = group == 0x01c0 ? Direction.READ : Direction.WRITE;
                    int addressSelector = selector & 7;
                    int valueSelector = opcode & 7;
                    var operands = contiguousOperands(b, i, addressSelector, valueSelector, direction);
                    result.add(access(image, banks, segment.wordAddress() + i, Form.INDIRECT_PERIPHERAL,
                        direction, valueSelector, addressSelector, operands.address(), operands.value()));
                } else if (opcode == 0xfc50 && i + 3 < segment.wordCount()
                        && ((selector & 0xfff0) == 0x01c0 || (selector & 0xfff0) == 0x05c0)) {
                    Direction direction = (selector & 0x400) == 0 ? Direction.READ : Direction.WRITE;
                    int valueSelector = selector & 15;
                    var operands = contiguousOperands(b, i, null, valueSelector, direction);
                    result.add(access(image, banks, segment.wordAddress() + i, Form.DIRECT_DATA,
                        direction, valueSelector, null, wide(b, i + 2), operands.value()));
                }
            }
        }
        return List.copyOf(result);
    }
}
