package mtk_mddb.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.util.List;
import org.junit.jupiter.api.Test;

class DbmdxOperandsTest {
    private static DbmdxOperands.Report inspect(ByteArrayOutputStream out) {
        out.writeBytes(new byte[4]);
        byte[] source = DbmdxFirmware.repairChecksum(out.toByteArray());
        var image = DbmdxFirmware.parse(source);
        return DbmdxOperands.inspect(source, image, DbmdxArithmetic.inspect(source, image));
    }

    @Test
    void recoversVariableLengthDelayPacketsAndNamedClockChoices() {
        var out = new ByteArrayOutputStream();
        DbmdxFixture.record(out, 1, 0x100,
            0xfc38, 0x07a0, 0, 254,
            0xfc5b, 0x6180, 0xffff, 0xfff8,
            0xfc48, 0x0088, 0x0177, 0,
            0xfc48, 0x0008, 0, 0x8000,
            0xff2b, 0x6dc8,
            0x616d, 0xde9b, 0xffeb,
            0x5e48, 0x5e08, 0x200, 0x5e48,
            0xfc5b, 0x4180, 0xffff, 0xffe3,
            0xfc48, 0x0189, 0x000f, 0x4240, 0x5913,
            0x316d);
        DbmdxFixture.record(out, 2, 0x200, "Clock = %d\n\0".chars().toArray());
        var report = inspect(out);
        assertEquals(1, report.literalChoices().size());
        var choice = report.literalChoices().getFirst();
        assertEquals(0x104, choice.callWord());
        assertEquals(0x100, choice.targetWord());
        assertEquals(0x16d, choice.slot());
        assertEquals(List.of("Clock"), choice.labels());
        assertEquals(32768, choice.predicateZeroValue());
        assertEquals(24576000, choice.predicateOneValue());
        assertEquals(254, choice.precedingCompareValue());
        var packet = report.delayedCalls().getFirst();
        assertTrue(packet.complete());
        assertEquals(List.of(4, 4, 2), packet.instructions().stream()
            .map(DbmdxOperands.Operand::instructionWords).toList());
        assertEquals(0x112, packet.nextWord());
        assertEquals(1, report.namedResults().size());
        assertEquals(List.of(1000000L), report.namedResults().getFirst().immediateArguments());
    }

    @Test
    void doesNotInferChoicesFromDuplicatePredicatesOrDifferentSelectors() {
        var out = new ByteArrayOutputStream();
        DbmdxFixture.record(out, 1, 0x100,
            0xde9b, 0xfffe, 0xfc48, 0x0088, 0, 1, 0xfc48, 0x0088, 0, 2, 0xff2b, 0x6dc8,
            0xde9b, 0xfff2, 0xfc48, 0x0088, 0, 1, 0xfc48, 0x0009, 0, 2, 0xff2b, 0x6dc8,
            0xde9b, 0xffe6, 0xfc48, 0x0088, 0, 1, 0xfc48, 0x0008, 0, 2, 0xff2b, 0x6dc9);
        var report = inspect(out);
        assertEquals(3, report.delayedCalls().size());
        assertTrue(report.delayedCalls().stream().allMatch(DbmdxOperands.DelayPacket::complete));
        assertTrue(report.literalChoices().isEmpty());
    }

    @Test
    void stopsAtUnknownWordsAndDoesNotJoinAdjacentLoadRecords() {
        var out = new ByteArrayOutputStream();
        DbmdxFixture.record(out, 1, 0x100,
            0xde9b, 0xfffe, 0x5e48, 0x1234, 0x5e48,
            0xde9b, 0xfff9, 0x5e48);
        DbmdxFixture.record(out, 1, 0x108, 0x5e08, 0x1234, 0x5e48);
        var report = inspect(out);
        assertEquals(2, report.delayedCalls().size());
        for (var packet : report.delayedCalls()) {
            assertFalse(packet.complete());
            assertEquals(1, packet.instructions().size());
        }
        assertTrue(report.literalChoices().isEmpty());
    }
}
