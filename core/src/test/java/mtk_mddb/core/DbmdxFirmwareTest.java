package mtk_mddb.core;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.Test;

class DbmdxFirmwareTest {
    @Test
    void separatesHarvardSpacesAndPreservesLoadOrder() {
        byte[] source = DbmdxFixture.image();
        var image = DbmdxFirmware.parse(source);
        assertEquals(4, image.segments().size());
        assertEquals("b4d22205", image.checksumHex());
        assertEquals(0x0501c000, image.segments().getFirst().wordAddress());
        assertArrayEquals(new byte[] {(byte) 0xef, (byte) 0xbe, (byte) 0xff, (byte) 0xff},
            DbmdxFirmware.extract(source, image.segments().get(2)));
        assertEquals(0x100, DbmdxFirmware.resetTarget(source, image));
        assertEquals(List.of(new DbmdxFirmware.Branch(0x101, 0x100, DbmdxFirmware.FlowKind.ABSOLUTE, 0x0e00, null, true, DbmdxFirmware.FlowEffect.JUMP, 2, null),
            new DbmdxFirmware.Branch(0x103, 0x100, DbmdxFirmware.FlowKind.RELATIVE_32, 0xfc59, 0x0180, true, DbmdxFirmware.FlowEffect.JUMP, 4, 0),
            new DbmdxFirmware.Branch(0x107, 0x100, DbmdxFirmware.FlowKind.RELATIVE_32, 0xfc5b, 0x6180, true, DbmdxFirmware.FlowEffect.CALL, 4, 3),
            new DbmdxFirmware.Branch(0x10b, 0x100, DbmdxFirmware.FlowKind.RELATIVE_16, 0xde9b, null, true, DbmdxFirmware.FlowEffect.CALL, 2, 3),
            new DbmdxFirmware.Branch(0x118, 0x100, DbmdxFirmware.FlowKind.RELATIVE_16, 0xfe19, 0x4000, true, DbmdxFirmware.FlowEffect.CONDITIONAL_JUMP, 3, 2),
            new DbmdxFirmware.Branch(0x11b, 0x100, DbmdxFirmware.FlowKind.ABSOLUTE, 0xfc58, 0x6181, true, DbmdxFirmware.FlowEffect.CONDITIONAL_JUMP, 4, 3),
            new DbmdxFirmware.Branch(0, 0x100, DbmdxFirmware.FlowKind.ABSOLUTE, 0x0e00, null, true, DbmdxFirmware.FlowEffect.JUMP, 2, null)), DbmdxFirmware.branchCandidates(source, image));
    }

    @Test
    void decodesRelocatedControlFlowAndHighWordFirstImmediates() {
        var out = new java.io.ByteArrayOutputStream();
        DbmdxFixture.record(out, 1, 0, 0x0e40, 0x0010);
        DbmdxFixture.record(out, 1, 0x10010,
            0xd29b, 0xfffe, 0xfc5b, 0x6180, 0xffff, 0xfffa,
            0x0e45, 0x0010, 0x0e80, 0x0010, 0xfc48, 0x0188, 0x0501, 0xc000);
        DbmdxFixture.record(out, 2, 0x0501c000, 0x41, 0);
        out.writeBytes(new byte[4]);
        byte[] source = DbmdxFirmware.repairChecksum(out.toByteArray());
        var image = DbmdxFirmware.parse(source);
        assertEquals(0x10010, DbmdxFirmware.resetTarget(source, image));
        assertEquals(List.of(
            new DbmdxFirmware.Branch(0, 0x10010, DbmdxFirmware.FlowKind.ABSOLUTE, 0x0e40, null, true, DbmdxFirmware.FlowEffect.JUMP, 2, null),
            new DbmdxFirmware.Branch(0x10010, 0x10010, DbmdxFirmware.FlowKind.RELATIVE_16, 0xd29b, null, true, DbmdxFirmware.FlowEffect.CALL, 2, 0),
            new DbmdxFirmware.Branch(0x10012, 0x10010, DbmdxFirmware.FlowKind.RELATIVE_32, 0xfc5b, 0x6180, true, DbmdxFirmware.FlowEffect.CALL, 4, 3),
            new DbmdxFirmware.Branch(0x10016, 0x10010, DbmdxFirmware.FlowKind.ABSOLUTE, 0x0e45, null, true, DbmdxFirmware.FlowEffect.CONDITIONAL_JUMP, 2, null),
            new DbmdxFirmware.Branch(0x10018, 0x20010, DbmdxFirmware.FlowKind.ABSOLUTE, 0x0e80, null, false, DbmdxFirmware.FlowEffect.JUMP, 2, null)),
            DbmdxFirmware.branchCandidates(source, image));
        assertEquals(List.of(new DbmdxFirmware.Immediate(0x1001a, 0x0188, 0x0501c000, true)),
            DbmdxFirmware.immediateCandidates(source, image));
    }

    @Test
    void distinguishesDelayedAbsoluteAndRelativeBranchesAndCallSlots() {
        var out = new java.io.ByteArrayOutputStream();
        DbmdxFixture.record(out, 1, 0x10000,
            0xfe19, 0x4000, 0xfffd, // relative from the end of a three-word instruction
            0xfc58, 0x6181, 1, 0, // absolute, not relative
            0xfc58, 0x2180, 1, 0, // unconditional delayed branch
            0xd69b, 0xfff3,
            0xda9b, 0xfff1,
            0xfc5b, 0x0180, 0xffff, 0xffed,
            0xfe19, 0xffff, 0xfff0, // invalid selector
            0xfc58, 0x6181, 0x1234, 0x5678); // invalid 18-bit absolute target
        out.writeBytes(new byte[4]);
        byte[] source = DbmdxFirmware.repairChecksum(out.toByteArray());
        var branches = DbmdxFirmware.branchCandidates(source, DbmdxFirmware.parse(source));
        assertEquals(6, branches.size());
        assertEquals(List.of(0x10000L, 0x10000L, 0x10000L, 0x10000L, 0x10000L, 0x10000L),
            branches.stream().map(DbmdxFirmware.Branch::targetWord).toList());
        assertEquals(List.of(2, 3, 1, 1, 2, 0),
            branches.stream().map(DbmdxFirmware.Branch::candidateDelayInstructions).toList());
        assertEquals(List.of(3, 4, 4, 2, 2, 4),
            branches.stream().map(DbmdxFirmware.Branch::instructionWords).toList());
        assertEquals(DbmdxFirmware.FlowEffect.CONDITIONAL_JUMP, branches.get(0).effect());
        assertEquals(DbmdxFirmware.FlowEffect.CONDITIONAL_JUMP, branches.get(1).effect());
        assertEquals(DbmdxFirmware.FlowEffect.JUMP, branches.get(2).effect());
    }

    @Test
    void recoversBankArgumentsInBothBusAndStringAddressForms() {
        var out = new java.io.ByteArrayOutputStream();
        DbmdxFixture.record(out, 1, 0,
            0xfc4e, 0x0989, 0x0500, 0, 0x5e0a, 0x18, 0xfc48, 0x0188, 0x0501, 0xc000,
            0x5e0a, 0x4a, 0x5e1d, 0x0500, 0x5e08, 0x100,
            0x7f60, 0x5e0a, 0x34, 0xfe0a, 0x0988, 0x104,
            0xfc4e, 0x0989, 0x0700, 0, 0x5e0a, 0x14, 0x5e08, 0x200);
        DbmdxFixture.record(out, 2, 0x0501c000, 'T', 'I', 'M', 'E', 'R', '0', 0);
        DbmdxFixture.record(out, 2, 0x100, 'D', 'D', 'F', 0, 'U', 'A', 'R', 'T', '0', 0);
        DbmdxFixture.record(out, 2, 0x200, 'S', 'P', 'I'); // missing terminator
        out.writeBytes(new byte[4]);
        byte[] source = DbmdxFirmware.repairChecksum(out.toByteArray());
        var image = DbmdxFirmware.parse(source);
        assertEquals(List.of(
            new DbmdxFirmware.DiagnosticBank(DbmdxFirmware.DumpBus.PERIPHERAL,
                "TIMER0", 0x05000000, 0x18, 0, 0x0501c000),
            new DbmdxFirmware.DiagnosticBank(DbmdxFirmware.DumpBus.AUDIO,
                "DDF", 0x05000000, 0x4a, 10, 0x100),
            new DbmdxFirmware.DiagnosticBank(DbmdxFirmware.DumpBus.PERIPHERAL,
                "UART0", 0, 0x34, 16, 0x104)),
            DbmdxFirmware.diagnosticBanks(source, image));
    }

    @Test
    void fragmentedUnsortedHarvardImagesKeepCandidateOrderAndMappedExtents() {
        var out = new java.io.ByteArrayOutputStream();
        int regions = 8192;
        for (int i = regions - 1; i >= 0; i--) {
            DbmdxFixture.record(out, 1, 0x10000 + i * 8,
                0xd29b, 0xfffe, 0xfc48, 0x0188, 0x8000, i * 2 + (i & 1));
            DbmdxFixture.record(out, 2, 0x80000000 + i * 2, i);
        }
        DbmdxFixture.record(out, 2, -1, 0x1234);
        DbmdxFixture.record(out, 2, 0x10000, 0x42);
        DbmdxFixture.record(out, 1, 0, 0x0e40, 0);
        out.writeBytes(new byte[4]);
        byte[] source = DbmdxFirmware.repairChecksum(out.toByteArray());
        var image = DbmdxFirmware.parse(source);
        assertEquals(0x10000, DbmdxFirmware.resetTarget(source, image));
        var branches = DbmdxFirmware.branchCandidates(source, image);
        var immediates = DbmdxFirmware.immediateCandidates(source, image);
        assertEquals(regions + 1, branches.size());
        assertEquals(regions, immediates.size());
        for (int j = 0; j < regions; j++) {
            int i = regions - 1 - j;
            long code = 0x10000L + i * 8;
            assertEquals(new DbmdxFirmware.Branch(code, code, DbmdxFirmware.FlowKind.RELATIVE_16,
                0xd29b, null, true, DbmdxFirmware.FlowEffect.CALL, 2, 0), branches.get(j));
            assertEquals(new DbmdxFirmware.Immediate(code + 2, 0x0188,
                0x80000000L + i * 2 + (i & 1), (i & 1) == 0), immediates.get(j));
        }
        var arithmetic = DbmdxArithmetic.inspect(source, image);
        var packets = DbmdxOperands.inspect(source, image, arithmetic).delayedCalls();
        assertEquals(regions, packets.size());
        assertEquals(branches.getFirst().sourceWord(), packets.getFirst().callWord());
        assertEquals(0x10000, packets.getLast().callWord());
        assertEquals(0x42, Short.toUnsignedInt(ByteBuffer.wrap(
            DbmdxFirmware.extract(source, image.segmentAt(DbmdxFirmware.Space.DATA, 0x10000, 1)))
            .order(ByteOrder.LITTLE_ENDIAN).getShort()));
        assertEquals(0xffffffffL, image.segmentAt(DbmdxFirmware.Space.DATA, 0xffffffffL, 1).wordAddress());
        assertNull(image.segmentAt(DbmdxFirmware.Space.DATA, 0xffffffffL, 2));
        assertNull(image.segmentAt(DbmdxFirmware.Space.DATA, 0x100000000L, 1));
        assertNull(image.segmentAt(DbmdxFirmware.Space.PROGRAM, 0x10006, 1));
        assertNull(image.segmentAt(DbmdxFirmware.Space.PROGRAM, 0x10005, 2));
        assertArrayEquals(source, DbmdxFirmware.repairChecksum(source));
    }

    @Test
    void detectsCorruptionAndRepairsChecksumWithoutMutatingInput() {
        byte[] source = DbmdxFixture.image();
        assertArrayEquals(source, DbmdxFirmware.repairChecksum(source));
        byte[] changed = source.clone();
        changed[10]++;
        assertThrows(IllegalArgumentException.class, () -> DbmdxFirmware.parse(changed));
        byte[] repaired = DbmdxFirmware.repairChecksum(changed);
        assertEquals(0x42, Byte.toUnsignedInt(repaired[10]));
        assertEquals(Byte.toUnsignedInt(source[source.length - 4]) + 1,
            Byte.toUnsignedInt(repaired[repaired.length - 4]));
        assertEquals(source[source.length - 4], changed[changed.length - 4]);
        DbmdxFirmware.parse(repaired);
    }

    @Test
    void rejectsTruncationUnknownTypesAndOverflowingRanges() {
        byte[] source = DbmdxFixture.image();
        assertThrows(IllegalArgumentException.class,
            () -> DbmdxFirmware.parse(Arrays.copyOf(source, source.length - 2)));
        byte[] wrongType = source.clone();
        wrongType[1] = 3;
        assertThrows(IllegalArgumentException.class, () -> DbmdxFirmware.parse(wrongType));
        byte[] huge = source.clone();
        ByteBuffer.wrap(huge).order(ByteOrder.LITTLE_ENDIAN).putInt(2, -1);
        assertThrows(IllegalArgumentException.class, () -> DbmdxFirmware.parse(huge));
        byte[] wrapped = source.clone();
        ByteBuffer.wrap(wrapped).order(ByteOrder.LITTLE_ENDIAN).putInt(6, -1);
        assertThrows(IllegalArgumentException.class, () -> DbmdxFirmware.parse(wrapped));
    }

    @Test
    void rejectsUnmappedVectorsAndOverlapsForStaticMapping() {
        byte[] source = DbmdxFixture.image();
        var b = ByteBuffer.wrap(source).order(ByteOrder.LITTLE_ENDIAN);
        b.putShort(source.length - 6, (short) 0x300);
        byte[] badVector = DbmdxFirmware.repairChecksum(source);
        var wrongVector = DbmdxFirmware.parse(badVector);
        assertThrows(IllegalArgumentException.class, () -> DbmdxFirmware.resetTarget(badVector, wrongVector));
        b.putShort(source.length - 6, (short) 0x100);
        b.putInt(6, 0x100);
        byte[] badOverlap = DbmdxFirmware.repairChecksum(source);
        var overlap = DbmdxFirmware.parse(badOverlap);
        assertThrows(IllegalArgumentException.class, () -> DbmdxFirmware.resetTarget(badOverlap, overlap));
        assertThrows(IllegalArgumentException.class, () -> DbmdxFirmware.branchCandidates(badOverlap, overlap));
        assertThrows(IllegalArgumentException.class, () -> DbmdxFirmware.immediateCandidates(badOverlap, overlap));
        assertThrows(IllegalArgumentException.class, () -> DbmdxFirmware.diagnosticBanks(badOverlap, overlap));
        assertThrows(IllegalArgumentException.class, () -> DbmdxFilters.inspect(badOverlap, overlap));
        assertArrayEquals(badOverlap, DbmdxFirmware.repairChecksum(badOverlap));
    }
}
