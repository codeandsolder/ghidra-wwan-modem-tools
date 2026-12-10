package mtk_mddb.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.util.List;
import org.junit.jupiter.api.Test;

class DbmdxFieldUpdatesTest {
    private static DbmdxArithmetic.Report inspect(ByteArrayOutputStream out) {
        out.writeBytes(new byte[4]);
        byte[] source = DbmdxFirmware.repairChecksum(out.toByteArray());
        return DbmdxArithmetic.inspect(source, DbmdxFirmware.parse(source));
    }

    @Test
    void recoversAdjacentIndependentFieldsWithoutAssumingValueOrPhysicalAlias() {
        var out = new ByteArrayOutputStream();
        DbmdxFixture.record(out, 1, 0x100,
            0xfc48, 0x0181, 0x0300, 8, 0xfa40, 0x01c1,
            0xfc00, 0x01a5, 0x000f, 0xc000,
            0xfc00, 0x0180, 0xfff0, 0x3fff,
            0xf908, 0x0182, 0xfa40, 0x05c1,
            0xfa40, 0x01c1,
            0xfc00, 0x01a3, 0x07e0, 0,
            0xfc00, 0x0180, 0xf81f, 0xffff,
            0xf908, 0x0182, 0xfa40, 0x05c1);
        var report = inspect(out);
        assertEquals(2, report.fieldUpdates().size());
        assertTrue(report.maskUpdates().isEmpty());
        var first = report.fieldUpdates().getFirst();
        assertEquals(0x03000008L, first.address());
        assertEquals(0xfff03fffL, first.preserveMask());
        assertEquals(0xfc000L, first.unresolvedMask());
        assertEquals(0, first.setMask());
        assertEquals(0, first.zeroMask());
        assertEquals(List.of(0x106L, 0x10aL, 0x10eL), first.operationWords());
        var second = report.fieldUpdates().getLast();
        assertEquals(first.address(), second.address());
        assertEquals(0xf81fffffL, second.preserveMask());
        assertEquals(0x07e00000L, second.unresolvedMask());
        assertEquals(0x112, second.readWord());
        assertEquals(0, second.setMask() | second.zeroMask());
        assertEquals(0xffffffffL, second.preserveMask() | second.unresolvedMask());
    }

    @Test
    void tracksMaskedUnknownShiftAndSeparatesKnownZeroAndOne() {
        var out = new ByteArrayOutputStream();
        DbmdxFixture.record(out, 1, 0x100,
            0xfc48, 0x0181, 0x0300, 0x14, 0xfa40, 0x01c1,
            0xff89, 0xcfb9, // unmodeled shift destination 3
            0xfc00, 0x01b3, 0x00ff, 0xc000,
            0xfc00, 0x0180, 0xff00, 0x3fff,
            0xf908, 0x0183,
            0xfc28, 0x0180, 0, 1,
            0xfc08, 0x0180, 0, 2,
            0xfa40, 0x05c1);
        var update = inspect(out).fieldUpdates().getFirst();
        assertEquals(0xff003ffcL, update.preserveMask());
        assertEquals(0x00ffc000L, update.unresolvedMask());
        assertEquals(1, update.zeroMask());
        assertEquals(2, update.setMask());
        assertEquals(0xffffffffL, update.preserveMask() | update.unresolvedMask()
            | update.zeroMask() | update.setMask());
    }

    @Test
    void rejectsOverlappingMergeInputsAndAddressClobbers() {
        var out = new ByteArrayOutputStream();
        DbmdxFixture.record(out, 1, 0x100,
            // Sources could both contain ones: OR, add and XOR disagree.
            0xfc48, 0x0181, 0x0300, 8, 0xfa40, 0x01c1,
            0xfc00, 0x01a5, 0, 0xff,
            0xfc00, 0x0180, 0xffff, 0xfffe,
            0xf908, 0x0182, 0xfa40, 0x05c1,
            // Even disjoint masks cannot justify a write after address clobber.
            0xfc48, 0x0181, 0x0300, 8, 0xfa40, 0x01c1,
            0xfc00, 0x0195, 0, 0xff,
            0xfc00, 0x0180, 0xffff, 0xff00,
            0xf908, 0x0181, 0xfa40, 0x05c1);
        assertTrue(inspect(out).fieldUpdates().isEmpty());
    }

    @Test
    void neverPropagatesAcrossLoadRecordBoundaries() {
        var out = new ByteArrayOutputStream();
        DbmdxFixture.record(out, 1, 0x100,
            0xfc48, 0x0181, 0x0300, 8, 0xfa40, 0x01c1);
        DbmdxFixture.record(out, 1, 0x106,
            0xfc00, 0x01a5, 0, 0xff,
            0xfc00, 0x0180, 0xffff, 0xff00,
            0xf908, 0x0182, 0xfa40, 0x05c1);
        assertTrue(inspect(out).fieldUpdates().isEmpty());
    }
}
