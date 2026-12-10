package mtk_mddb.core;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.ByteArrayOutputStream;
import java.util.List;
import org.junit.jupiter.api.Test;

class DbmdxArithmeticTest {
    @Test
    void recoversClockFieldAndVariableOperandsAcrossRelocatedCode() {
        var out = new ByteArrayOutputStream();
        DbmdxFixture.record(out, 1, 0x18000,
            // Stock PLL field, 13 bits at bit 8, and SAR divider field.
            0xff03, 0x5199, 0xff02, 0x9d88,
            // Insert a 10-bit field shifted left 14 or 16 bits.
            0xff89, 0xcfb9, 0xff8a, 0x0f89,
            // Negative shift count; separate direction from raw selector.
            0xff8f, 0xef88,
            0xfc00, 0x0180, 0xff00, 0x3fff,
            0xfc08, 0x0180, 0x4000, 0,
            0xfc28, 0x0186, 0, 0x0800,
            0x6171, 0xff2b, 0x8dc9, 0x3212, 0x6212,
            // Not the corroborated extraction/shift forms.
            0xff00, 0x0180, 0xff07, 0xff80,
            0xff89, 0x1b00, 0xfc00, 0x0180);
        out.writeBytes(new byte[4]);
        byte[] source = DbmdxFirmware.repairChecksum(out.toByteArray());
        var report = DbmdxArithmetic.inspect(source, DbmdxFirmware.parse(source));
        assertEquals(8, report.arithmetic().size());
        var fields = report.arithmetic();
        assertEquals(new DbmdxArithmetic.Arithmetic(0x18000, DbmdxArithmetic.Operation.EXTRACT,
            2, 9, 1, null, 8, 13, null), fields.get(0));
        assertEquals(14, fields.get(1).startBit());
        assertEquals(10, fields.get(1).width());
        assertEquals(14, fields.get(2).shift());
        assertEquals(3, fields.get(2).destinationSelector());
        assertEquals(16, fields.get(3).shift());
        assertEquals(-1, fields.get(4).shift());
        assertEquals(0xff003fffL, fields.get(5).immediate());
        assertEquals(DbmdxArithmetic.Operation.OR, fields.get(6).operation());
        assertEquals(DbmdxArithmetic.Operation.CLEAR, fields.get(7).operation());
        // Slot relocation is independent of the instruction's PMEM location.
        assertEquals(List.of(
            new DbmdxArithmetic.VariableAccess(0x18016, DbmdxArithmetic.VariableOperation.SHORT_READ, 1, 0x171, null),
            new DbmdxArithmetic.VariableAccess(0x18017, DbmdxArithmetic.VariableOperation.LONG_WRITE, 2, 0x171, 9),
            new DbmdxArithmetic.VariableAccess(0x18019, DbmdxArithmetic.VariableOperation.SHORT_WRITE, 1, 0x212, null),
            new DbmdxArithmetic.VariableAccess(0x1801a, DbmdxArithmetic.VariableOperation.SHORT_READ, 1, 0x212, null)
        ), report.variables().stream().filter(v -> v.slot() == 0x171 || v.slot() == 0x212).toList());
    }

    @Test
    void matchesBothDelayedLoggerFormsWithoutConfusingNeighboringLoads() {
        var out = new ByteArrayOutputStream();
        DbmdxFixture.record(out, 1, 0x100,
            0x6171, 0xfc5b, 0x6180, 0xffff, 0xfffb,
            0x5e48, 0xfc48, 0x0188, 0x0501, 0xc000, 0x5e48,
            0x6212, 0xde9b, 0xfff2, 0x5e48, 0x5e08, 0x200, 0x5e48,
            // A delay count of two cannot carry the three argument instructions.
            0x6173, 0xfc5b, 0x4180, 0xffff, 0xffe9,
            0x5e48, 0xfc48, 0x0188, 0x0501, 0xc000, 0x5e48);
        DbmdxFixture.record(out, 2, 0x0501c000, "GLB = %9d\n\0".chars().toArray());
        DbmdxFixture.record(out, 2, 0x200, "ncycl_per_usec = %d\n\0".chars().toArray());
        out.writeBytes(new byte[4]);
        byte[] source = DbmdxFirmware.repairChecksum(out.toByteArray());
        var diagnostics = DbmdxArithmetic.inspect(source, DbmdxFirmware.parse(source)).diagnosticVariables();
        assertEquals(2, diagnostics.size());
        assertEquals(new DbmdxArithmetic.DiagnosticVariable(0x100, 0x171, 0x101, 0x100,
            0x106, 0x0501c000, "GLB", "GLB = %9d\n"), diagnostics.get(0));
        assertEquals(new DbmdxArithmetic.DiagnosticVariable(0x10b, 0x212, 0x10c, 0x100,
            0x10f, 0x200, "ncycl_per_usec", "ncycl_per_usec = %d\n"), diagnostics.get(1));
    }

    @Test
    void tracesArbitraryMaskChainsWithoutCrossingUnknownInstructionsOrAddressClobbers() {
        var out = new ByteArrayOutputStream();
        DbmdxFixture.record(out, 1, 0x100,
            0xfc48, 0x0181, 0x0300, 0x20, 0xfa40, 0x01c1,
            // Copy via a different selector, then set and clear overlapping bits.
            0xfc00, 0x01a0, 0xffff, 0xf0ff,
            0xfc08, 0x0182, 0, 0x0f01,
            0xfc28, 0x0180, 0, 0x0102,
            0xfa40, 0x05c1,
            // A different target address register is not presumed identical.
            0xfc48, 0x0181, 0x0300, 0x20, 0xfa40, 0x01c1,
            0xfc08, 0x0180, 0, 1, 0xfa40, 0x05c2,
            // Neither a clobbered address nor an unknown instruction permits a result.
            0xfc48, 0x0181, 0x0300, 0x20, 0xfa40, 0x01c1,
            0xfc00, 0x0190, 0xffff, 0xfffe, 0xfa41, 0x05c1,
            0xfc48, 0x0181, 0x0300, 0x20, 0xfa40, 0x01c1,
            0xfc08, 0x0180, 0, 1, 0x1234, 0xfa40, 0x05c1,
            // Direct data-space read/modify/write with matching address.
            0xfc50, 0x01c0, 0x0280, 0x0000, 0xfc28, 0x0180, 0, 0x000f,
            0xfc50, 0x05c0, 0x0280, 0x0000,
            // Short mask form applied to full accumulator selector 8.
            0xfc50, 0x01c8, 0x0280, 0x0004, 0x8fec, 0x3fff,
            0xfc50, 0x05c8, 0x0280, 0x0004);
        out.writeBytes(new byte[4]);
        byte[] source = DbmdxFirmware.repairChecksum(out.toByteArray());
        var updates = DbmdxArithmetic.inspect(source, DbmdxFirmware.parse(source)).maskUpdates();
        assertEquals(3, updates.size());
        var indirect = updates.getFirst();
        assertEquals(0x03000020L, indirect.address());
        assertEquals(0xfffff0fcL, indirect.preserveMask());
        assertEquals(0x00000e01L, indirect.setMask());
        assertEquals(List.of(0x106L, 0x10aL, 0x10eL), indirect.operationWords());
        var direct = updates.get(1);
        assertEquals(DbmdxRegisterAccess.Form.DIRECT_DATA, direct.form());
        assertEquals(0x02800000L, direct.address());
        assertEquals(0xfffffff0L, direct.preserveMask());
        assertEquals(0, direct.setMask());
        var shortMask = updates.getLast();
        assertEquals(0x02800004L, shortMask.address());
        assertEquals(0xffffc000L, shortMask.preserveMask());
        assertEquals(0, shortMask.setMask());
    }
}
