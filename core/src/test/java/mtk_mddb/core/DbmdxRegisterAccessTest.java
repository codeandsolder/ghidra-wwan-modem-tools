package mtk_mddb.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.io.ByteArrayOutputStream;
import org.junit.jupiter.api.Test;

class DbmdxRegisterAccessTest {
    @Test
    void distinguishesLiteralAddressWritesFromDirectDataAccess() {
        var out = new ByteArrayOutputStream();
        DbmdxFixture.record(out, 1, 0,
            // Named timer bank from the stock diagnostic sequence.
            0xfc4e, 0x0989, 0x0500, 0, 0x5e0a, 0x18, 0x5e08, 0x100,
            0xfc48, 0x0181, 0x0500, 0x10, 0xfa40, 0x01c1,
            0x2313, 0xfc48, 0x0181, 0x0500, 0, 0xfa40, 0x05c1,
            0xfc48, 0x0180, 0x0500, 8, 0x2703, 0xfa41, 0x05c0,
            // Direct access is ordinary data memory here, not a peripheral.
            0xfc50, 0x01c8, 0, 0x100,
            // No address propagation through an unknown word or shadowed literal.
            0xfc48, 0x0181, 0x0500, 0x10, 0x1234, 0xfa40, 0x01c1,
            0xfc48, 0x0181, 0x0500, 0x10, 0x2700, 0xfa40, 0x01c1);
        DbmdxFixture.record(out, 2, 0x100, 'T', 'I', 'M', 'E', 'R', '0', 0);
        out.writeBytes(new byte[4]);
        byte[] source = DbmdxFirmware.repairChecksum(out.toByteArray());
        var accesses = DbmdxRegisterAccess.inspect(source, DbmdxFirmware.parse(source));
        assertEquals(6, accesses.size());
        var read = accesses.getFirst();
        assertEquals(0x05000010L, read.literalAddress());
        assertEquals("TIMER0", read.diagnosticBank());
        assertEquals(0x10L, read.bankOffset());
        assertEquals(DbmdxRegisterAccess.Direction.READ, read.direction());
        var firstWrite = accesses.get(1);
        assertEquals(0x05000000L, firstWrite.literalAddress());
        assertEquals(0x13L, firstWrite.literalValue());
        assertEquals(DbmdxRegisterAccess.Direction.WRITE, firstWrite.direction());
        var secondWrite = accesses.get(2);
        assertEquals(0x05000008L, secondWrite.literalAddress());
        assertEquals(3L, secondWrite.literalValue());
        var direct = accesses.get(3);
        assertEquals(new DbmdxRegisterAccess.Access(28, DbmdxRegisterAccess.Form.DIRECT_DATA,
            DbmdxRegisterAccess.Direction.READ, 8, null, 0x100L, null, null, null, true), direct);
        assertNull(accesses.get(4).literalAddress());
        assertNull(accesses.get(5).literalAddress());
    }
}
