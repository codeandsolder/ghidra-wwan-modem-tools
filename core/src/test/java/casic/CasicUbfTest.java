package casic;

import static org.junit.jupiter.api.Assertions.*;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.zip.CRC32;
import org.junit.jupiter.api.Test;

class CasicUbfTest {
    private static ByteBuffer little(byte[] b) { return ByteBuffer.wrap(b).order(ByteOrder.LITTLE_ENDIAN); }

    private static byte[] fixture(int start, int end, int mask) {
        byte[] plain = new byte[end + 20];
        ByteBuffer p = little(plain);
        p.putInt(0, 0x10010000).putInt(4, 0x10000001 + start + 16);
        p.putInt(8, 0x10000101);
        p.putInt(start + 16, 0x47702000);
        p.putInt(end - 20, 0x10000000 + end - 3);
        p.putInt(end - 16, 0x10008000).putInt(end - 12, 0x1000);
        p.putInt(end - 8, 0x10000101).putInt(end - 4, 0x68616820);
        p.putInt(end, 0x22003408).putInt(end + 4, 0x5442e000);
        p.putInt(end + 8, 0xd5fc3901).putInt(end + 12, 0x4770);
        byte[] gns = CasicUbf.transform(plain, new CasicUbf.ScrambleRegion(start, end, mask));
        CRC32 crc = new CRC32();
        crc.update(gns, 0, gns.length - 4);
        // zlib-style CRC output complemented to give the observed 0xffffffff residue.
        little(gns).putInt(gns.length - 4, ~(int)crc.getValue());
        int offset = start == 0x240 ? 0x180 : 0x100;
        byte[] ubf = new byte[offset + gns.length + 4];
        ByteBuffer u = little(ubf);
        u.putShort(0, (short)0x5441).putInt(2, gns.length).putInt(6, 0x8000)
            .putInt(10, offset).putShort(14, (short)1);
        System.arraycopy(gns, 0, ubf, offset, gns.length);
        int xor = 0;
        for (int i = 0; i < gns.length; i += 4) {
            xor ^= little(gns).getInt(i);
        }
        u.putInt(ubf.length - 4, xor);
        return ubf;
    }

    @Test void structuralDecodeAtDifferentOffsetsAndMasks() {
        for (int start : new int[]{0x180, 0x240, 0x400}) {
            for (int mask : new int[]{0xbec80802, 0x64c01102}) {
                int end = 0x1800 + start;
                byte[] ubf = fixture(start, end, mask);
                assertEquals(end + 20, CasicUbf.header(ubf).length());
                assertEquals(0x8000L, CasicUbf.header(ubf).flashOffset());
                byte[] gns = CasicUbf.payload(ubf);
                var layout = CasicUbf.discoverStartup(gns);
                assertEquals(new CasicUbf.ScrambleRegion(start, end, mask), layout.region());
                assertEquals(0x10008000L, layout.zeroStart());
                assertEquals(0x1000L, layout.zeroLength());
                byte[] decoded = CasicUbf.decode(ubf);
                assertEquals(0x47702000, little(decoded).getInt(start + 16));
                assertArrayEquals(gns, CasicUbf.transform(decoded, layout.region()));
                assertEquals(2, CasicUbf.vectors(decoded).size());
            }
        }
    }

    @Test void rejectsCorruptAndUnrecognizedInputs() {
        byte[] ubf = fixture(0x180, 0x1800, 0xbec80802);
        ubf[0x300] ^= 1;
        assertThrows(IllegalArgumentException.class, () -> CasicUbf.payload(ubf));
        assertThrows(IllegalArgumentException.class, () -> CasicUbf.payload(new byte[64]));
        assertThrows(IllegalArgumentException.class, () -> CasicUbf.discoverStartup(new byte[1024]));
        assertThrows(IllegalArgumentException.class, () -> new CasicUbf.ScrambleRegion(1, 4, 0));
    }
}
