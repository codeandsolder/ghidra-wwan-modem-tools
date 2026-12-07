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

    private static byte[] concatenate(byte[]... parts) {
        int length = 0;
        for (byte[] part : parts) {
            length += part.length;
        }
        ByteBuffer out = ByteBuffer.allocate(length);
        for (byte[] part : parts) {
            out.put(part);
        }
        return out.array();
    }

    @Test void concatenatedBlocksValidateAndSelectNavigation() {
        byte[] nav = fixture(0x180, 0x1800, 0xbec80802);
        byte[] boot = fixture(0x240, 0x1900, 0x64c01102);
        little(boot).putShort(14, (short)2).putInt(6, 0);
        byte[] cfg = fixture(0x400, 0x1a00, 0xbec80802);
        little(cfg).putShort(14, (short)3).putInt(6, 0x3e000);
        byte[] combined = concatenate(boot, nav, cfg);
        var blocks = CasicUbf.blocks(combined);
        assertEquals(3, blocks.size());
        assertEquals(boot.length, blocks.get(1).fileOffset());
        assertEquals(boot.length + nav.length, blocks.get(2).fileOffset());
        assertArrayEquals(CasicUbf.decode(nav), CasicUbf.decode(combined));
        assertThrows(IllegalArgumentException.class, () -> CasicUbf.decode(concatenate(nav, nav)));
        assertThrows(IllegalArgumentException.class, () -> CasicUbf.decode(boot));
        assertThrows(IllegalArgumentException.class, () -> CasicUbf.blocks(concatenate(nav, new byte[1])));
        combined[combined.length - 1] ^= 1;
        assertThrows(IllegalArgumentException.class, () -> CasicUbf.decode(combined));
    }

    @Test void locateRawImagesAndFlashDumps() {
        for (int scrambleStart : new int[]{0x180, 0x240, 0x400}) {
            byte[] ubf = fixture(scrambleStart, 0x2400, 0xbec80802);
            byte[] stored = CasicUbf.payload(ubf);
            byte[] decoded = CasicUbf.decode(ubf);
            var packaged = CasicUbf.locate(ubf);
            assertEquals(CasicUbf.header(ubf).payloadOffset(), packaged.sourceOffset());
            assertEquals(0x8000L, packaged.containerHeader().orElseThrow().flashOffset());
            for (int prefix : new int[]{0, 0x1000, 0x8000, 0xc234}) {
                byte[] flash = new byte[prefix + stored.length + 0x204];
                java.util.Arrays.fill(flash, (byte)0xff);
                System.arraycopy(stored, 0, flash, prefix, stored.length);
                var located = CasicUbf.locate(flash);
                assertEquals(prefix, located.sourceOffset());
                assertEquals(stored.length, located.length());
                assertTrue(located.containerHeader().isEmpty());
                assertArrayEquals(decoded, located.decoded(flash));
                flash[prefix + scrambleStart + 32] ^= 1;
                assertThrows(IllegalArgumentException.class, () -> CasicUbf.locate(flash));
            }
            assertArrayEquals(decoded, CasicUbf.decode(stored));
            assertThrows(IllegalArgumentException.class, () -> CasicUbf.locate(concatenate(stored, stored)));
            assertThrows(IllegalArgumentException.class,
                () -> CasicUbf.locate(java.util.Arrays.copyOf(stored, stored.length - 4)));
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
