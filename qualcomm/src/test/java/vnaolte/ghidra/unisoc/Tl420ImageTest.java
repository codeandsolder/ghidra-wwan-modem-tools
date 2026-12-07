package vnaolte.ghidra.unisoc;

import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.HexFormat;
import org.junit.jupiter.api.Test;

class Tl420ImageTest {
    private static byte[] image(Tl420Image.Core core) {
        byte[] bytes = new byte[core.localOffset + core.localLength + 0x100];
        ByteBuffer b = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        if (core == Tl420Image.Core.GDSP) {
            b.position(core.entryOffset).put(HexFormat.of().parseHex("0200021908d3e6d7d813b04408dbe6d72801171908d3e6d7"));
            b.position(0x1f0).putInt(0xac88c0).putInt((int) (core.ddrBase + core.localOffset))
                .putInt(0x01300000).putInt(core.localLength);
        }
        else {
            b.position(core.entryOffset).put(HexFormat.of().parseHex("00000000c86c0059"));
            b.position(0x500).put(HexFormat.of().parseHex("0002c44400732401171900dbe6d7"));
            int source = (int) (core.ddrBase + core.localOffset);
            b.position(bytes.length - 32).putInt(source + core.localLength).putInt(source)
                .putInt(0x89dee000).putInt(source).putInt(0x01000000).putInt(0x01100000)
                .putInt(0x3a800).putInt(core.localLength);
        }
        return bytes;
    }

    private static void operand(ByteBuffer b, int offset, long value, int opcode, int extension) {
        b.position(offset).putInt((int) value).putShort((short) opcode).putShort((short) extension);
    }

    @Test
    void acceptsCorroboratedLayoutsAndRejectsMismatchedOrTruncatedImages() throws IOException {
        verifyLayout(Tl420Image.Core.GDSP, Tl420Image.Core.LDSP);
        verifyLayout(Tl420Image.Core.LDSP, Tl420Image.Core.GDSP);
    }

    private static void verifyLayout(Tl420Image.Core core, Tl420Image.Core other) throws IOException {
        byte[] bytes = image(core);
        Tl420Image.validate(bytes, core);
        assertEquals(0, core.executionByte(core.localOffset));
        assertEquals(core.localLength - 1L, core.executionByte(core.localOffset + core.localLength - 1));
        assertEquals(core.ddrBase + core.entryOffset, core.executionByte(core.entryOffset));
        assertThrows(IOException.class, () -> Tl420Image.validate(new byte[bytes.length], core));
        assertThrows(IOException.class, () -> Tl420Image.validate(new byte[32], core));
        assertThrows(IOException.class, () -> Tl420Image.validate(bytes, other));
        bytes[core.entryOffset] ^= 1;
        assertThrows(IOException.class, () -> Tl420Image.validate(bytes, core));
    }

    @Test
    void distinguishesWordOperandsBytePointersAndIndirectSequences() throws IOException {
        var core = Tl420Image.Core.LDSP;
        byte[] bytes = image(core);
        var b = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        operand(b, 0x600, 0x0158100c, 0x7308, 0xd7e6);
        b.position(0x608).putShort((short) 0x7fe8).putShort((short) 0xc4ce)
            .putShort((short) 0x4308).putShort((short) 0x20e2);
        operand(b, 0x620, 0xac0806, 0xd301, 0xd7e6);
        operand(b, 0x630, 0x1f000000, 0x7302, 0xd7e6);
        operand(b, 0x638, 0xac0806, 0xdb02, 0xd7e6);
        operand(b, 0x650, 0xac1000, 0x7308, 0xd7e6);
        operand(b, 0x660, 0xac0807, 0xdb08, 0xd7e6); // unaligned
        operand(b, 0x670, 0x0158100c, 0x7308, 0xd7e6);
        b.position(0x678).putShort((short) 0x3fe8).putShort((short) 0xc4ce)
            .putShort((short) 0x1020).putShort((short) 0x20e0); // incomplete sequence
        operand(b, 0x690, 0xa86880, 0xdb00, 0xd7e6);
        var rows = Tl420Image.scan(bytes, core);
        assertTrue(rows.stream().anyMatch(x -> x.fileOffset() == 0x690 && x.targetByte() == 0x0150d100
            && x.evidence().startsWith("WTLCP_SLEEP_CANDIDATE:")));
        assertTrue(rows.stream().anyMatch(x -> x.fileOffset() == 0x600 && x.kind() == Tl420Image.Kind.BYTE_POINTER
            && x.targetByte() == 0x0158100c));
        assertTrue(rows.stream().anyMatch(x -> x.fileOffset() == 0x608 && x.kind() == Tl420Image.Kind.INDIRECT_SEQUENCE));
        assertTrue(rows.stream().anyMatch(x -> x.fileOffset() == 0x620 && x.kind() == Tl420Image.Kind.DIRECT_READ
            && x.targetByte() == 0x0158100c));
        assertTrue(rows.stream().anyMatch(x -> x.fileOffset() == 0x638 && x.kind() == Tl420Image.Kind.DIRECT_WRITE
            && x.immediate() != null && x.immediate() == 0x1f000000L));
        assertTrue(rows.stream().anyMatch(x -> x.fileOffset() == 0x650 && x.kind() == Tl420Image.Kind.WORD_POINTER
            && x.targetByte() == 0x01582000));
        assertFalse(rows.stream().anyMatch(x -> x.fileOffset() == 0x660 || x.fileOffset() == 0x678));
        assertTrue(rows.stream().anyMatch(x -> x.fileOffset() == 0x506 && x.immediate() != null
            && x.immediate() == 0x44c40200L && x.targetByte() == 0x322e0248));
    }

    @Test
    void resolvesRelativeAnchorsInLocalAndDdrViewsWithoutClaimingFlow() throws IOException {
        for (var core : Tl420Image.Core.values()) {
            byte[] bytes = image(core);
            var b = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
            int local = core.localOffset + 0x100;
            for (int i = 0; i < 16; i++) {
                bytes[local + i] = (byte) i;
                bytes[0x700 + i] = (byte) (i + 1);
            }
            int site = core.localOffset + 0x200;
            operand(b, site, -0x80, 0x3360, 0xd7ea);
            operand(b, site + 0x20, (core.ddrBase + 0x700 - 0x220) / 2, 0xf360, 0xd7ea);
            operand(b, 0x740, (0x100 - core.ddrBase - 0x740) / 2, 0xb360, 0xd7ea);
            operand(b, site + 0x40, 0x100, 0x7360, 0xd7ea); // zero-filled target
            var rows = Tl420Image.scan(bytes, core);
            assertTrue(rows.stream().anyMatch(x -> x.fileOffset() == site && x.targetByte() == 0x100));
            assertTrue(rows.stream().anyMatch(x -> x.fileOffset() == site + 0x20 && x.targetByte() == core.ddrBase + 0x700));
            assertTrue(rows.stream().anyMatch(x -> x.fileOffset() == 0x740 && x.targetByte() == 0x100));
            assertFalse(rows.stream().anyMatch(x -> x.fileOffset() == site + 0x40));
        }
    }

    @Test
    void rejectsDuplicateLteMetadataAndMissingGsmSource() {
        var lte = Tl420Image.Core.LDSP;
        byte[] bytes = image(lte);
        System.arraycopy(bytes, bytes.length - 32, bytes, 0x800, 32);
        assertThrows(IOException.class, () -> Tl420Image.validate(bytes, lte));
        var gsm = Tl420Image.Core.GDSP;
        byte[] gsmBytes = image(gsm);
        ByteBuffer.wrap(gsmBytes).order(ByteOrder.LITTLE_ENDIAN).putInt(0x1f4, 0);
        assertThrows(IOException.class, () -> Tl420Image.validate(gsmBytes, gsm));
    }
}
