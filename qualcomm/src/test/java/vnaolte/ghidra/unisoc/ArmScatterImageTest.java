package vnaolte.ghidra.unisoc;

import static org.junit.jupiter.api.Assertions.*;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import org.junit.jupiter.api.Test;

class ArmScatterImageTest {
    @Test void overlappingBackreference() throws IOException {
        var result = ArmScatterImage.decode(new byte[]{0x22, 65, 1, 0}, 0, 4, 5, ArmScatterImage.Codec.WIDE_DISTANCE);
        assertArrayEquals(new byte[]{65,65,65,65,65}, result.bytes());
        assertEquals(3, result.consumed());
    }
    @Test void extendedLiteralCount() throws IOException {
        var result = ArmScatterImage.decode(new byte[]{0,4,0,1,2,3}, 0, 6, 3, ArmScatterImage.Codec.WIDE_DISTANCE);
        assertArrayEquals(new byte[]{1,2,3}, result.bytes());
    }
    @Test void emptyTokenThenLiteral() throws IOException {
        var result = ArmScatterImage.decode(new byte[]{1,0,2,0,42},0,5,1, ArmScatterImage.Codec.WIDE_DISTANCE);
        assertArrayEquals(new byte[]{42},result.bytes());
        assertEquals(5,result.consumed());
    }
    @Test void malformedStreams() {
        assertThrows(IOException.class, () -> ArmScatterImage.decode(new byte[]{0x22,65,0},0,3,5, ArmScatterImage.Codec.WIDE_DISTANCE));
        assertThrows(IOException.class, () -> ArmScatterImage.decode(new byte[]{0x22,65},0,2,5, ArmScatterImage.Codec.WIDE_DISTANCE));
        assertThrows(IOException.class, () -> ArmScatterImage.decode(new byte[]{0x22,65,1},0,3,4, ArmScatterImage.Codec.WIDE_DISTANCE));
        assertThrows(IOException.class, () -> ArmScatterImage.decode(new byte[]{0,0,0},0,3,1, ArmScatterImage.Codec.WIDE_DISTANCE));
    }
    @Test void signedAnchorAndZeroSource() throws IOException {
        byte[] b = new byte[128];
        ByteBuffer table = ByteBuffer.wrap(b).order(ByteOrder.LITTLE_ENDIAN);
        table.putInt(64,-48).putInt(68,-16);
        table.putInt(16,0x1060).putInt(20,0x2000).putInt(24,16).putInt(28,0x0f);
        table.putInt(32,0xffffffff).putInt(36,0x3000).putInt(40,64).putInt(44,0x1008);
        var regions = ArmScatterImage.parse(b,0x1000,0x1040,0x1004,0x1000,0x1008);
        assertEquals(ArmScatterImage.Operation.COPY,regions.get(0).operation());
        assertEquals(ArmScatterImage.Operation.ZERO,regions.get(1).operation());
        table.putInt(36,0x2008);
        assertThrows(IOException.class, () -> ArmScatterImage.parse(b,0x1000,0x1040,0x1004,0x1000,0x1008));
    }
    @Test void xmmShortDistanceAndZeroFill() throws IOException {
        var codec = ArmScatterImage.Codec.SHORT_DISTANCE_ZERO_FILL;
        // Two literals then three zero bytes, followed by an overlapping back-reference.
        var result = ArmScatterImage.decode(new byte[]{0x33, 65, 66, 0x19, 5}, 0, 5, 8, codec);
        assertArrayEquals(new byte[]{65,66,0,0,0,65,66,0}, result.bytes());
        assertEquals(5, result.consumed());
        // Extended literal count, extended zero-run count, then a short-distance match.
        result = ArmScatterImage.decode(new byte[]{0,3,2,7,8,0x09,0,1}, 0, 8, 6, codec);
        assertArrayEquals(new byte[]{7,8,0,0,0,0}, result.bytes());
        assertEquals(8, result.consumed());
    }

    @Test void xmmMalformedStreams() {
        var codec = ArmScatterImage.Codec.SHORT_DISTANCE_ZERO_FILL;
        assertThrows(IOException.class, () -> ArmScatterImage.decode(new byte[]{0x31}, 0, 1, 2, codec));
        assertThrows(IOException.class, () -> ArmScatterImage.decode(new byte[]{0x19,1}, 0, 2, 3, codec));
        assertThrows(IOException.class, () -> ArmScatterImage.decode(new byte[]{0x1a,65,0}, 0, 3, 4, codec));
        assertThrows(IOException.class, () -> ArmScatterImage.decode(new byte[]{0,0,0}, 0, 3, 1, codec));
    }
}
