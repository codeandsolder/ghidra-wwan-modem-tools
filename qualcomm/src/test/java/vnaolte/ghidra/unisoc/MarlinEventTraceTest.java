package vnaolte.ghidra.unisoc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.EOFException;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;

import org.junit.jupiter.api.Test;

final class MarlinEventTraceTest {
    @Test
    void readsEveryRecordAndUnsignedSequence() throws IOException {
        byte[] block = block(0xfffffffe);
        var input = new ByteArrayInputStream(block);
        var result = MarlinEventTrace.readBlock(input).orElseThrow();
        assertEquals(0xfffffffeL, result.sequence());
        assertEquals(251, result.events().size());
        for (int i = 0; i < result.events().size(); i++) {
            assertEquals(new MarlinEventTrace.Event(0xd000 + i, 0xffff - i), result.events().get(i));
        }
        assertTrue(MarlinEventTrace.readBlock(input).isEmpty());
        assertEquals(1, MarlinEventTrace.sequenceDistance(0xffffffffL, 0));
        assertEquals(3, MarlinEventTrace.sequenceDistance(0xfffffffeL, 1));
        assertEquals(0, MarlinEventTrace.sequenceDistance(19, 19));
    }

    @Test
    void rejectsMalformedHeaderAndTruncatedBlocks() {
        byte[] block = block(1);
        for (int i : new int[]{0, 4, 6, 7, 8, 10, 16, 18, 19}) {
            byte[] corrupt = block.clone();
            corrupt[i] ^= 1;
            assertThrows(IOException.class, () -> MarlinEventTrace.readBlock(new ByteArrayInputStream(corrupt)));
        }
        for (int n : new int[]{1, 19, 20, 1023}) {
            assertThrows(EOFException.class, () -> MarlinEventTrace.readBlock(
                    new ByteArrayInputStream(Arrays.copyOf(block, n))));
        }
    }

    @Test
    void uartUsesBigEndianPairsAndDoesNotGuessAlignment() throws IOException {
        var input = new ByteArrayInputStream(new byte[]{(byte) 0xd7, 0x49, (byte) 0xfe, 0x23, 0, 0, 0, 0});
        assertEquals(new MarlinEventTrace.Event(0xd749, 0xfe23), MarlinEventTrace.readUartEvent(input).orElseThrow());
        assertEquals(new MarlinEventTrace.Event(0, 0), MarlinEventTrace.readUartEvent(input).orElseThrow());
        assertTrue(MarlinEventTrace.readUartEvent(input).isEmpty());
        assertThrows(EOFException.class, () -> MarlinEventTrace.readUartEvent(new ByteArrayInputStream(new byte[3])));
    }

    private static byte[] block(int sequence) {
        var b = ByteBuffer.allocate(1024).order(ByteOrder.LITTLE_ENDIAN);
        b.putInt(0x7e7e7e7e).putShort((short) 1020).put((byte) 0x88).put((byte) 0x9d);
        b.putShort((short) 0x5a5a);
        int sum = 1020 + 0x9d88 + 0x5a5a;
        b.putShort((short) ~((sum & 0xffff) + (sum >>> 16)));
        b.putInt(sequence).putShort((short) 1012).put((byte) 0x9d).put((byte) 0);
        for (int i = 0; i < 251; i++) {
            b.putInt(((0xd000 + i) << 16) | (0xffff - i));
        }
        return b.array();
    }
}
