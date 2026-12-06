package vnaolte.ghidra.unisoc;

import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;
import org.junit.jupiter.api.Test;

class XdspStaticStoresTest {
    private static XdspProgramImage image(int... instructions) throws IOException {
        int[] words = new int[40 + instructions.length + (instructions.length & 1)];
        Arrays.fill(words, 0xf13f);
        words[32] = 0xf1ff;
        words[33] = 0xf177;
        words[34] = 40;
        System.arraycopy(instructions, 0, words, 40, instructions.length);
        ByteBuffer bytes = ByteBuffer.allocate(words.length * 2).order(ByteOrder.LITTLE_ENDIAN);
        for (int i = 0; i < words.length; i += 2) {
            bytes.putShort((short) words[i + 1]);
            bytes.putShort((short) words[i]);
        }
        return XdspProgramImage.parse(bytes.array());
    }

    @Test
    void reconstructsScalarAndWideStoresWithLogicalAddresses() throws IOException {
        var stores = XdspStaticStores.recover(image(
                0xa202, 0x2100, 0xa20a, 1, 0x700a, 0x1234, 0x7003, 0x5678,
                0xcc96, 0xceae, 0xc1f2, 0x780c, 0xc8a7, 0xcc96, 0xa102, 0x1234,
                0xa1fa, 0xfffe));
        assertEquals(4, stores.size());
        assertEquals(new XdspStaticStores.Store(48, XdspStaticStores.Domain.PRIMARY,
                0x2100, false, 0x11234, -1, null), stores.get(0));
        assertEquals(new XdspStaticStores.Store(49, XdspStaticStores.Domain.PRIMARY,
                0x2101, true, 0x11234, 0x5678, null), stores.get(1));
        assertEquals(new XdspStaticStores.Store(53, XdspStaticStores.Domain.PRIMARY,
                0x2102, false, 0x11234, -1, null), stores.get(2));
        assertEquals(0x1234, stores.get(3).address());
        // Alternate wide W2 was not initialized, so no value should be inferred.
    }

    @Test
    void preservesUnknownsAndSeparatesDomains() throws IOException {
        var stores = XdspStaticStores.recover(image(
                0x7000, 0xbeef, 0xa184, 0x3000, 0xa178, 0x3000,
                0x7ff9, 0xa101, 0x3001, 0x1234, 0xa100, 0x3002,
                0x7808, 0xa200, 0x2000, 0xcc06, 0xcc06));
        assertEquals(3, stores.size());
        assertEquals(new XdspStaticStores.Store(42, XdspStaticStores.Domain.PRIMARY,
                0x3000, true, 0xbeef, -1, null), stores.get(0));
        assertEquals(XdspStaticStores.Domain.ALTERNATE, stores.get(1).domain());
        assertEquals(0x2000, stores.get(2).address());
    }

    @Test
    void reportsRepeatRawCountWithoutUnrollingAndResetsAfterward() throws IOException {
        var stores = XdspStaticStores.recover(image(
                0xa200, 0x2000, 0xa208, 1, 0x67e0, 0x7000, 0x13ff,
                0xf007, 49, 0xce06, 0xcc06,
                0xa202, 0x4000, 0xa20a, 1, 0x7809, 0xd003, 0x803a, 0xcc8e,
                0xa101, 0x2001));
        assertEquals(2, stores.size());
        assertEquals(new XdspStaticStores.Repeat(47, 0x13ff, true, false, 1), stores.get(0).repeat());
        assertEquals(0, stores.get(0).lane0());
        assertEquals(0, stores.get(0).lane1());
        assertEquals(new XdspStaticStores.Repeat(56, 3, false, true, 1), stores.get(1).repeat());
        assertEquals(1, stores.get(1).lane0());
    }

    @Test
    void skipsOperandWordAtMalformedRepeatEndpoint() throws IOException {
        var stores = XdspStaticStores.recover(image(
                0xd000, 43, 0x7000, 0x7001, 0x7810, 0xa100, 0x2001));
        assertEquals(1, stores.size());
        assertEquals(45, stores.getFirst().siteWord());
        assertEquals(2, stores.getFirst().lane0());
    }

    @Test
    void wideXorRetainsOnlyProvenZeroLanes() throws IOException {
        var stores = XdspStaticStores.recover(image(
                0x7808, 0x67e0, 0x67e5, 0x67e1,
                0xa180, 0x2400, 0x67e2, 0xa180, 0x2401,
                0xa100, 0x2402, 0xa181, 0x2403, 0x67ea,
                0xa182, 0x2404));
        assertEquals(4, stores.size());
        assertEquals(new XdspStaticStores.Store(44, XdspStaticStores.Domain.PRIMARY,
                0x2400, true, 0, 0, null), stores.get(0));
        assertEquals(0x2402, stores.get(1).address());
        assertEquals(1, stores.get(1).lane0());
        assertEquals(0x2403, stores.get(2).address());
        assertEquals(0x2404, stores.get(3).address());
    }

    @Test
    void invalidatesAtBranchTargetsAndComplexRepeats() throws IOException {
        var stores = XdspStaticStores.recover(image(
                0x7808, 0xe016, 0x7810, 0xa100, 0x1000,
                0x7818, 0xd001, 50, 0xa100, 0x1001, 0xf13f,
                0xa100, 0x1002));
        assertTrue(stores.isEmpty());
    }
}
