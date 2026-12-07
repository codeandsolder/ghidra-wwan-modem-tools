package mtk_mddb.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;

import org.junit.jupiter.api.Test;

class UsipSharedAccessorsTest {
    private static byte[] bytes(String hex) {
        return HexFormat.of().parseHex(hex);
    }

    @Test
    void decodesCrossIsaAccessorFormsAndOffsets() {
        byte[] source = bytes("0000"
            + "58245ebd42e48257a01a5ef98029"
            + "58245ebd42e48397a01a80295ef90000c270"
            + "58045ebdc2e45ef90000c7b0"
            + "58245ebd42e48237a01a80295ef90000c590"
            + "58045ebdc2e45ef90000c5c0"
            + "58245ebd42e48387a01a80295ef90000c850"
            + "58045ebdc2e45ef90000c810");
        assertEquals(List.of(
            new UsipSharedAccessors.Accessor(2, 14, 0, 10),
            new UsipSharedAccessors.Accessor(16, 18, 0x138, 50),
            new UsipSharedAccessors.Accessor(34, 12, 0x3d8, 0),
            new UsipSharedAccessors.Accessor(46, 18, 0x2c8, 6),
            new UsipSharedAccessors.Accessor(64, 12, 0x2e0, 0),
            new UsipSharedAccessors.Accessor(76, 18, 0x428, 48),
            new UsipSharedAccessors.Accessor(94, 12, 0x408, 0)),
            UsipSharedAccessors.scan(source));
    }

    @Test
    void acceptsOtherRepresentableFieldsAndRejectsBrokenEncodings() {
        for (int stride = 1; stride < 64; stride++) {
            byte[] data = bytes("58245ebd42e48207a01a80295ef90000c000");
            ByteBuffer view = ByteBuffer.wrap(data);
            view.putShort(6, (short) (0x8207 | stride << 3));
            int member = (stride * 31) & 0x7ff;
            view.putShort(16, (short) (0xc000 | member << 1));
            assertEquals(List.of(new UsipSharedAccessors.Accessor(0, 18, member, stride)),
                UsipSharedAccessors.scan(data));
            for (int length = 0; length < data.length; length++) {
                assertTrue(UsipSharedAccessors.scan(Arrays.copyOf(data, length)).isEmpty());
            }
        }
        for (String invalid : List.of(
                "0058045ebdc2e45ef90000c7b0",
                "58045ebdc2e45ef90000c7b1",
                "58045ebdc2e45ef90001c7b0",
                "58245ebd42e48207a01a5ef98029",
                "58245ebd42e48236a01a5ef98029",
                "58245ebd42e48237a01b5ef98029",
                "58245ebd42e48237a01a80295ef90000d590")) {
            assertTrue(UsipSharedAccessors.scan(bytes(invalid)).isEmpty());
        }
    }
}
