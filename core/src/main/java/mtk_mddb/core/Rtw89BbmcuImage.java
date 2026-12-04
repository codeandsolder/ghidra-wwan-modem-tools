package mtk_mddb.core;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/** CPU-local layout of the BwfR baseband MCU payload in RTL8922A firmware. */
public record Rtw89BbmcuImage(long entry, long textAddress, int textOffset, int textSize,
                            long dataAddress, int dataOffset, int dataSize) {
    private static final int MAGIC = 0x52667742;
    private static final int TEXT_OFFSET = 0x200;

    public static Rtw89BbmcuImage parse(byte[] bytes) {
        require(bytes.length >= TEXT_OFFSET, "Truncated BwfR header");
        var b = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        require(b.getInt(0) == MAGIC, "Not a BwfR image");
        long entry = u32(b, 4);
        long text = u32(b, 8);
        long textEnd = u32(b, 16);
        long data = u32(b, 20);
        long dataEnd = u32(b, 24);
        require(entry >= text && entry < textEnd && entry == u32(b, 32),
            "Inconsistent BwfR entry");
        require(text >= TEXT_OFFSET,
            "Invalid BwfR header placement");
        require(textEnd > text && dataEnd >= data && data >= textEnd,
            "Invalid BwfR runtime ranges");
        long textSize = textEnd - text;
        long dataSize = dataEnd - data;
        long dataOffset = TEXT_OFFSET + textSize;
        require(dataOffset + dataSize <= bytes.length, "Truncated BwfR payload");
        return new Rtw89BbmcuImage(entry, text, TEXT_OFFSET, (int) textSize,
            data, (int) dataOffset, (int) dataSize);
    }

    private static long u32(ByteBuffer b, int offset) {
        return Integer.toUnsignedLong(b.getInt(offset));
    }

    private static void require(boolean valid, String message) {
        if (!valid) {
            throw new IllegalArgumentException(message);
        }
    }
}
