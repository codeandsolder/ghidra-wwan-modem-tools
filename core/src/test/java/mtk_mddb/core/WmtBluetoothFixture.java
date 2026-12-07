package mtk_mddb.core;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Base64;

public final class WmtBluetoothFixture {
    public static final int EMI_BASE = 0xf0080000;
    public static final int LOCAL_BASE = 0x28000;
    public static final int EMI_SIZE = 0x100;
    public static final int GAP = 0x40;
    public static final int LOCAL_SIZE = 0x200;
    public static final int LOCAL_OFFSET = 96 + EMI_SIZE + GAP;
    public static final int TRAILER = LOCAL_OFFSET + LOCAL_SIZE;
    private static final String DICTIONARY = "/Td6WFoAAATm1rRGAgAhARYAAAB0L+Wj4AIBAHldABaIB+RI/7DiQ6D+Tbah/zKlnJ26GqXVc5EgePtzkfWBcEun7qhDMX5/xVKKLZA8My82tAfXdvxUmesdK2ZwwotkA8hOr6+8eccr6Zu1DqcwlMySQV7qs34sIobMPXcqzBqYzD+Zek8MtqCr2WkFo9ita0ZnPe3x3IAAAAAAI8m0jslmz74AAZUBggQAAPGsx/OxxGf7AgAAAAAEWVo=";

    private WmtBluetoothFixture() {}

    private static void stub(ByteBuffer b, int offset, int target) {
        b.putInt(offset, 0x46000000 | target >>> 12);
        b.putInt(offset + 4, 0x58000000 | target & 0xfff);
        b.putInt(offset + 8, 0x4a000000);
    }

    private static void call(ByteBuffer b, int offset, int source, int target) {
        b.putInt(offset, 0x49000000 | (target - source) / 2 & 0xffffff);
    }

    public static byte[] image() {
        byte[] dictionary = Base64.getDecoder().decode(DICTIONARY);
        byte[] bytes = new byte[TRAILER + 0x90 + dictionary.length + 1];
        var b = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        b.put("20200407161308".getBytes(StandardCharsets.US_ASCII));
        b.position(16);
        b.put("ALPS".getBytes(StandardCharsets.US_ASCII));
        b.putInt(24, EMI_BASE | 0x11);
        b.putInt(48, EMI_SIZE).putInt(52, GAP).putInt(56, LOCAL_SIZE);
        b.putInt(60, LOCAL_SIZE - 0x20).putInt(64, 0x20);
        Arrays.fill(bytes, 96 + EMI_SIZE, LOCAL_OFFSET, (byte) 0xaa);
        b.order(ByteOrder.BIG_ENDIAN);
        stub(b, 96, EMI_BASE + 0x20);
        b.putShort(96 + 0x20, (short) 0xdd9e);
        stub(b, LOCAL_OFFSET, LOCAL_BASE + 0x20);
        int p = 0x20;
        for (int i = 0; i < 12; i++) {
            b.putInt(LOCAL_OFFSET + p, 0x44200000 | 0x6100 + i);
            p += 4;
            call(b, LOCAL_OFFSET + p, LOCAL_BASE + p, LOCAL_BASE + 0x180);
            p += 4;
        }
        // Unrelated target gets a coincidentally valid ID: it must not be annotated.
        b.putInt(LOCAL_OFFSET + p, 0x44206100);
        p += 4;
        call(b, LOCAL_OFFSET + p, LOCAL_BASE + p, LOCAL_BASE + 0x1a0);
        b.putShort(LOCAL_OFFSET + p + 4, (short) 0xdd9e);
        b.putShort(LOCAL_OFFSET + 0x180, (short) 0xdd9e);
        b.putShort(LOCAL_OFFSET + 0x1a0, (short) 0xdd9e);
        b.position(TRAILER);
        b.put("BABEFACEBABEFACEfixture build".getBytes(StandardCharsets.US_ASCII));
        b.position(TRAILER + 0x80);
        b.put("DEADBEEFDEADBEEF".getBytes(StandardCharsets.US_ASCII));
        b.put(dictionary);
        b.put((byte) 'Z');
        return bytes;
    }

    public static void main(String[] args) throws Exception {
        Files.write(Path.of(args[0]), image());
    }
}
