package mtk_mddb.core;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Base64;

public final class WmtBluetoothFixture {
    public static final int EMI_BASE = 0xf0080030;
    public static final int LOCAL_BASE = 0x22800;
    public static final int EMI_SIZE = 0x180;
    public static final int GAP = 0x40;
    public static final int LOCAL_SIZE = 0x200;
    public static final int LOCAL_DATA_BASE = 0x02011000;
    public static final int EMI_DATA_BASE = 0xf0090000;
    public static final int EMI_DATA_SIZE = 0x20;
    public static final int LOCAL_OFFSET = 96 + EMI_SIZE + GAP;
    public static final int TRAILER = LOCAL_OFFSET + LOCAL_SIZE;
    private static final String DICTIONARY = "/Td6WFoAAATm1rRGAgAhARYAAAB0L+Wj4AIBAHldABaIB+RI/7DiQ6D+Tbah/zKlnJ26GqXVc5EgePtzkfWBcEun7qhDMX5/xVKKLZA8My82tAfXdvxUmesdK2ZwwotkA8hOr6+8eccr6Zu1DqcwlMySQV7qs34sIobMPXcqzBqYzD+Zek8MtqCr2WkFo9ita0ZnPe3x3IAAAAAAI8m0jslmz74AAZUBggQAAPGsx/OxxGf7AgAAAAAEWVo=";

    private WmtBluetoothFixture() {}

    private static void literal(ByteBuffer b, int offset, int register, int target) {
        b.putInt(offset, 0x46000000 | register << 20 | target >>> 12);
        b.putInt(offset + 4, 0x58000000 | register << 20 | register << 15 | target & 0xfff);
    }

    private static void stub(ByteBuffer b, int offset, int target) {
        literal(b, offset, 0, target);
        b.putInt(offset + 8, 0x4a000000);
    }

    private static void initializer(ByteBuffer b, int offset) {
        int p = offset + 12;
        b.putInt(p, 0x3a0f8c3c).putShort(p + 4, (short) 0x809e);
        literal(b, p + 6, 0, EMI_BASE + EMI_SIZE - EMI_DATA_SIZE);
        literal(b, p + 14, 1, EMI_DATA_BASE);
        literal(b, p + 22, 2, EMI_DATA_BASE + EMI_DATA_SIZE);
        b.position(p + 30);
        for (int instruction : new int[] {0x40310401, 0x4e32000e, 0x40000c00, 0x3a10041c,
                0x3a11043c, 0x5031fffc, 0x4e36fffa, 0x64000009}) {
            b.putInt(instruction);
        }
        literal(b, p + 62, 0, EMI_DATA_BASE + EMI_DATA_SIZE);
        literal(b, p + 70, 2, EMI_DATA_BASE + EMI_DATA_SIZE + 0x40);
        b.position(p + 78);
        for (int instruction : new int[] {0x4c010008, 0x44100000, 0x1c100001, 0x4c017ffe}) {
            b.putInt(instruction);
        }
        b.putInt(0x3a0f8c04).putShort((short) 0x83c4).putInt(0x4a007820);
        int entry = offset + 0x80;
        b.putInt(entry, 0x3bfffcbc).putShort(entry + 4, (short) 0xeffc);
        call(b, entry + 6, EMI_BASE + 0x86, EMI_BASE + 12);
        b.putShort(entry + 10, (short) 0xdd9e);
        b.putInt(offset + EMI_SIZE - EMI_DATA_SIZE, 0x12345678);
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
        b.putInt(24, (EMI_BASE - 48) | 0x11);
        b.putInt(48, EMI_SIZE).putInt(52, GAP).putInt(56, LOCAL_SIZE);
        b.putInt(60, LOCAL_SIZE - 0x20).putInt(64, 0x20).putInt(68, LOCAL_BASE).putInt(72, LOCAL_DATA_BASE);
        Arrays.fill(bytes, 96 + EMI_SIZE, LOCAL_OFFSET, (byte) 0xaa);
        b.order(ByteOrder.BIG_ENDIAN);
        stub(b, 96, EMI_BASE + 0x80);
        initializer(b, 96);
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
        b.putInt(LOCAL_OFFSET + LOCAL_SIZE - 0x20, 0x11223344);
        b.position(TRAILER);
        b.put("BABEFACEBABEFACEfixture build".getBytes(StandardCharsets.US_ASCII));
        b.position(TRAILER + 0x80);
        b.put("DEADBEEFDEADBEEF".getBytes(StandardCharsets.US_ASCII));
        b.put(dictionary);
        b.put((byte) 'Z');
        return bytes;
    }

    public static byte[] imageWithLocalInitialization() {
        byte[] source = image();
        var b = ByteBuffer.wrap(source).order(ByteOrder.BIG_ENDIAN);
        int entry = LOCAL_OFFSET + 0xc;
        stub(b, LOCAL_OFFSET, LOCAL_BASE + 0xc);
        b.putInt(entry, 0x3bfffcbc).putShort(entry + 4, (short) 0xeffc);
        call(b, entry + 6, LOCAL_BASE + 0x12, LOCAL_BASE + 0x100);
        b.putShort(entry + 10, (short) 0xdd9e);
        int p = LOCAL_OFFSET + 0x100;
        b.putInt(p, 0x3a0f8c3c).putShort(p + 4, (short) 0x809e);
        int begin = -0x1200;
        int end = -0x1000;
        b.putInt(p + 6, 0x3e080000 | begin & 0x7ffff);
        b.putInt(p + 10, 0x3e280000 | end & 0x7ffff);
        b.putInt(p + 14, 0x4c010008).putInt(p + 18, 0x44100000)
            .putInt(p + 22, 0x1c100001).putInt(p + 26, 0x4c017ffe);
        // Corroboration from the linker-relaxed address high halves.
        int gp = LOCAL_DATA_BASE + 0x20 - begin;
        for (int i = 0; i < 4; i++) {
            int address = LOCAL_DATA_BASE + i * 4;
            int displacement = address - gp;
            b.putInt(LOCAL_OFFSET + 0x140 + i * 8, 0x46000000 | address >>> 12);
            b.putInt(LOCAL_OFFSET + 0x144 + i * 8, 0x2e000000 | displacement & 0x7ffff);
        }
        return source;
    }

    public static void main(String[] args) throws Exception {
        Files.write(Path.of(args[0]), imageWithLocalInitialization());
    }
}
