package mtk_mddb.core;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;

public final class DbmdxFixture {
    private DbmdxFixture() {}

    static void record(ByteArrayOutputStream out, int kind, int address, int... words) {
        ByteBuffer b = ByteBuffer.allocate(10 + 2 * words.length).order(ByteOrder.LITTLE_ENDIAN);
        b.put((byte) 0x5a).put((byte) kind).putInt(words.length).putInt(address);
        for (int word : words) {
            b.putShort((short) word);
        }
        out.writeBytes(b.array());
    }

    public static byte[] image() {
        var out = new ByteArrayOutputStream();
        record(out, 2, 0x0501c000, 0x41, 0x42, 0);
        record(out, 1, 0x100, 0x1234, 0x0e00, 0x100,
            0xfc59, 0x0180, 0xffff, 0xfff9, 0xfc5b, 0x6180, 0xffff, 0xfff5,
            0xde9b, 0xfff3, 0x4580, 0xfc48, 0x0181, 0x0500, 0x0010,
            0xfa40, 0x01c1, 0xfc50, 0x01c8, 0x0000, 0x0100,
            0xfe19, 0x4000, 0xffe5, 0xfc58, 0x6181, 0x0000, 0x0100,
            0xff03, 0x5199, 0xff89, 0xcfb9, 0xff8f, 0xef88,
            0xfc00, 0x0180, 0xff00, 0x3fff, 0xfc08, 0x0180, 0x4000, 0,
            0xfc28, 0x0186, 0, 0x0800, 0x6171, 0xff2b, 0x8dc9, 0x3212, 0x8fec, 0x3fff,
            0x5910, 0x5e48, 0x5e68, 0x5e08, 0x1234, 0xfc38, 0x07a0, 0, 254, 0xf90a, 0x0191);
        record(out, 2, 0x100, 0xbeef, 0xffff);
        record(out, 1, 0, 0x0e00, 0x100);
        out.writeBytes(new byte[] {(byte) 0xb4, (byte) 0xd2, (byte) 0x22, (byte) 0x05});
        return out.toByteArray();
    }

    public static void main(String[] args) throws Exception {
        Files.write(Path.of(args[0]), image());
    }
}
