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
        record(out, 1, 0x100, 0x1234, 0x0e00, 0x100);
        record(out, 2, 0x100, 0xbeef, 0xffff);
        record(out, 1, 0, 0x0e00, 0x100);
        out.writeBytes(new byte[] {(byte) 0x85, (byte) 0xb3, (byte) 0x03, (byte) 0x05});
        return out.toByteArray();
    }

    public static void main(String[] args) throws Exception {
        Files.write(Path.of(args[0]), image());
    }
}
