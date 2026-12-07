package mtk_mddb.core;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.charset.StandardCharsets;

public final class SspmFixture {
    private SspmFixture() {}

    private static void section(ByteBuffer b, int id, byte[] bytes) {
        b.putInt(0x58901690).putInt(24).putInt(bytes.length).putInt(4).putInt(id).putInt(0);
        b.put(bytes);
        while ((b.position() & 3) != 0) {
            b.put((byte) 0);
        }
    }

    public static byte[] image(boolean wrapped) {
        var b = ByteBuffer.allocate(2048).order(ByteOrder.LITTLE_ENDIAN);
        int start = wrapped ? 512 : 0;
        b.position(start);
        byte[] pm = new byte[0x90];
        var code = ByteBuffer.wrap(pm).order(ByteOrder.BIG_ENDIAN);
        for (int i = 0; i < 0x80; i += 4) {
            code.putInt(0x1e000000 | ((0x80 - i) / 2));
        }
        code.putInt(0x05800000); // halt
        section(b, 0, new byte[] {1, 2, 3, 4, 5, 6, 7});
        section(b, 1, pm);
        section(b, 3, new byte[] {5, (byte) 0x80, 0, 0});
        section(b, 99, new byte[] {1, 3, 5, 7});
        b.put("ENDbuild".getBytes(StandardCharsets.US_ASCII));
        int end = b.position();
        if (wrapped) {
            b.putInt(0, 0x58881688).putInt(4, end - start);
            b.position(8);
            b.put("tinysys-sspm".getBytes(StandardCharsets.US_ASCII));
            b.putInt(48, 0x58891689).putInt(52, start);
            b.position(end);
            b.put(new byte[] {8, 9, 10}); // outer data not part of payload
            end = b.position();
        }
        return java.util.Arrays.copyOf(b.array(), end);
    }

    public static void main(String[] args) throws Exception {
        Files.write(Path.of(args[0]), image(true));
    }
}
