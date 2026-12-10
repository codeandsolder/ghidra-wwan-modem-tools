import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

public class GctFixture {
    private static final int BASE = 0xd5100000;

    public static void main(String[] args) throws Exception {
        byte[] image = new byte[0x400];
        var b = ByteBuffer.wrap(image).order(ByteOrder.LITTLE_ENDIAN);
        // Straight-line construction, clobbered construction, branch-separated construction.
        b.position(0).putInt(0xe3010234).putInt(0xe3450678).putInt(0xe12fff1e);
        b.position(0x20).putInt(0xe3010234).putInt(0xe3a00000).putInt(0xe3450678).putInt(0xe12fff1e);
        b.position(0x40).putInt(0xe3010234).putInt(0xeaffffff).putInt(0xe3450678).putInt(0xe12fff1e);
        b.position(0x100).putShort((short) 0x4770);
        b.position(0x104).putShort((short) 0x4770);
        b.position(0x108).putShort((short) 0x4770);
        // Thumb constructors with narrow and wide balanced returns.
        b.position(0x120).putShort((short) 0xb500).putShort((short) 0x2242)
            .putShort((short) 0x700a).putShort((short) 0xbd00);
        b.position(0x140).putShort((short) 0xe92d).putShort((short) 0x4080)
            .putShort((short) 0x2243).putShort((short) 0x700a)
            .putShort((short) 0xe8bd).putShort((short) 0x8080);
        String[] commands = {"-rfm", "-txt", "-rxirr", "-fft1", "-fft2", "-cal"};
        for (int i = 0; i < commands.length; i++) {
            byte[] text = commands[i].getBytes(StandardCharsets.US_ASCII);
            System.arraycopy(text, 0, image, 0x200 + 16 * i, text.length);
        }
        byte[] description = "RF calibration".getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(description, 0, image, 0x280, description.length);
        b.order(ByteOrder.BIG_ENDIAN);
        for (int i = 0; i < 3; i++) {
            b.position(0x300 + i * 16).putInt(BASE + 0x200 + 16 * i).putInt(BASE + 0x280)
                .putInt(1).putInt(BASE + (i == 0 ? 0x340 : 0x101 + 4 * (i - 1)));
            b.position(0x340 + i * 16).putInt(BASE + 0x101 + 4 * i)
                .putInt(BASE + 0x230 + 16 * i).putInt(BASE + 0x280).putInt(1);
        }
        Files.write(Path.of(args[0]), image);
    }
}
