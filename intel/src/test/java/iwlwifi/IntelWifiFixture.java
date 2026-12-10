package iwlwifi;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

/** Synthetic TLV download image with deliberately overlapping addresses in distinct groups. */
public final class IntelWifiFixture {
    private IntelWifiFixture() {}

    private static byte[] words(int... values) {
        ByteBuffer b = ByteBuffer.allocate(values.length * 4).order(ByteOrder.LITTLE_ENDIAN);
        for (int value : values) {
            b.putInt(value);
        }
        return b.array();
    }

    private static void tlv(ByteArrayOutputStream out, int type, byte[] payload) {
        out.writeBytes(words(type, payload.length));
        out.writeBytes(payload);
        out.writeBytes(new byte[(4 - payload.length % 4) % 4]);
    }

    public static byte[] image() {
        var out = new ByteArrayOutputStream();
        out.writeBytes(words(0, 0x0a4c5749));
        out.writeBytes(new byte[80]);
        tlv(out, 27, words(2));
        tlv(out, 19, words(0x1000, 0x12345678));
        tlv(out, 19, words(0xffffcccc, 0));
        tlv(out, 19, words(0x1000, 0x87654321));
        tlv(out, 19, words(0x2000, 0xabcdef01));
        tlv(out, 19, words(0xaaaabbbb, 0));
        tlv(out, 19, words(0x1000, 0xfedcba98));
        var pc = ByteBuffer.allocate(36).order(ByteOrder.LITTLE_ENDIAN);
        pc.put("LMAC CURRENT PC".getBytes(StandardCharsets.US_ASCII));
        pc.putInt(32, 0x00d05c18);
        tlv(out, 68, pc.array());
        var region = ByteBuffer.allocate(68).order(ByteOrder.LITTLE_ENDIAN);
        region.putInt(3).putInt(1).putInt(7).put((byte) 11);
        region.position(16);
        region.put("prph_phy".getBytes(StandardCharsets.US_ASCII));
        region.position(48);
        region.putInt(4).putInt(0x100000).putInt(0).putInt(0).putInt(0xad0000);
        tlv(out, 0x1000008, region.array());
        var pnvm = new ByteArrayOutputStream();
        tlv(pnvm, 64, words(0x610d3, 0, 0));
        tlv(pnvm, 62, words(0xe1c4fa8e));
        tlv(out, 74, pnvm.toByteArray());
        return out.toByteArray();
    }

    public static void main(String[] args) throws IOException {
        Files.write(Path.of(args[0]), image());
    }
}
