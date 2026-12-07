package mtk_mddb.core;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

public final class ScpFixture {
    public static final int BASE = 0x800;
    public static final int FIRST_LMA = 0x41000;
    public static final int SECOND_LMA = 0x41100;
    public static final int SLOT = 0x3e000;

    private ScpFixture() {}

    private static ByteBuffer little(byte[] bytes) {
        return ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
    }

    private static void wrapper(ByteBuffer out, String name, byte[] payload) {
        int start = out.position();
        out.putInt(0x58881688).putInt(payload.length);
        out.put(name.getBytes(StandardCharsets.US_ASCII));
        out.putInt(start + 48, 0x58891689).putInt(start + 52, 512);
        out.position(start + 512);
        out.put(payload);
    }

    private static void ldr(ByteBuffer code, int address, int register, int literal, int value) {
        int displacement = literal - ((address + 4) & ~3);
        if (displacement < 0 || displacement > 1020 || (displacement & 3) != 0) {
            throw new IllegalArgumentException("Invalid fixture literal displacement");
        }
        code.putShort(address, (short) (0x4800 | register << 8 | displacement / 4));
        code.putInt(literal, value);
    }

    private static void descriptor(ByteBuffer b, int offset, int initializer, int literals,
            String name, int nameOffset, int start, int end, int entry, boolean alternate) {
        b.putInt(offset + 16, entry | 1);
        b.position(nameOffset);
        b.put(name.getBytes(StandardCharsets.US_ASCII)).put((byte) 0);
        int p = initializer;
        if (alternate) {
            ldr(b, p, 4, literals + 4, BASE + nameOffset);
            p += 2;
            ldr(b, p, 3, literals, BASE + offset);
        } else {
            ldr(b, p, 3, literals, BASE + offset);
            p += 2;
            ldr(b, p, 4, literals + 4, BASE + nameOffset);
        }
        ldr(b, p + 2, 2, literals + 8, start);
        b.putShort(p + 4, (short) 0x609a);
        b.putShort(p + 6, (short) 0x4620);
        ldr(b, p + 8, 2, literals + 12, end);
        b.putShort(p + 10, (short) 0x605c);
        b.putShort(p + 12, (short) 0x60da);
    }

    public static byte[] mainImage() {
        var b = little(new byte[SECOND_LMA + 0x120 - BASE]);
        b.putInt(0, 0x3d000).putInt(4, 0x901).putInt(8, 0x921);
        b.putShort(0x100, (short) 0x4770).putShort(0x120, (short) 0x4770);
        descriptor(b, 0x300, 0x500, 0x600, "sensor_one", 0x400,
            FIRST_LMA, SECOND_LMA, SLOT + 0x10, false);
        descriptor(b, 0x314, 0x520, 0x610, "sensor_two", 0x420,
            SECOND_LMA, SECOND_LMA + 0x120, SLOT + 0x20, true);
        descriptor(b, 0x328, 0x540, 0x620, "resident", 0x440,
            SLOT, SLOT, 0x900, true);
        b.putShort(FIRST_LMA - BASE + 0x10, (short) 0x4770);
        b.putShort(SECOND_LMA - BASE + 0x20, (short) 0x4770);
        return b.array();
    }

    public static byte[] partition(boolean bootstrap) {
        byte[] main = mainImage();
        var out = little(new byte[main.length + (bootstrap ? 0x900 : 512)]);
        if (bootstrap) {
            var boot = little(new byte[0x200]);
            boot.putInt(0, 0x538).putInt(4, 0x101).putShort(0x100, (short) 0x4770);
            wrapper(out, "tinysys-loader-CM4_A", boot.array());
            out.position(0x700); // arbitrary signature/metadata gap, not fixed stock offset
        }
        wrapper(out, "tinysys-scp-CM4_A", main);
        return out.array();
    }

    public static void main(String[] args) throws Exception {
        Files.write(Path.of(args[0]), partition(true));
    }
}
