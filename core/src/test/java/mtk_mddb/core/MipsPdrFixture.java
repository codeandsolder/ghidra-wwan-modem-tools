package mtk_mddb.core;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

/** Small stripped, linked ELF with mixed ISA modes and retained procedure records. */
public final class MipsPdrFixture {
    private MipsPdrFixture() {}

    public static void main(String[] args) throws Exception {
        byte[] names = "\0.text\0.pdr\0.shstrtab\0".getBytes(StandardCharsets.US_ASCII);
        int textOffset = 0x100;
        int textSize = 0x100;
        int pdrOffset = textOffset + textSize;
        int[][] records = {{0x1011, 29, 31}, {0x1023, 29, 31}, {0x1040, 29, 31},
            {0x1011, 29, 31}, {0x1061, 32, 31}, {0x2001, 29, 31},
            {0x1081, 29, 31}, {0x1080, 29, 31}};
        int pdrSize = records.length * 32;
        int namesOffset = pdrOffset + pdrSize;
        int sectionOffset = (namesOffset + names.length + 3) & ~3;
        var image = ByteBuffer.allocate(sectionOffset + 4 * 40).order(ByteOrder.LITTLE_ENDIAN);

        image.put(new byte[] {0x7f, 'E', 'L', 'F', 1, 1, 1});
        image.position(16);
        image.putShort((short) 2).putShort((short) 8).putInt(1).putInt(0x1011)
            .putInt(52).putInt(sectionOffset).putInt(0x72001001)
            .putShort((short) 52).putShort((short) 32).putShort((short) 1)
            .putShort((short) 40).putShort((short) 4).putShort((short) 3);
        for (int value : new int[] {1, textOffset, 0x1000, 0x1000, textSize, textSize, 5, 0x100}) {
            image.putInt(value);
        }

        // microMIPS move16 t1,a2; move16 t2,a0; jraddiusp 0x18.
        byte[] micro = {0x26, 0x0d, 0x44, 0x0d, 0x06, 0x47};
        for (int offset : new int[] {0x10, 0x22, 0x60, 0x80}) {
            image.position(textOffset + offset);
            image.put(micro);
        }
        // Standard MIPS jr ra; nop.
        image.position(textOffset + 0x40);
        image.putInt(0x03e00008).putInt(0);
        image.position(pdrOffset);
        for (int[] record : records) {
            image.putInt(record[0]);
            image.position(image.position() + 20);
            image.putInt(record[1]).putInt(record[2]);
        }
        image.position(namesOffset);
        image.put(names);
        image.position(sectionOffset + 40);
        for (int[] section : new int[][] {
                {1, 1, 6, 0x1000, textOffset, textSize, 0, 0, 2, 0},
                {7, 1, 0, 0, pdrOffset, pdrSize, 0, 0, 4, 32},
                {12, 3, 0, 0, namesOffset, names.length, 0, 0, 1, 0}}) {
            for (int value : section) {
                image.putInt(value);
            }
        }
        Files.write(Path.of(args[0]), image.array());
    }
}
