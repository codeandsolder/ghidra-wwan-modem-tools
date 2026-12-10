package mtk_mddb.core;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HexFormat;
import java.util.Arrays;

/** Shared synthetic image for parser tests and packaged Ghidra smoke tests. */
public final class ModemDspFixture {
    private ModemDspFixture() {}

    public static void main(String[] args) throws java.io.IOException {
        Files.write(Path.of(args[0]), image());
    }

    static final String USIP_NAME = "USIP";
    private static final int DSP = 8;
    static final int USIP = DSP + 0x48;
    private static final int RAKE = USIP + 0x240;
    private static final int SCQ = RAKE + 0x1d0;
    static final byte[] MASK = HexFormat.of().parseHex("b7b77eb5ee18ab2d4873c906424acbc8");

    static ByteBuffer le(byte[] data) {
        return ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
    }

    private static void tag(byte[] data, int offset, String value) {
        byte[] raw = value.getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(raw, 0, data, offset, raw.length);
    }

    private static int xor32(byte[] data) {
        ByteBuffer view = le(data);
        int checksum = 0;
        while (view.hasRemaining()) {
            checksum ^= view.getInt();
        }
        return checksum;
    }

    private static void descriptor(byte[] image, int at, int offset, byte[] payload,
            int chunk, int stride, int dest) {
        le(image).putInt(at, offset).putInt(at + 4, payload.length)
            .putInt(at + 8, xor32(payload)).putInt(at + 12, dest);
        for (int i = 0; i < payload.length; i += chunk) {
            System.arraycopy(payload, i, image, offset + i / chunk * stride,
                Math.min(chunk, payload.length - i));
        }
    }

    static byte[] code() {
        byte[] data = new byte[0x280];
        // Fill gaps with aligned compact NOPs, not half of a wide instruction.
        for (int i = 0x80; i < data.length; i += 2) {
            data[i] = (byte) 0x80;
        }
        ByteBuffer.wrap(data).order(ByteOrder.BIG_ENDIAN).putInt(0, 0x40).putInt(4, 0x48);
        // sethi r1, #0xd034; or r1, r1, #0xac; lw16 r1, 0(r1); j16 r15
        byte[] instructions = HexFormat.of().parseHex("0fd034010d00ac11a801a03f");
        System.arraycopy(instructions, 0, data, 0x80, instructions.length);
        byte[] rti = HexFormat.of().parseHex("05a00000");
        System.arraycopy(rti, 0, data, 0x8c, rti.length);
        // Return with two delay instructions of each width combination.
        // sethi/or materialize r1; 16-bit mv/nop provide short slots.
        String[] cases = {"a02f98118000", "a02f98110d002211",
            "a02f0f1234018000", "a02f0f1234010d567811"};
        for (int i = 0; i < cases.length; i++) {
            byte[] body = HexFormat.of().parseHex(cases[i]);
            System.arraycopy(body, 0, data, 0x90 + 0x10 * i, body.length);
        }
        // A native pair can itself occupy the first delay slot.
        byte[] pairedDelay = HexFormat.of().parseHex("a02f400020008000");
        System.arraycopy(pairedDelay, 0, data, 0xb8, pairedDelay.length);
        // Compact register read, bit set, and write in the return delay slots.
        byte[] io = HexFormat.of().parseHex("00003401f328a02fc905f228");
        System.arraycopy(io, 0, data, 0xd0, io.length);
        // Little-endian register byte truncation despite big-endian instruction tokens.
        byte[] byteStore = HexFormat.of().parseHex("a381a03f");
        System.arraycopy(byteStore, 0, data, 0xdc, byteStore.length);
        // Native issue groups: a dependent store must read the old r1;
        // relative control flow is based on the pair, not its suffix.
        byte[] pairs = HexFormat.of().parseHex("4c00ac51a03f80004c10a1838000a03f"
            + "4000202f0f1234010d56781180008000");
        System.arraycopy(pairs, 0, data, 0xe0, pairs.length);
        // Register/immediate arithmetic, in-place destinations, and two
        // independently verified low/high-word arithmetic chains.
        byte[] arithmetic = HexFormat.of().parseHex(
            "0402e3210403e3210affff210b000121040dd201040dc2010400e3210401e321"
            + "08000121090001210402e3220403e323"
            + "0400e3210402e5440401e3210403e544a03f");
        System.arraycopy(arithmetic, 0, data, 0x100, arithmetic.length);
        // Original C probes compiled by the vendor MS15E30-GNU compiler:
        // return a+b, a-b, a+1, a-1, and signed a/b. Each function contains
        // a delayed return with the actual arithmetic in its two slots.
        String[] compilerArithmetic = {"a02f0400e5310402e642", "a02f0401e5310403e642",
            "a02f080001310a000042", "a02f08ffff310affff42", "a02f040dd40304172001"};
        for (int i = 0; i < compilerArithmetic.length; i++) {
            byte[] body = HexFormat.of().parseHex(compilerArithmetic[i]);
            System.arraycopy(body, 0, data, 0x144 + i * 12, body.length);
        }
        // Three nested loops: count one register per level. Middle count is r6.
        byte[] nested = HexFormat.of().parseHex("1cc010021ce00a061cc00404861186128613a03f");
        System.arraycopy(nested, 0, data, 0x180, nested.length);
        // Delayed loop: each delay instruction increments its own register;
        // the two-instruction loop body increments r1 and r2.
        for (int i = 0; i < 4; i++) {
            byte[] first = HexFormat.of().parseHex((i & 2) != 0 ? "08000144" : "8614");
            byte[] second = HexFormat.of().parseHex((i & 1) != 0 ? "08000155" : "8615");
            int entry = 0x1a0 + i * 0x18;
            int endOffset = 4 + first.length + second.length + 2;
            ByteBuffer.wrap(data).order(ByteOrder.BIG_ENDIAN).putInt(entry,
                0x14c00003 | (endOffset << 8));
            int body = entry + 4 + first.length + second.length;
            System.arraycopy(first, 0, data, entry + 4, first.length);
            System.arraycopy(second, 0, data, entry + 4 + first.length, second.length);
            byte[] counts = HexFormat.of().parseHex("86118612a03f");
            System.arraycopy(counts, 0, data, body, counts.length);
        }
        // Alternative loop setups share a final instruction but have different
        // body starts. Each path jumps over the other setup.
        byte[] alternate = HexFormat.of().parseHex("1cc010028611a1841cc00803862186128613a03f");
        System.arraycopy(alternate, 0, data, 0x200, alternate.length);
        // A CLB at a hardware loop endpoint must finish the loop's control
        // bookkeeping rather than branch out to the next instruction early.
        byte[] leadingLoop = HexFormat.of().parseHex("1cc00603861104196062a03f");
        System.arraycopy(leadingLoop, 0, data, 0x214, leadingLoop.length);
        fieldOps(data, false);
        // Vendor assembler verified encodings, including source/count aliasing.
        byte[] extensions = HexFormat.of().parseHex("0408e211048c2212048c3211041b6011");
        System.arraycopy(extensions, 0, data, 0x270, extensions.length);
        return data;
    }

    static byte[] scqCode() {
        byte[] data = Arrays.copyOf(code(), 0x300);
        // Replace the RAKE arithmetic functions with SCQ16-specific fixtures.
        for (int i = 0x100; i < 0x180; i += 2) {
            data[i] = (byte) 0x80;
            data[i + 1] = 0;
        }
        // Same scalar pairs using native SCQ16 encodings, including ALU class 110.
        byte[] firstDelay = HexFormat.of().parseHex("a02f200020008000");
        System.arraycopy(firstDelay, 0, data, 0xb8, firstDelay.length);
        byte[] pairs = HexFormat.of().parseHex("2c00ac51a03f80002c10a1838000a03f"
            + "2000202f0f1234010d56781180008000");
        System.arraycopy(pairs, 0, data, 0xe0, pairs.length);
        // Read bank 2 index 15 into r1, write bank 6 index 1 from r7,
        // bit set in first slot of class 110 followed by return.
        byte[] vu = HexFormat.of().parseHex("020012f1020006173482203f");
        System.arraycopy(vu, 0, data, 0x100, vu.length);
        // Scaled array address and unsigned/signed bit-field extraction.
        byte[] scalar = HexFormat.of().parseHex("078021760780317607a0606807a15536a03f");
        System.arraycopy(scalar, 0, data, 0x10c, scalar.length);
        byte[] pack = HexFormat.of().parseHex("07c0a711c040a03f");
        System.arraycopy(pack, 0, data, 0x120, pack.length);
        byte[] vector = HexFormat.of().parseHex("02000a034000004402001001a02f440000448000");
        System.arraycopy(vector, 0, data, 0x130, vector.length);
        byte[] bits = HexFormat.of().parseHex("04880711048827110488471104886711"
            + "04899f110489bf110489df110489ff11a03f");
        System.arraycopy(bits, 0, data, 0x150, bits.length);
        byte[] wait = HexFormat.of().parseHex("0590000005980000a03f");
        System.arraycopy(wait, 0, data, 0x194, wait.length);
        fieldOps(data, true);
        // All bitmap selectors, representative distinct count/result registers.
        // Transfer forms exercise the highest stream/address/count selectors.
        var words = ByteBuffer.wrap(data).order(ByteOrder.BIG_ENDIAN);
        for (int mask = 0; mask < 4; mask++) {
            words.putInt(0x270 + 4 * mask, 0x400000d0 | ((mask + 1) << 26)
                | ((mask + 8) << 20) | (mask << 10));
        }
        // Canonical stock sequence: bitmap in scalar r3 and count 32.
        byte[] count = HexFormat.of().parseHex("9a0102000a0302000601400000d002001001a03f");
        System.arraycopy(count, 0, data, 0x280, count.length);
        for (int i = 0; i < 4; i++) {
            int opcode = new int[] {0x82, 0x83, 0x8a, 0x8b}[i];
            int stream = 31 - i;
            int word = 0x40000000 | ((7 - i) << 26) | ((6 - i) << 13) | opcode;
            word |= stream << ((opcode & 1) == 0 ? 21 : 8);
            words.putInt(0x298 + i * 4, word);
        }
        int[][] clears = {{0, 1}, {3, 128}, {2, 256}, {24, 1024}, {0, 2048}, {31, 128}};
        for (int i = 0; i < clears.length; i++) {
            words.putInt(0x2b0 + 4 * i,
                0x40000001 | ((clears[i][1] - 1) << 14) | (clears[i][0] << 9));
        }
        // Direct/indirect scalar-element moves, including bank 1, high bank 2
        // selectors, aliasing of index and destination/source, and large slots.
        byte[] elementOps = HexFormat.of().parseHex("413394c14053cdc141189ec1407003c141eff84141eff94141cffe4141fff341");
        System.arraycopy(elementOps, 0, data, 0x2c8, elementOps.length);
        // Original A0 <- A1 plus high-index address copy, then two-address transfers.
        byte[] addressOps = HexFormat.of().parseHex("40008520407099205fece0925402dc93580860fc");
        System.arraycopy(addressOps, 0, data, 0x2e8, addressOps.length);
        return data;
    }

    private static void fieldOps(byte[] data, boolean scq16) {
        var words = ByteBuffer.wrap(data).order(ByteOrder.BIG_ENDIAN);
        int[] widths = {1, 4, 6, 7, 8, 10, 16, 16, 24, 31, 31, 16};
        int[] starts = {6, 16, 0, 8, 24, 22, 0, 16, 8, 0, 1, 8};
        for (int i = 0; i < widths.length; i++) {
            // The final case uses an aliased source and destination.
            int src = i == widths.length - 1 ? 1 : 6;
            words.putInt(0x220 + 4 * i, (scq16 ? 0x07900000 : 0x20100000)
                | (widths[i] << 13) | (starts[i] << 8) | (src << 4) | 1);
        }
        // Three-register min/max: separate destination and both alias cases.
        for (int i = 0; i < 6; i++) {
            int dst = new int[] {1, 6, 7}[i % 3];
            words.putInt(0x250 + 4 * i, (scq16 ? 0x07800000 : 0x20000000)
                | ((i / 3) << 12) | 0x760 | dst);
        }
        int base = scq16 ? 0x07880000 : 0x20080000;
        words.putInt(0x268, base | (0x20f << 9) | 0x88);
        words.putInt(0x26c, base | (0x20d << 9) | 0x111);
    }

    static byte[] encodedCode() {
        return encodeCode(code(), true);
    }

    static byte[] encodeCode(byte[] data, boolean resident) {
        for (int i = 0; i < data.length; i++) {
            data[i] ^= MASK[i % MASK.length];
            if ((!resident || i >= 0x80) && i % 4 == 0) {
                data[i] ^= 0x1e;
            }
        }
        return data;
    }

    static byte[] image() {
        byte[] data = new byte[0x3000];
        tag(data, 0, "MMM");
        data[3] = 1;
        data[4] = 8;
        tag(data, DSP, "DSP!");
        ByteBuffer b = le(data);
        b.putInt(DSP + 12, data.length);
        for (int i = 0; i < 3; i++) {
            int at = DSP + 0x18 + i * 16;
            int base = new int[] {USIP, RAKE, SCQ}[i];
            b.putInt(at, i).putInt(at + 4, base - DSP);
        }
        tag(data, USIP, USIP_NAME);
        tag(data, RAKE, "RAKE");
        tag(data, SCQ, "SCQ16");
        b.putInt(USIP + 0x90, 0x20).putInt(USIP + 0x94, 0x10).putInt(USIP + 0x98, 0x10);
        b.putInt(USIP + 0xa0, 0x40).putInt(USIP + 0xa4, 0x0c).putInt(USIP + 0xa8, 0x34);
        byte[] resident = new byte[0x800];
        ByteBuffer.wrap(resident).order(ByteOrder.BIG_ENDIAN).putInt(0, 0x400ee020)
            .putInt(4, 0x400ee01c).putInt(8, 0x400ee000).putInt(12, 0x400fd7e8);
        byte[] usipEvidence = HexFormat.of().parseHex("400ef0204588c2044230c030e13edef9");
        System.arraycopy(usipEvidence, 0, resident, 0x440, usipEvidence.length);
        resident[0x460] = (byte) 0xde;
        resident[0x461] = (byte) 0xf9;
        descriptor(data, USIP + 0x30, 0x800, resident, resident.length, resident.length, 0);
        descriptor(data, USIP + 0x40, 0x1000, resident, resident.length, resident.length, 0);
        byte[] overlay = new byte[0x28];
        for (int i = 0; i < overlay.length; i++) {
            overlay[i] = (byte) (i + 1);
        }
        descriptor(data, USIP + 0xb0, 0x1800, overlay, 0x10, 0x20, 0xadc4);
        descriptor(data, USIP + 0xf0, 0x1900, overlay, 0x0c, 0x40, 0x7440);
        descriptor(data, RAKE + 0x20, 0x2000, encodedCode(), 0x280, 0x280, 0);
        descriptor(data, SCQ + 0x20, 0x2600, encodeCode(scqCode(), true), 0x300, 0x300, 0);
        byte[] encodedOverlay = encodeCode(code(), false);
        descriptor(data, RAKE + 0x40, 0x2a00, encodedOverlay, 0x280, 0x280, 0x5180);
        descriptor(data, RAKE + 0x30, 0x2300, new byte[0x20], 0x20, 0x20, 0);
        descriptor(data, RAKE + 0x50, 0x2340, new byte[0x20], 0x20, 0x20, 0x2798);
        descriptor(data, SCQ + 0x30, 0x2380, new byte[0x20], 0x20, 0x20, 0);
        descriptor(data, SCQ + 0x40, 0x23c0, new byte[0x20], 0x20, 0x20, 0);
        descriptor(data, SCQ + 0x50, 0x2d00, encodeCode(scqCode(), false), 0x300, 0x300, 0x20100);
        return data;
    }

}
