package mtk_mddb.core;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.regex.Pattern;
import org.tukaani.xz.SingleXZInputStream;

/** Legacy SOC1_0 WMT Bluetooth RAM image, not the later mt76 patch container. */
public final class WmtBluetoothFirmware {
    public static final long LOCAL_BASE = 0x28000;
    private static final int HEADER_BYTES = 48;
    private static final int DESCRIPTOR_BYTES = 48;
    private static final int DATA_OFFSET = HEADER_BYTES + DESCRIPTOR_BYTES;
    private static final int MAX_DIAGNOSTICS = 16 * 1024 * 1024;
    private static final byte[] BUILD_MARKER = "BABEFACEBABEFACE".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] DIAG_MARKER = "DEADBEEFDEADBEEF".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] XZ_MAGIC = {(byte) 0xfd, 0x37, 0x7a, 0x58, 0x5a, 0};
    private static final Pattern DIAGNOSTIC = Pattern.compile(
        "^- \\[([0-9]+), ([A-Za-z0-9_]+), ([A-Za-z0-9_]+), ([A-Za-z0-9_]+), ([A-Za-z0-9_]+)\\]$");

    public record Region(int offset, int length, long address, long entry) {}
    public record Image(String buildDate, long patchAddress, Region emi, Region local,
                        int trailerOffset, int dictionaryOffset) {}
    public record Diagnostic(int id, String name, String subsystem, String category, String severity) {}

    private WmtBluetoothFirmware() {}

    private static long u32(ByteBuffer b, int offset) {
        return Integer.toUnsignedLong(b.getInt(offset));
    }

    private static boolean matches(byte[] bytes, int offset, byte[] marker) {
        return offset >= 0 && offset <= bytes.length - marker.length
            && Arrays.equals(bytes, offset, offset + marker.length, marker, 0, marker.length);
    }

    /** NDS32 instructions are big-endian even though descriptor words are little-endian. */
    private static long entry(byte[] bytes, int offset, int length, long base) {
        if (length < 12 || base + length > 0x1_0000_0000L) {
            throw new IllegalArgumentException("Invalid WMT Bluetooth region");
        }
        var instructions = ByteBuffer.wrap(bytes).order(ByteOrder.BIG_ENDIAN);
        int hi = instructions.getInt(offset);
        int lo = instructions.getInt(offset + 4);
        int jump = instructions.getInt(offset + 8);
        if ((hi & 0xfff00000) != 0x46000000 || (lo & 0xffff8000) != 0x58000000
                || jump != 0x4a000000) {
            throw new IllegalArgumentException("Missing NDS32 sethi/ori/jr a0 entry");
        }
        long target = (Integer.toUnsignedLong(hi & 0xfffff) << 12) | (lo & 0x7fff);
        if ((target & 1) != 0 || target < base || target >= base + length) {
            throw new IllegalArgumentException("WMT Bluetooth entry outside mapped region");
        }
        return target;
    }

    public static Image parse(byte[] source) {
        if (source.length < DATA_OFFSET + 24) {
            throw new IllegalArgumentException("Truncated WMT Bluetooth image");
        }
        String build = new String(source, 0, 16, StandardCharsets.US_ASCII).replace("\u0000", "");
        if (!build.matches("[0-9]{14,16}")) {
            throw new IllegalArgumentException("Invalid WMT build date");
        }
        var b = ByteBuffer.wrap(source).order(ByteOrder.LITTLE_ENDIAN);
        long address = u32(b, 24);
        long base = address & 0xffffff00L;
        long emiSize = u32(b, 48);
        long gap = u32(b, 52);
        long localSize = u32(b, 56);
        long localOffset = DATA_OFFSET + emiSize + gap;
        long trailerOffset = localOffset + localSize;
        if (base < 0xf0000000L || emiSize < 12 || localSize < 12
                || localSize != u32(b, 60) + u32(b, 64)
                || localSize > 0x100000 - LOCAL_BASE
                || trailerOffset > source.length - BUILD_MARKER.length
                || !matches(source, (int) trailerOffset, BUILD_MARKER)) {
            throw new IllegalArgumentException("Invalid WMT Bluetooth descriptor or build trailer");
        }
        int start = (int) localOffset;
        int trailer = (int) trailerOffset;
        for (int i = DATA_OFFSET + (int) emiSize; i < start; i++) {
            if (source[i] != (byte) 0xaa) {
                throw new IllegalArgumentException("Non-padding bytes between WMT Bluetooth regions");
            }
        }
        long emiEntry = entry(source, DATA_OFFSET, (int) emiSize, base);
        long localEntry = entry(source, start, (int) localSize, LOCAL_BASE);
        int dictionary = -1;
        for (int i = trailer + BUILD_MARKER.length; i <= source.length - DIAG_MARKER.length; i++) {
            if (matches(source, i, DIAG_MARKER) && matches(source, i + DIAG_MARKER.length, XZ_MAGIC)) {
                if (dictionary != -1) {
                    throw new IllegalArgumentException("Ambiguous WMT PICUS dictionary");
                }
                dictionary = i + DIAG_MARKER.length;
            }
        }
        return new Image(build, address, new Region(DATA_OFFSET, (int) emiSize, base, emiEntry),
            new Region(start, (int) localSize, LOCAL_BASE, localEntry), trailer, dictionary);
    }

    /** Parse one bounded XZ stream and preserve duplicate IDs rather than guessing a name. */
    public static List<Diagnostic> diagnostics(byte[] source, Image image) throws IOException {
        int offset = image.dictionaryOffset();
        if (offset == -1) {
            return List.of();
        }
        if (!matches(source, offset, XZ_MAGIC)) {
            throw new IllegalArgumentException("Invalid WMT PICUS XZ offset");
        }
        byte[] decoded;
        try (var stream = new SingleXZInputStream(
                new ByteArrayInputStream(source, offset, source.length - offset), 64 * 1024)) {
            decoded = stream.readNBytes(MAX_DIAGNOSTICS + 1);
            if (decoded.length > MAX_DIAGNOSTICS) {
                throw new IOException("WMT PICUS dictionary exceeds decompression limit");
            }
        }
        List<Diagnostic> result = new ArrayList<>();
        for (String line : new String(decoded, StandardCharsets.US_ASCII).lines().toList()) {
            var match = DIAGNOSTIC.matcher(line);
            if (!match.matches()) {
                throw new IllegalArgumentException("Malformed WMT PICUS dictionary record");
            }
            int id = Integer.parseInt(match.group(1));
            if (id > 0xffff) {
                throw new IllegalArgumentException("WMT PICUS identifier exceeds 16 bits");
            }
            result.add(new Diagnostic(id, match.group(2), match.group(3), match.group(4), match.group(5)));
        }
        return List.copyOf(result);
    }
}
