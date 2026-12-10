package mtk_mddb.core;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;
import java.util.List;
import java.util.Optional;
import java.util.regex.Pattern;
import org.tukaani.xz.SingleXZInputStream;

/** Legacy SOC1_0 WMT Bluetooth RAM image, not the later mt76 patch container. */
public final class WmtBluetoothFirmware {
    private static final int HEADER_BYTES = 48;
    public static final int BUILD_DATE_BYTES = 16;
    private static final int DESCRIPTOR_BYTES = 48;
    private static final int DATA_OFFSET = HEADER_BYTES + DESCRIPTOR_BYTES;
    private static final int MAX_DIAGNOSTICS = 16 * 1024 * 1024;
    private static final byte[] BUILD_MARKER = "BABEFACEBABEFACE".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] DIAG_MARKER = "DEADBEEFDEADBEEF".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] XZ_MAGIC = {(byte) 0xfd, 0x37, 0x7a, 0x58, 0x5a, 0};
    private static final Pattern DIAGNOSTIC = Pattern.compile(
        "^- \\[([0-9]+), ([A-Za-z0-9_]+), ([A-Za-z0-9_]+), ([A-Za-z0-9_]+), ([A-Za-z0-9_]+)\\]$");

    public record Region(int offset, int length, long address, long entry) {}
    public record DataRegion(int fileOffset, int length, long address) {}
    public record LocalInitialization(long globalPointer, long bssStart, int bssLength) {}
    public record Initialization(int fileOffset, int length, long destination, long bssStart, int bssLength) {}
    public record Image(String buildDate, long patchAddress, Region emi, Region local,
                        DataRegion localData, int trailerOffset, int dictionaryOffset,
                        Optional<Initialization> initialization,
                        Optional<LocalInitialization> localInitialization) {}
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

    private static String buildDate(byte[] source) {
        return new String(source, 0, BUILD_DATE_BYTES, StandardCharsets.US_ASCII).replace("\u0000", "");
    }

    /** Cheap header gate; full descriptor and entry validation still happens in parse. */
    public static boolean matchesHeader(byte[] prefix) {
        return prefix.length >= BUILD_DATE_BYTES && buildDate(prefix).matches("[0-9]{14,16}");
    }

    public static Image parse(byte[] source) {
        if (source.length < DATA_OFFSET + 24) {
            throw new IllegalArgumentException("Truncated WMT Bluetooth image");
        }
        if (!matchesHeader(source)) {
            throw new IllegalArgumentException("Invalid WMT build date");
        }
        var b = ByteBuffer.wrap(source).order(ByteOrder.LITTLE_ENDIAN);
        long address = u32(b, 24);
        long descriptorBase = address & 0xffffff00L;
        long base = descriptorBase + DESCRIPTOR_BYTES;
        long localBase = u32(b, 68);
        long emiSize = u32(b, 48);
        long gap = u32(b, 52);
        long localSize = u32(b, 56);
        long localCodeSize = u32(b, 60);
        long localDataSize = u32(b, 64);
        long localDataBase = u32(b, 72);
        long localOffset = DATA_OFFSET + emiSize + gap;
        long trailerOffset = localOffset + localSize;
        if (descriptorBase < 0xf0000000L || emiSize < 12 || localSize < 12
                || localCodeSize < 12 || localSize != localCodeSize + localDataSize
                || localDataSize == 0 || (localDataBase & 3) != 0
                || localDataBase < 0x01000000L || localDataBase + localDataSize > 0x80000000L
                || localBase == 0 || (localBase & 3) != 0 || localSize > 0x100000 - localBase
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
        long localEntry = entry(source, start, (int) localCodeSize, localBase);
        int dictionary = -1;
        for (int i = trailer + BUILD_MARKER.length; i <= source.length - DIAG_MARKER.length; i++) {
            if (matches(source, i, DIAG_MARKER) && matches(source, i + DIAG_MARKER.length, XZ_MAGIC)) {
                if (dictionary != -1) {
                    throw new IllegalArgumentException("Ambiguous WMT PICUS dictionary");
                }
                dictionary = i + DIAG_MARKER.length;
            }
        }
        var emi = new Region(DATA_OFFSET, (int) emiSize, base, emiEntry);
        var local = new Region(start, (int) localCodeSize, localBase, localEntry);
        var localData = new DataRegion(start + (int) localCodeSize, (int) localDataSize, localDataBase);
        return new Image(buildDate(source), address, emi, local, localData, trailer, dictionary,
            initialization(source, emi), localInitialization(source, local, localData));
    }

    /** Decode a sethi/ori pair with a known register; negative means no matching pair. */
    private static long literalAddress(ByteBuffer code, int offset, int register) {
        int hi = code.getInt(offset);
        int lo = code.getInt(offset + 4);
        if ((hi & 0xfff00000) != (0x46000000 | register << 20)
                || (lo & 0xffff8000) != (0x58000000 | register << 20 | register << 15)) {
            return -1;
        }
        return (Integer.toUnsignedLong(hi & 0xfffff) << 12) | (lo & 0x7fff);
    }

    /** Direct initializer call at the compiler-generated patch entry. */
    private static int initializerOffset(ByteBuffer code, Region region, int routineLength) {
        int entryOffset = region.offset() + (int) (region.entry() - region.address());
        if (entryOffset > region.offset() + region.length() - 10
                || code.getInt(entryOffset) != 0x3bfffcbc
                || Short.toUnsignedInt(code.getShort(entryOffset + 4)) != 0xeffc) {
            return -1;
        }
        int call = code.getInt(entryOffset + 6);
        if ((call & 0xff000000) != 0x49000000) {
            return -1;
        }
        long target = region.entry() + 6 + (call << 8 >> 7);
        long offset = target - region.address();
        return offset >= 12 && offset <= region.length() - routineLength
            ? region.offset() + (int) offset : -1;
    }

    private static int signExtend(int value, int bits) {
        return value << (32 - bits) >> (32 - bits);
    }

    /** NDS32 byte, halfword and word GP-relative memory offsets. */
    private static Optional<Integer> gpOffset(int word) {
        return switch (word >>> 25) {
            case 0x17 -> Optional.of(signExtend(word & 0x7ffff, 19));
            case 0x1f -> (word & 0x80000) == 0
                ? Optional.of(signExtend(word & 0x7ffff, 19)) : Optional.empty();
            case 0x1e -> ((word >>> 17) & 7) < 6
                ? Optional.of(signExtend(word & 0x3ffff, 18) * 2)
                : Optional.of(signExtend(word & 0x1ffff, 17) * 4);
            default -> Optional.empty();
        };
    }

    /**
     * Infer the local GP from the linker-adjacent data/BSS layout and the
     * GP-relative zero-fill loop. Require independent retained absolute high
     * halves (compiler relaxation) of distinct GP-relative memory accesses,
     * including initialized data. An uncorroborated GP is not imported.
     */
    private static Optional<LocalInitialization> localInitialization(byte[] source,
            Region local, DataRegion data) {
        var code = ByteBuffer.wrap(source).order(ByteOrder.BIG_ENDIAN);
        int p = initializerOffset(code, local, 40);
        if (p < 0 || code.getInt(p) != 0x3a0f8c3c
                || Short.toUnsignedInt(code.getShort(p + 4)) != 0x809e) {
            return Optional.empty();
        }
        int first = code.getInt(p + 6);
        int last = code.getInt(p + 10);
        if ((first & 0xfff80000) != 0x3e080000 || (last & 0xfff80000) != 0x3e280000
                || code.getInt(p + 14) != 0x4c010008 || code.getInt(p + 18) != 0x44100000
                || code.getInt(p + 22) != 0x1c100001 || code.getInt(p + 26) != 0x4c017ffe) {
            return Optional.empty();
        }
        int beginOffset = signExtend(first & 0x7ffff, 19);
        int endOffset = signExtend(last & 0x7ffff, 19);
        int length = endOffset - beginOffset;
        long start = data.address() + data.length();
        long gp = start - beginOffset;
        long end = start + length;
        if (length <= 0 || ((gp | start | end) & 3) != 0
                || gp < 0 || gp > 0xffffffffL || end > 0x80000000L) {
            return Optional.empty();
        }
        Set<Integer> matchingOffsets = new HashSet<>();
        boolean initializedAccess = false;
        int other = 0;
        for (int i = local.offset(); i <= local.offset() + local.length() - 8; i += 2) {
            int highWord = code.getInt(i);
            if (highWord >>> 25 != 0x23) {
                continue;
            }
            long high = Integer.toUnsignedLong(highWord & 0xfffff) << 12;
            var displacement = gpOffset(code.getInt(i + 4));
            if (displacement.isEmpty() || high + 0x1000 <= data.address() || high >= end) {
                continue;
            }
            long address = gp + displacement.get();
            if (address < data.address() || address >= end) {
                continue;
            }
            if ((address & ~0xfffL) == high) {
                matchingOffsets.add(displacement.get());
                initializedAccess |= address < start;
            } else {
                other++;
            }
        }
        if (!initializedAccess || matchingOffsets.size() < 4 || other > matchingOffsets.size() / 4) {
            return Optional.empty();
        }
        return Optional.of(new LocalInitialization(gp, start, length));
    }

    /**
     * Recover the linked startup's data-copy and zero-fill ranges. The literal
     * addresses vary by build, but the recognized descending word-copy and
     * ascending zero-fill loops must be present. Unknown startup implementations
     * remain unmapped rather than fabricating a relocated data region.
     */
    private static Optional<Initialization> initialization(byte[] source, Region emi) {
        var code = ByteBuffer.wrap(source).order(ByteOrder.BIG_ENDIAN);
        int p = initializerOffset(code, emi, 0x68);
        if (p < 0) {
            return Optional.empty();
        }
        long target = emi.address() + p - emi.offset();
        if (code.getInt(p) != 0x3a0f8c3c
                || Short.toUnsignedInt(code.getShort(p + 4)) != 0x809e) {
            return Optional.empty();
        }
        long load = literalAddress(code, p + 6, 0);
        long destination = literalAddress(code, p + 14, 1);
        long end = literalAddress(code, p + 22, 2);
        // Copy-loop instructions and branch displacements, followed by ISB.
        int[] copyLoop = {0x40310401, 0x4e32000e, 0x40000c00, 0x3a10041c,
            0x3a11043c, 0x5031fffc, 0x4e36fffa, 0x64000009};
        for (int i = 0; i < copyLoop.length; i++) {
            if (code.getInt(p + 30 + 4 * i) != copyLoop[i]) {
                return Optional.empty();
            }
        }
        long bss = literalAddress(code, p + 62, 0);
        long bssEnd = literalAddress(code, p + 70, 2);
        int[] zeroLoop = {0x4c010008, 0x44100000, 0x1c100001, 0x4c017ffe};
        for (int i = 0; i < zeroLoop.length; i++) {
            if (code.getInt(p + 78 + 4 * i) != zeroLoop[i]) {
                return Optional.empty();
            }
        }
        long imageEnd = emi.address() + emi.length();
        long length = end - destination;
        long bssLength = bssEnd - bss;
        if (load < target + 94 || load < emi.entry() || length <= 0
                || length > emi.length() || load + length != imageEnd
                || destination < imageEnd || bss != end || bssLength < 0
                || bssLength > 16 * 1024 * 1024
                || ((load | destination | end | bssEnd) & 3) != 0) {
            return Optional.empty();
        }
        return Optional.of(new Initialization(emi.offset() + (int) (load - emi.address()),
            (int) length, destination, bss, (int) bssLength));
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
