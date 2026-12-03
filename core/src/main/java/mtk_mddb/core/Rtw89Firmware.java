package mtk_mddb.core;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/** Realtek rtw89 MFW and AX/BE download-container metadata. */
public final class Rtw89Firmware {
    private static final int MFW_HEADER = 16;
    private static final int DESCRIPTOR = 16;
    private static final int ELEMENT_HEADER = 32;
    private static final int SECURITY = 9;
    private static final int LOG_FORMAT = 255;

    private Rtw89Firmware() {}

    public record Section(int headerOffset, int offset, int size, long address,
                          int type, int flags, int trailerSize) {
        public boolean executableCandidate() { return type == 2 || type == 7; }
    }

    public record LogMessage(long id, int offset, String format) {}

    public record Suit(int descriptorOffset, int offset, int size, int cut, int type,
                       int mp, String version, int headerVersion, int headerSize,
                       List<Section> sections, List<LogMessage> messages) {}

    /** The selector is the first byte of the element-specific eight-byte header. */
    public record Element(int offset, long id, int size, String version, int aid,
                          int selector, Optional<Suit> embeddedSuit) {
        public int payloadOffset() { return offset + ELEMENT_HEADER; }

        public String name() {
            if (id >= ELEMENT_NAMES.size()) {
                return "UNKNOWN";
            }
            return ELEMENT_NAMES.get((int) id);
        }
    }

    private static final List<String> ELEMENT_NAMES = List.of(
        "BBMCU0", "BBMCU1", "BB_REG", "BB_GAIN", "RADIO_A", "RADIO_B",
        "RADIO_C", "RADIO_D", "RF_NCTL", "TXPWR_BYRATE", "TXPWR_LMT_2GHZ",
        "TXPWR_LMT_5GHZ", "TXPWR_LMT_6GHZ", "TXPWR_LMT_RU_2GHZ",
        "TXPWR_LMT_RU_5GHZ", "TXPWR_LMT_RU_6GHZ", "TX_SHAPE_LMT",
        "TX_SHAPE_LMT_RU", "TXPWR_TRK", "RFKLOG_FMT", "REGD",
        "TXPWR_DA_LMT_2GHZ", "TXPWR_DA_LMT_5GHZ", "TXPWR_DA_LMT_6GHZ",
        "TXPWR_DA_LMT_RU_2GHZ", "TXPWR_DA_LMT_RU_5GHZ", "TXPWR_DA_LMT_RU_6GHZ",
        "AFE_PWR_SEQ", "DIAG_MAC", "TX_COMP");

    public record Board(int index, int offset, int size, List<Element> elements) {}

    public record Image(List<Suit> suits, List<Element> elements) {}

    public static Image parse(byte[] bytes) {
        var b = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        require(bytes.length > 0, "Empty firmware");
        var suits = new ArrayList<Suit>();
        var elements = new ArrayList<Element>();
        if (u8(b, 0) != 255) {
            suits.add(parseSuit(b, -1, 0, bytes.length, -1, -1, -1));
            return new Image(List.copyOf(suits), List.of());
        }
        check(0, MFW_HEADER, b.limit());
        int count = u8(b, 1);
        int tableEnd = MFW_HEADER + count * DESCRIPTOR;
        require(count > 0, "Empty MFW table");
        check(0, tableEnd, b.limit());
        int lastEnd = tableEnd;
        for (int i = 0; i < count; i++) {
            int d = MFW_HEADER + i * DESCRIPTOR;
            int offset = length(b, d + 4);
            int size = length(b, d + 8);
            check(offset, size, b.limit());
            require(offset >= lastEnd && size > 0, "Overlapping or empty MFW suit");
            suits.add(parseSuit(b, d, offset, size, u8(b, d), u8(b, d + 1), u8(b, d + 2)));
            lastEnd = offset + size;
        }
        elements.addAll(parseElements(b, align(lastEnd), b.limit()));
        return new Image(List.copyOf(suits), List.copyOf(elements));
    }

    /** Parse a separate 0xfe board-element package, omitting absent entries. */
    public static List<Board> parseBoards(byte[] bytes) {
        var b = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        check(0, MFW_HEADER, b.limit());
        require(u8(b, 0) == 254, "Not a board-element package");
        int count = u16(b, 14);
        int tableEnd = MFW_HEADER + count * DESCRIPTOR;
        check(0, tableEnd, b.limit());
        var boards = new ArrayList<Board>();
        for (int i = 0; i < count; i++) {
            int d = MFW_HEADER + i * DESCRIPTOR;
            if (u32(b, d + 8) == 0xffffffffL && u32(b, d + 12) == 0xffffffffL) {
                continue;
            }
            int offset = length(b, d + 8);
            int size = length(b, d + 12);
            check(offset, size, b.limit());
            require(offset >= tableEnd, "Board overlaps descriptor table");
            boards.add(new Board(i, offset, size, parseElements(b, offset, offset + size)));
        }
        return List.copyOf(boards);
    }

    private static List<Element> parseElements(ByteBuffer b, long start, int end) {
        long next = start;
        var elements = new ArrayList<Element>();
        while (next < end) {
            int offset = (int) next;
            check(offset, ELEMENT_HEADER, end);
            int size = length(b, offset + 4);
            int payload = offset + ELEMENT_HEADER;
            check(payload, size, end);
            long id = u32(b, offset);
            int selector = u8(b, offset + 24);
            Optional<Suit> embedded = Optional.empty();
            if (id == 0 || id == 1) {
                embedded = Optional.of(parseSuit(b, offset, payload, size, selector, (int) id + 64, -1));
            }
            elements.add(new Element(offset, id, size, version(b, offset + 8), u16(b, offset + 12),
                selector, embedded));
            next = align((long) payload + size);
        }
        return List.copyOf(elements);
    }

    private static Suit parseSuit(ByteBuffer b, int descriptor, int offset, int size,
                                  int cut, int type, int mp) {
        int end = offset + size;
        if (type == LOG_FORMAT) {
            return new Suit(descriptor, offset, size, cut, type, mp, "", -1, 0,
                List.of(), parseLogs(b, offset, end));
        }
        check(offset, 32, end);
        int hv = u8(b, offset + 15);
        require(hv == 0 || hv == 1, "Unsupported download header version");
        int fixed = hv == 0 ? 32 : 48;
        int n = u8(b, offset + 25);
        require(n > 0 && n <= 10, "Invalid section count");
        int base = fixed + n * DESCRIPTOR;
        check(offset, base, end);
        boolean dynamic = (u8(b, offset + 30) & 1) != 0;
        int header = dynamic ? (hv == 0 ? u8(b, offset + 14) : u16(b, offset + 22)) : base;
        check(offset, header, end);
        if (dynamic) {
            require(header >= base + 8, "Short dynamic header");
            require(u32(b, offset + base) == header - base, "Wrong dynamic header size");
        }
        int p = offset + header;
        var sections = new ArrayList<Section>();
        for (int i = 0; i < n; i++) {
            int d = offset + fixed + i * DESCRIPTOR;
            long addr = u32(b, d);
            int flags = u8(b, d + 7);
            int t = flags & 15;
            int payload = b.getInt(d + 4) & 0xffffff;
            int checksum = (flags & 16) != 0 ? 8 : 0;
            check(p, payload + checksum, end);
            int trailer = checksum;
            if (t == SECURITY) {
                long mssc = hv == 0 ? u32(b, d + 8) : u8(b, d + 8);
                if ((mssc & 255) == 255) {
                    // This is a separate formatted metadata pool, not mapped code.
                    int pool = p + payload + checksum;
                    check(pool, 32, end);
                    require("MSSKPOOL".equals(new String(b.array(), pool, 8, StandardCharsets.US_ASCII)), "Missing formatted security metadata");
                    int rawOffset = length(b, pool + 12);
                    require(rawOffset >= 32, "Invalid formatted metadata offset");
                    check(pool, rawOffset, end);
                    require(payload >= 62, "Short security section");
                    int signLength = u16(b, p + 60) >>> 2;
                    if (signLength == 0) {
                        signLength = 512;
                    }
                    if (hv == 1 && (u8(b, offset + 27) & 1) != 0) {
                        signLength += 8;
                    }
                    long extra = rawOffset + (long) u16(b, pool + 22) * signLength;
                    require(extra <= end - pool, "Truncated formatted metadata");
                    trailer += (int) extra;
                } else {
                    int stride = hv == 1 && (u8(b, offset + 27) & 1) != 0 ? 520 : 512;
                    require(mssc * stride <= end - p - payload - checksum,
                        "Truncated security metadata");
                    trailer += (int) (mssc * stride);
                }
            }
            check(p, payload + trailer, end);
            sections.add(new Section(d, p, payload, addr, t, flags, trailer));
            p += payload + trailer;
        }
        require(p == end, "Unaccounted download bytes");
        return new Suit(descriptor, offset, size, cut, type, mp, version(b, offset + 4),
            hv, header, List.copyOf(sections), List.of());
    }

    private static List<LogMessage> parseLogs(ByteBuffer b, int offset, int end) {
        check(offset, 8, end);
        int n = length(b, offset + 4);
        require(n <= (end - offset - 8) / 4, "Truncated log ID table");
        int p = offset + 8 + n * 4;
        var logs = new ArrayList<LogMessage>();
        for (int i = 0; i < n; i++) {
            while (p < end && b.get(p) == 0) {
                p++;
            }
            if (p == end && i == n - 1 && u32(b, offset + 8 + i * 4) == 0xa5a5a5a5L) {
                break;
            }
            int start = p;
            while (p < end && b.get(p) != 0) {
                p++;
            }
            require(start < p && p < end, "Missing or unterminated log string");
            logs.add(new LogMessage(u32(b, offset + 8 + i * 4), start,
                new String(b.array(), start, p - start, StandardCharsets.UTF_8)));
        }
        return List.copyOf(logs);
    }

    private static String version(ByteBuffer b, int p) {
        return u8(b, p) + "." + u8(b, p + 1) + "." + u8(b, p + 2) + "." + u8(b, p + 3);
    }

    private static long align(long value) { return (value + 15) & ~15L; }

    private static int u8(ByteBuffer b, int p) { return Byte.toUnsignedInt(b.get(p)); }

    private static int u16(ByteBuffer b, int p) { return Short.toUnsignedInt(b.getShort(p)); }

    private static long u32(ByteBuffer b, int p) { return Integer.toUnsignedLong(b.getInt(p)); }

    private static int length(ByteBuffer b, int p) {
        long value = u32(b, p);
        require(value <= Integer.MAX_VALUE, "Extent exceeds Java array limits");
        return (int) value;
    }

    private static void check(int p, int size, int end) {
        require(p >= 0 && size >= 0 && p <= end && size <= end - p, "Invalid firmware extent");
    }

    private static void require(boolean valid, String message) {
        if (!valid) {
            throw new IllegalArgumentException(message);
        }
    }
}
