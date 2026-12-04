package mtk_mddb.core;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;

/** Read-only structural inspection of Realtek PHY tables and calibration dictionaries. */
public final class Rtw89PhyMetadata {
    private static final int RECORD_BYTES = 8;
    private static final int TARGET_MASK = 0x0fffffff;
    private static final int HEADLINE = 15;
    private static final int BRANCH_IF = 8;
    private static final int BRANCH_ELIF = 9;
    private static final int BRANCH_ELSE = 10;
    private static final int BRANCH_END = 11;
    private static final int CHECK = 4;
    private static final int RFKLOG_FMT = 19;

    private Rtw89PhyMetadata() {}

    public record Profile(int offset, int target, int selectedRecords, int distinctAddresses,
                          String sequenceSha256) {
        public int rfe() { return (target >>> 16) & 255; }
        public int packageId() { return (target >>> 8) & 255; }
        public int revision() { return target & 255; }
    }

    public record TableSummary(int recordCount, List<Profile> profiles) {}

    public record CalibrationMessage(int index, int offset, String format) {}

    public record CalibrationDictionary(int function, int slots, List<CalibrationMessage> messages) {}

    /**
     * Summarize every declared profile independently. A profile offset of -1 indicates
     * an implicit target (a table without headlines). Preserve ordered repeated records
     * in the digest, since these are not necessarily interchangeable register writes.
     */
    public static TableSummary summarizeTable(byte[] bytes, Rtw89Firmware.Element element) {
        require(element.id() >= 2 && element.id() <= 8, "Not a PHY register table");
        var b = checkedBuffer(bytes, element);
        int start = element.payloadOffset();
        int end = start + element.size();
        require(element.size() >= RECORD_BYTES && element.size() % RECORD_BYTES == 0,
            "Incomplete PHY table records");
        int body = start;
        while (body < end && (b.getInt(body) >>> 28) == HEADLINE) {
            body += RECORD_BYTES;
        }
        require(body < end, "PHY table contains only headlines");
        var profiles = new ArrayList<Profile>();
        if (body == start) {
            profiles.add(summarizeProfile(b, body, end, -1, b.getInt(start) & TARGET_MASK));
        } else {
            for (int p = start; p < body; p += RECORD_BYTES) {
                profiles.add(summarizeProfile(b, body, end, p, b.getInt(p) & TARGET_MASK));
            }
        }
        return new TableSummary(element.size() / RECORD_BYTES, List.copyOf(profiles));
    }

    private static Profile summarizeProfile(ByteBuffer b, int start, int end, int offset, int target) {
        var addresses = new HashSet<Integer>();
        var digest = sha256();
        boolean matched = true;
        boolean found = false;
        int branchTarget = -1;
        int count = 0;
        for (int p = start; p < end; p += RECORD_BYTES) {
            int address = b.getInt(p);
            switch (address >>> 28) {
                case BRANCH_IF, BRANCH_ELIF -> branchTarget = address & TARGET_MASK;
                case BRANCH_ELSE -> {
                    require(found, "PHY profile has no matching branch");
                    matched = false;
                }
                case BRANCH_END -> {
                    matched = true;
                    found = false;
                    branchTarget = -1;
                }
                case CHECK -> {
                    require(branchTarget >= 0, "PHY check lacks branch target");
                    matched = !found && branchTarget == target;
                    found |= matched;
                }
                default -> {
                    if (matched) {
                        digest.update(b.array(), p, RECORD_BYTES);
                        addresses.add(address);
                        count++;
                    }
                }
            }
        }
        return new Profile(offset, target, count, addresses.size(), HexFormat.of().formatHex(digest.digest()));
    }

    public static CalibrationDictionary calibrationDictionary(byte[] bytes, Rtw89Firmware.Element element) {
        require(element.id() == RFKLOG_FMT, "Not an RF calibration dictionary");
        var b = checkedBuffer(bytes, element);
        int count = Byte.toUnsignedInt(b.get(element.offset() + 24));
        int function = Byte.toUnsignedInt(b.get(element.offset() + 28));
        int start = element.payloadOffset();
        int end = start + element.size();
        require(2 * count <= element.size(), "Truncated RFK offset table");
        var messages = new ArrayList<CalibrationMessage>();
        for (int index = 0; index < count; index++) {
            int relative = Short.toUnsignedInt(b.getShort(start + index * 2));
            if (relative == 0) {
                continue;
            }
            require(relative >= 2 * count && relative < element.size(), "Invalid RFK string offset");
            int p = start + relative;
            int stop = p;
            while (stop < end && b.get(stop) != 0) {
                stop++;
            }
            require(stop < end, "Unterminated RFK format string");
            messages.add(new CalibrationMessage(index, p,
                new String(bytes, p, stop - p, StandardCharsets.ISO_8859_1)));
        }
        return new CalibrationDictionary(function, count, List.copyOf(messages));
    }

    private static ByteBuffer checkedBuffer(byte[] bytes, Rtw89Firmware.Element element) {
        require(element.offset() >= 0 && element.offset() <= bytes.length - 32
            && element.size() >= 0 && element.size() <= bytes.length - element.payloadOffset(),
            "Invalid PHY element extent");
        return ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
    }

    private static MessageDigest sha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException(ex);
        }
    }

    private static void require(boolean valid, String message) {
        if (!valid) {
            throw new IllegalArgumentException(message);
        }
    }
}
