package vnaolte.ghidra.qcom;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.Reader;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Qualcomm WLAN Data.msc source/line/format dictionary. */
public final class WlanDebugDictionary {
    private static final Pattern VERSION = Pattern.compile("VERSION:([0-9]+)");
    private static final Pattern RECORD = Pattern.compile(
        "^([0-9]+),([^,]*),\\[\\s*(.*?)\\s*:\\s*([0-9]+)\\s*\\] ?(.*)$");
    private static final Pattern RECORD_PREFIX = Pattern.compile("^[0-9]+,[^,]*,\\[.*");

    public record Entry(long id, String argumentTypes, String source, long line, String format) {}

    private final long version;
    private final List<Entry> entries;
    private WlanDebugDictionary(long version, List<Entry> entries) {
        this.version = version;
        this.entries = List.copyOf(entries);
    }

    public long version() {
        return version;
    }

    public List<Entry> entries() {
        return entries;
    }

    static String normalize(String value) {
        return value.replace("\r\n", "\n").replace('\r', '\n').trim();
    }

    /**
     * Read a complete dictionary. Continuation lines belong to the previous
     * format, including embedded newlines. Duplicate IDs are invalid; identical
     * formats at different IDs are retained.
     */
    public static WlanDebugDictionary read(Reader input) throws IOException {
        BufferedReader reader = new BufferedReader(input);
        String header = reader.readLine();
        if (header == null) {
            throw new IOException("Missing WLAN dictionary version");
        }
        Matcher versionMatch = VERSION.matcher(header);
        if (!versionMatch.matches()) {
            throw new IOException("Invalid WLAN dictionary version");
        }
        long version = number(versionMatch.group(1));
        Map<Long, Entry> entries = new LinkedHashMap<>();
        Entry current = null;
        StringBuilder format = new StringBuilder();
        for (String line = reader.readLine(); line != null; line = reader.readLine()) {
            Matcher record = RECORD.matcher(line);
            if (record.matches()) {
                if (current != null) {
                    add(entries, current, format.toString());
                }
                current = new Entry(number(record.group(1)), record.group(2),
                    record.group(3).strip(), number(record.group(4)), record.group(5));
                format.setLength(0);
                format.append(current.format());
            } else if (RECORD_PREFIX.matcher(line).matches()) {
                throw new IOException("Malformed WLAN dictionary record: " + line);
            } else if (current != null) {
                format.append('\n').append(line);
            } else if (!line.isBlank()) {
                throw new IOException("Unexpected text before first WLAN record");
            }
        }
        if (current != null) {
            add(entries, current, format.toString());
        }
        if (entries.isEmpty()) {
            throw new IOException("Empty WLAN dictionary");
        }
        return new WlanDebugDictionary(version, new ArrayList<>(entries.values()));
    }

    private static long number(String value) throws IOException {
        try {
            return Long.parseLong(value);
        } catch (NumberFormatException exception) {
            throw new IOException("Invalid WLAN dictionary number: " + value, exception);
        }
    }

    private static void add(Map<Long, Entry> entries, Entry entry, String format)
            throws IOException {
        Entry complete = new Entry(entry.id(), entry.argumentTypes(), entry.source(),
            entry.line(), format.stripTrailing());
        if (entries.putIfAbsent(complete.id(), complete) != null) {
            throw new IOException("Duplicate WLAN dictionary ID: " + complete.id());
        }
    }
}
