package mtk_mddb.core;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.rocksdb.ColumnFamilyDescriptor;
import org.rocksdb.ColumnFamilyHandle;
import org.rocksdb.ColumnFamilyOptions;
import org.rocksdb.DBOptions;
import org.rocksdb.Options;
import org.rocksdb.RocksDB;
import org.rocksdb.RocksDBException;
import org.rocksdb.RocksIterator;

public final class MddbDatabase implements AutoCloseable {
    private static final String VALUE_FIELD = "value";
    public record ColumnFamilyDiff(long leftRecords, long rightRecords, long commonKeys,
            long identicalValues, long changedValues, long onlyLeft, long onlyRight) {}

    public record SemanticEnumChange(String name, int leftSize, int rightSize,
            List<String> removedMembers, List<String> addedMembers,
            List<String> renumberedMembers) {}

    public record SemanticEnumDiff(int leftEnums, int rightEnums, int commonNames,
            int identicalEnums, int changedEnums, int onlyLeft, int onlyRight,
            List<SemanticEnumChange> changes, List<String> onlyLeftNames,
            List<String> onlyRightNames) {
        public List<String> changedNames() {
            return changes.stream().map(SemanticEnumChange::name).toList();
        }
    }

    static {
        RocksDB.loadLibrary();
    }

    private final EdbWorkspace workspace;
    private final DBOptions dbOptions;
    private final RocksDB db;
    private final List<ColumnFamilyOptions> cfOptions;
    private final Map<String, ColumnFamilyHandle> handles;
    private final MddbSchema schema;

    private MddbDatabase(EdbWorkspace workspace, DBOptions dbOptions, RocksDB db,
            List<ColumnFamilyOptions> cfOptions, Map<String, ColumnFamilyHandle> handles) {
        this.workspace = workspace;
        this.dbOptions = dbOptions;
        this.db = db;
        this.cfOptions = cfOptions;
        this.handles = handles;
        ColumnFamilyHandle sp = handles.get("sp");
        ColumnFamilyHandle enums = handles.get("enum");
        ColumnFamilyHandle types = handles.get("type");
        ColumnFamilyHandle structs = handles.get("struct");
        this.schema = sp != null && enums != null && types != null && structs != null
            ? new MddbSchema(db, sp, enums, types, structs)
            : null;
    }

    public static MddbDatabase open(Path source) throws IOException, RocksDBException {
        OperationCancellation.check();
        EdbWorkspace workspace = EdbWorkspace.open(source);
        List<ColumnFamilyOptions> cfOptions = new ArrayList<>();
        List<ColumnFamilyHandle> openedHandles = new ArrayList<>();
        DBOptions dbOptions = null;
        RocksDB db = null;
        boolean transferred = false;
        try {
            Path root = workspace.rocksDbRoot();
            List<byte[]> names;
            try (Options options = new Options()) {
                names = RocksDB.listColumnFamilies(options, root.toString());
            }
            if (names == null || names.isEmpty()) {
                throw new IOException("Embedded RocksDB has no column families");
            }

            List<ColumnFamilyDescriptor> descriptors = new ArrayList<>();
            for (byte[] name : names) {
                ColumnFamilyOptions options = new ColumnFamilyOptions();
                cfOptions.add(options);
                descriptors.add(new ColumnFamilyDescriptor(name, options));
            }
            dbOptions = new DBOptions().setCreateIfMissing(false);
            db = RocksDB.openReadOnly(dbOptions, root.toString(), descriptors, openedHandles);
            Map<String, ColumnFamilyHandle> byName = new LinkedHashMap<>();
            for (int i = 0; i < names.size(); i++) {
                byName.put(new String(names.get(i), StandardCharsets.UTF_8), openedHandles.get(i));
            }
            OperationCancellation.check();
            MddbDatabase database = new MddbDatabase(workspace, dbOptions, db, cfOptions, byName);
            transferred = true;
            return database;
        } finally {
            if (!transferred) {
                for (ColumnFamilyHandle handle : openedHandles) {
                    handle.close();
                }
                if (db != null) {
                    db.close();
                }
                for (ColumnFamilyOptions options : cfOptions) {
                    options.close();
                }
                if (dbOptions != null) {
                    dbOptions.close();
                }
                workspace.close();
            }
        }
    }

    public List<String> columnFamilies() {
        return Collections.unmodifiableList(new ArrayList<>(handles.keySet()));
    }

    public int dataASize() {
        return workspace.dataASize();
    }

    public String schemaInfo(MddbSearchResult result) throws RocksDBException {
        if (schema == null || !"sp".equals(result.columnFamily()) || !VALUE_FIELD.equals(result.field())) {
            return "";
        }
        return schema.describeSpMatch(result.key(), result.offset());
    }

    public MddbSchema.ResolvedType resolvedType(MddbSearchResult result) throws RocksDBException {
        if (schema == null || !"sp".equals(result.columnFamily()) || !VALUE_FIELD.equals(result.field())) {
            return null;
        }
        return schema.resolveTypeForSpMatch(result.key(), result.offset());
    }

    public MddbSchema.ResolvedType resolvedTypeByName(String name) throws RocksDBException {
        return schema == null ? null : schema.resolveTypeByName(name);
    }

    public MddbSchema.EnumDefinition resolvedEnumByName(String name) throws RocksDBException {
        return schema == null ? null : schema.resolveEnumByName(name);
    }

    public List<MddbSchema.EnumDefinition> enumDefinitions(MddbSearchResult result) throws RocksDBException {
        if (schema == null || !"sp".equals(result.columnFamily()) || !VALUE_FIELD.equals(result.field())) {
            return List.of();
        }
        return schema.enumDefinitionsForSpMatch(result.key(), result.offset());
    }

    public List<MddbSearchResult> search(String needleText, List<String> columnFamilies, int limit) throws RocksDBException {
        OperationCancellation.check();
        byte[] needle = needleText.getBytes(StandardCharsets.UTF_8);
        if (needle.length == 0 || limit < 1) {
            throw new IllegalArgumentException("Search requires nonempty text and a positive limit");
        }
        List<MddbSearchResult> out = new ArrayList<>();
        List<String> selected = columnFamilies.isEmpty() ? columnFamilies() : List.copyOf(new LinkedHashSet<>(columnFamilies));
        for (String family : selected) {
            OperationCancellation.check();
            if (!handles.containsKey(family)) {
                throw new IllegalArgumentException("Unknown column family: " + family);
            }
        }

        for (String family : selected) {
            OperationCancellation.check();
            try (RocksIterator it = db.newIterator(handles.get(family))) {
                for (it.seekToFirst(); it.isValid(); it.next()) {
                    OperationCancellation.check();
                    byte[] key = it.key();
                    byte[] value = it.value();
                    collectMatches(out, family, "key", key, key, needle, limit);
                    if (out.size() >= limit) {
                        return out;
                    }
                    collectMatches(out, family, VALUE_FIELD, key, value, needle, limit);
                    if (out.size() >= limit) {
                        return out;
                    }
                }
                it.status();
            }
        }
        return out;
    }

    public Map<String, String> semanticEnumSignatures() throws RocksDBException {
        return schema == null ? Map.of() : schema.semanticEnumSignatures();
    }

    public SemanticEnumDiff compareSemanticEnums(MddbDatabase other) throws RocksDBException {
        OperationCancellation.check();
        Map<String, String> left = semanticEnumSignatures();
        Map<String, String> right = other.semanticEnumSignatures();
        Set<String> names = new LinkedHashSet<>(left.keySet());
        names.addAll(right.keySet());
        int common = 0;
        int identical = 0;
        List<SemanticEnumChange> changes = new ArrayList<>();
        List<String> onlyLeft = new ArrayList<>();
        List<String> onlyRight = new ArrayList<>();
        for (String name : names) {
            OperationCancellation.check();
            String a = left.get(name);
            String b = right.get(name);
            if (a == null) {
                onlyRight.add(name);
            } else if (b == null) {
                onlyLeft.add(name);
            } else {
                common++;
                if (a.equals(b)) {
                    identical++;
                } else {
                    changes.add(enumChange(name, a, b));
                }
            }
        }
        changes.sort(java.util.Comparator.comparing(SemanticEnumChange::name));
        Collections.sort(onlyLeft);
        Collections.sort(onlyRight);
        return new SemanticEnumDiff(left.size(), right.size(), common, identical, changes.size(),
            onlyLeft.size(), onlyRight.size(), List.copyOf(changes), List.copyOf(onlyLeft),
            List.copyOf(onlyRight));
    }

    private static SemanticEnumChange enumChange(String name, String left, String right) {
        EnumSignature a = parseEnumSignature(left);
        EnumSignature b = parseEnumSignature(right);
        List<String> removed = new ArrayList<>();
        List<String> added = new ArrayList<>();
        List<String> renumbered = new ArrayList<>();
        for (Map.Entry<String, String> entry : a.valuesByName().entrySet()) {
            String rightValue = b.valuesByName().get(entry.getKey());
            if (rightValue == null) {
                removed.add(entry.getValue() + "=" + entry.getKey());
            } else if (!entry.getValue().equals(rightValue)) {
                renumbered.add(entry.getKey() + ":" + entry.getValue() + "->" + rightValue);
            }
        }
        for (Map.Entry<String, String> entry : b.valuesByName().entrySet()) {
            if (!a.valuesByName().containsKey(entry.getKey())) {
                added.add(entry.getValue() + "=" + entry.getKey());
            }
        }
        return new SemanticEnumChange(name, a.size(), b.size(), List.copyOf(removed),
            List.copyOf(added), List.copyOf(renumbered));
    }

    private record EnumSignature(int size, Map<String, String> valuesByName) {}

    private static EnumSignature parseEnumSignature(String signature) {
        int separator = signature.indexOf(':');
        int size = Integer.parseInt(signature.substring(0, separator));
        Map<String, String> values = new LinkedHashMap<>();
        for (String member : signature.substring(separator + 1).split(";")) {
            if (member.isEmpty()) {
                continue;
            }
            int equals = member.indexOf('=');
            values.put(member.substring(equals + 1), member.substring(0, equals));
        }
        return new EnumSignature(size, Collections.unmodifiableMap(values));
    }

    /** Returns printable NUL-terminated strings from the MDDB string pool. */
    public Set<String> stringPoolStrings(int minLength, int maxLength) throws RocksDBException {
        OperationCancellation.check();
        if (minLength < 1 || maxLength < minLength) {
            throw new IllegalArgumentException("Invalid string length bounds");
        }
        ColumnFamilyHandle handle = handles.get("sp");
        if (handle == null) {
            return Set.of();
        }
        Set<String> out = new LinkedHashSet<>();
        try (RocksIterator it = db.newIterator(handle)) {
            for (it.seekToFirst(); it.isValid(); it.next()) {
                OperationCancellation.check();
                byte[] value = it.value();
                int start = 0;
                for (int i = 0; i <= value.length; i++) {
                    if ((i & 0x3fff) == 0) {
                        OperationCancellation.check();
                    }
                    if (i != value.length && value[i] != 0) {
                        continue;
                    }
                    int length = i - start;
                    if (length >= minLength && length <= maxLength && isPrintable(value, start, i)) {
                        out.add(new String(value, start, length, StandardCharsets.UTF_8));
                    }
                    start = i + 1;
                }
            }
            it.status();
        }
        return Collections.unmodifiableSet(out);
    }

    /**
     * Compares raw RocksDB records without assuming that build-local keys or string-pool offsets
     * are stable. The result is useful as a structural baseline before semantic schema comparison.
     */
    public Map<String, ColumnFamilyDiff> compareRaw(MddbDatabase other) throws RocksDBException {
        OperationCancellation.check();
        Set<String> names = new LinkedHashSet<>(handles.keySet());
        names.addAll(other.handles.keySet());
        Map<String, ColumnFamilyDiff> out = new LinkedHashMap<>();
        for (String name : names) {
            OperationCancellation.check();
            ColumnFamilyHandle left = handles.get(name);
            ColumnFamilyHandle right = other.handles.get(name);
            if (left == null) {
                long rightCount = countRecords(other.db, right);
                out.put(name, new ColumnFamilyDiff(0, rightCount, 0, 0, 0, 0, rightCount));
            } else if (right == null) {
                long leftCount = countRecords(db, left);
                out.put(name, new ColumnFamilyDiff(leftCount, 0, 0, 0, 0, leftCount, 0));
            } else {
                out.put(name, compareColumnFamily(db, left, other.db, right));
            }
        }
        return Collections.unmodifiableMap(out);
    }

    private static ColumnFamilyDiff compareColumnFamily(RocksDB leftDb, ColumnFamilyHandle left,
            RocksDB rightDb, ColumnFamilyHandle right) throws RocksDBException {
        long leftRecords = 0;
        long rightRecords = 0;
        long commonKeys = 0;
        long identical = 0;
        long changed = 0;
        long onlyLeft = 0;
        long onlyRight = 0;
        try (RocksIterator a = leftDb.newIterator(left); RocksIterator b = rightDb.newIterator(right)) {
            a.seekToFirst();
            b.seekToFirst();
            while (a.isValid() || b.isValid()) {
                OperationCancellation.check();
                if (!a.isValid()) {
                    rightRecords++;
                    onlyRight++;
                    b.next();
                    continue;
                }
                if (!b.isValid()) {
                    leftRecords++;
                    onlyLeft++;
                    a.next();
                    continue;
                }
                int order = compareUnsigned(a.key(), b.key());
                if (order < 0) {
                    leftRecords++;
                    onlyLeft++;
                    a.next();
                } else if (order > 0) {
                    rightRecords++;
                    onlyRight++;
                    b.next();
                } else {
                    leftRecords++;
                    rightRecords++;
                    commonKeys++;
                    if (Arrays.equals(a.value(), b.value())) {
                        identical++;
                    } else {
                        changed++;
                    }
                    a.next();
                    b.next();
                }
            }
            a.status();
            b.status();
        }
        return new ColumnFamilyDiff(leftRecords, rightRecords, commonKeys, identical, changed,
            onlyLeft, onlyRight);
    }

    private static long countRecords(RocksDB database, ColumnFamilyHandle handle)
            throws RocksDBException {
        long count = 0;
        try (RocksIterator it = database.newIterator(handle)) {
            for (it.seekToFirst(); it.isValid(); it.next()) {
                OperationCancellation.check();
                count++;
            }
            it.status();
        }
        return count;
    }

    private static int compareUnsigned(byte[] left, byte[] right) {
        return Arrays.compareUnsigned(left, right);
    }

    private static boolean isPrintable(byte[] data, int start, int end) {
        for (int i = start; i < end; i++) {
            int value = Byte.toUnsignedInt(data[i]);
            if (value < 0x20 || value == 0x7f) {
                return false;
            }
        }
        return true;
    }

    private static void collectMatches(List<MddbSearchResult> out, String cf, String field,
            byte[] key, byte[] data, byte[] needle, int limit) {
        int from = 0;
        MddbSearchResult.Snapshot snapshot = null;
        while (from <= data.length - needle.length && out.size() < limit) {
            int hit = indexOf(data, needle, from);
            if (hit < 0) {
                return;
            }
            if (snapshot == null) {
                snapshot = new MddbSearchResult.Snapshot(key, data);
            }
            out.add(new MddbSearchResult(cf, field, snapshot, hit));
            from = hit + 1;
        }
    }

    public static String renderContext(MddbSearchResult result, int context, int needleLength) {
        if (context < 0 || needleLength < 0) {
            throw new IllegalArgumentException("Negative search context or match length");
        }
        int start = Math.max(0, result.offset() - context);
        int end = (int) Math.min(result.valueLength(), (long) result.offset() + needleLength + context);
        StringBuilder out = new StringBuilder(Math.min(end - start, 4096));
        for (int i = start; i < end; i++) {
            int value = result.unsignedByteAt(i);
            if (value >= 32 && value < 127) {
                out.append((char) value);
            } else if (value == 0) {
                out.append("\\0");
            } else if (value == 10) {
                out.append("\\n");
            } else if (value == 13) {
                out.append("\\r");
            } else if (value == 9) {
                out.append("\\t");
            } else {
                out.append(String.format("\\x%02x", value));
            }
        }
        return out.toString();
    }

    private static int indexOf(byte[] data, byte[] needle, int start) {
        outer: for (int i = start; i <= data.length - needle.length; i++) {
            if ((i & 0x3fff) == 0) {
                OperationCancellation.check();
            }
            for (int j = 0; j < needle.length; j++) {
                if (data[i + j] != needle[j]) {
                    continue outer;
                }
            }
            return i;
        }
        return -1;
    }

    @Override
    public void close() throws IOException {
        for (ColumnFamilyHandle handle : handles.values()) {
            handle.close();
        }
        db.close();
        for (ColumnFamilyOptions options : cfOptions) {
            options.close();
        }
        dbOptions.close();
        workspace.close();
    }
}
