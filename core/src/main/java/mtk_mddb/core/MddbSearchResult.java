package mtk_mddb.core;

/** A match in a stable snapshot of a database record. */
public final class MddbSearchResult {
    private final String columnFamily;
    private final String field;
    private final Snapshot snapshot;
    private final int offset;

    static final class Snapshot {
        private final byte[] key;
        private final byte[] value;

        Snapshot(byte[] key, byte[] value) {
            this.key = key.clone();
            this.value = key == value ? this.key : value.clone();
        }
    }

    MddbSearchResult(String columnFamily, String field, Snapshot snapshot, int offset) {
        this.columnFamily = columnFamily;
        this.field = field;
        this.snapshot = snapshot;
        this.offset = offset;
    }

    public String columnFamily() { return columnFamily; }

    public String field() { return field; }

    public int offset() { return offset; }

    public byte[] key() { return snapshot.key.clone(); }

    public byte[] value() { return snapshot.value.clone(); }

    public int valueLength() { return snapshot.value.length; }

    int unsignedByteAt(int index) { return Byte.toUnsignedInt(snapshot.value[index]); }

    public String keyHex() {
        return java.util.HexFormat.of().formatHex(snapshot.key);
    }
}
