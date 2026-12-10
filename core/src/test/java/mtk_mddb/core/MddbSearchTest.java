package mtk_mddb.core;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.rocksdb.Options;
import org.rocksdb.RocksDB;

class MddbSearchTest {
    static {
        RocksDB.loadLibrary();
    }

    @TempDir
    Path tempDir;

    @Test
    void repeatedMatchesRetainOffsetsAndIndependentSnapshotsAfterClose() throws Exception {
        byte[] key = "record".getBytes(StandardCharsets.UTF_8);
        byte[] value = new byte[2 * 1024 * 1024];
        Arrays.fill(value, (byte) 'a');
        Path path = tempDir.resolve("database");
        try (Options options = new Options().setCreateIfMissing(true);
             RocksDB db = RocksDB.open(options, path.toString())) {
            db.put(key, value);
        }

        List<MddbSearchResult> matches;
        try (MddbDatabase db = MddbDatabase.open(path)) {
            assertInterruptedOperationsCancel(db);
            matches = db.search("aa", List.of(), 500);
        }
        assertEquals(500, matches.size());
        for (int i = 0; i < matches.size(); i++) {
            var match = matches.get(i);
            assertEquals(i, match.offset());
            assertEquals(value.length, match.valueLength());
            assertEquals("value", match.field());
        }
        assertEquals("aaaa", MddbDatabase.renderContext(matches.get(0), 2, 2));
        assertEquals("aaaaa", MddbDatabase.renderContext(matches.get(1), 2, 2));
        for (MddbSearchResult match : matches.subList(2, matches.size())) {
            assertEquals("aaaaaa", MddbDatabase.renderContext(match, 2, 2));
        }
        byte[] returned = matches.getFirst().value();
        returned[0] = 0;
        byte[] returnedKey = matches.getFirst().key();
        returnedKey[0] = 0;
        assertArrayEquals(value, matches.getLast().value());
        assertArrayEquals(key, matches.getLast().key());
        assertEquals("aaaa", MddbDatabase.renderContext(matches.getFirst(), 2, 2));
    }

    private static void assertInterruptedOperationsCancel(MddbDatabase db) {
        Thread.currentThread().interrupt();
        try {
            assertThrows(java.util.concurrent.CancellationException.class,
                () -> db.search("aa", List.of(), 500));
            assertThrows(java.util.concurrent.CancellationException.class,
                () -> db.compareRaw(db));
            assertThrows(java.util.concurrent.CancellationException.class,
                () -> db.compareSemanticEnums(db));
        } finally {
            // Clear the test thread's interrupt flag before reuse.
            Thread.interrupted();
        }
    }
}
