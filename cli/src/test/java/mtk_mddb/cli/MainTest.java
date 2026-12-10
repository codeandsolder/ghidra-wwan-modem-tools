package mtk_mddb.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.rocksdb.Options;
import org.rocksdb.RocksDB;

class MainTest {
    private static final String QUERY = "query";
    private static final String NEEDLE = "needle";

    @TempDir
    Path tempDir;

    @Test
    void generatesDbmdxFilterWithoutFirmware() {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        try (PrintStream stream = new PrintStream(output, true, StandardCharsets.UTF_8)) {
            assertEquals(0, Main.run(new String[]{"dbmdx-sinc5", "6"}, stream, stream));
            var json = com.google.gson.JsonParser.parseString(output.toString(StandardCharsets.UTF_8))
                .getAsJsonObject();
            assertEquals(26, json.get("full_taps").getAsInt());
            assertEquals(0x00d81f8a, json.get("normalization").getAsInt());
            assertEquals(262143, json.getAsJsonArray("half_coefficients").get(12).getAsInt());
            assertEquals(2, Main.run(new String[]{"dbmdx-sinc5", "3"}, stream, stream));
        }
    }

    @Test
    void reportsFmStorageAndExecutionAddressesSeparately() throws Exception {
        Path input = tempDir.resolve("fm.bin");
        ByteBuffer data = ByteBuffer.allocate(10).order(ByteOrder.LITTLE_ENDIAN);
        data.putShort((short) 0x2000).putShort((short) 0x2002)
            .putShort((short) 0xbc02).putShort((short) 0x4002).putShort((short) 0x8eb8);
        Files.write(input, data.array());
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        try (PrintStream stream = new PrintStream(output, true, StandardCharsets.UTF_8)) {
            assertEquals(0, Main.run(new String[]{"fm-asip", input.toString(), "0x4000"}, stream, stream));
            String report = output.toString(StandardCharsets.UTF_8);
            assertTrue(report.contains("\"storage_first_word\": 8192"));
            assertTrue(report.contains("\"execution_base\": 16384"));
            assertTrue(report.contains("\"target_status\": \"BOUNDARY\""));
            assertEquals(2, Main.run(new String[]{"fm-asip", input.toString(), "coefficients"}, stream, stream));
        }
    }

    @Test
    void scansAndExtractsAdditiveGnssImageWithoutOverwriting() throws Exception {
        Path input = tempDir.resolve("gnss.bin");
        Path decoded = tempDir.resolve("decoded.bin");
        int[] words = {0x4180, 0x8006, 0x4180, 0x8007, 0x4180, 0x8006, 0x4580, 0xffff};
        ByteBuffer data = ByteBuffer.allocate(9 + 2 * words.length).order(ByteOrder.LITTLE_ENDIAN);
        data.position(1);
        data.putShort((short) words.length).putShort((short) 0x8000)
            .putShort((short) 0x8004).putShort((short) 0x7b);
        ByteBuffer expected = ByteBuffer.allocate(2 * words.length).order(ByteOrder.LITTLE_ENDIAN);
        for (int word : words) {
            data.putShort((short) (word + 0x7b));
            expected.putShort((short) word);
        }
        Files.write(input, data.array());
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        try (PrintStream stream = new PrintStream(output, true, StandardCharsets.UTF_8)) {
            assertEquals(0, Main.run(new String[]{"gnss-dsp", input.toString()}, stream, stream));
            assertTrue(output.toString(StandardCharsets.UTF_8).contains("\"offset\": 1"));
            String[] args = {"gnss-dsp-extract", input.toString(), "0x1", decoded.toString()};
            assertEquals(0, Main.run(args, stream, stream));
            assertArrayEquals(expected.array(), Files.readAllBytes(decoded));
            assertEquals(1, Main.run(args, stream, stream));
            assertArrayEquals(expected.array(), Files.readAllBytes(decoded));
        }
    }

    @Test
    void findsRelocatedMips16Call() throws Exception {
        Path input = tempDir.resolve("mips16.bin");
        Files.write(input, java.util.HexFormat.of().parseHex("0000c0180ad00000"));
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        try (PrintStream stream = new PrintStream(output, true, StandardCharsets.UTF_8)) {
            assertEquals(0, Main.run(new String[]{"mips16-refs", input.toString(),
                "2", "6", "0x912a9e38", "le", "jal", "0x901b4028"}, stream, stream));
            var json = com.google.gson.JsonParser.parseString(output.toString(StandardCharsets.UTF_8))
                .getAsJsonArray();
            assertEquals(1, json.size());
            var match = json.get(0).getAsJsonObject();
            assertEquals(2, match.get("image_offset").getAsInt());
            assertEquals(0x912a9e38L, match.get("address").getAsLong());
            assertEquals(0x901b4028L, match.get("value").getAsLong());
            assertEquals("JAL", match.get("kind").getAsString());
        }
    }

    @Test
    void queriesRealRocksDatabaseAndRejectsInvalidOptions() throws Exception {
        RocksDB.loadLibrary();
        Path path = tempDir.resolve("db");
        try (Options options = new Options().setCreateIfMissing(true);
                RocksDB db = RocksDB.open(options, path.toString())) {
            db.put("key".getBytes(StandardCharsets.UTF_8), NEEDLE.getBytes(StandardCharsets.UTF_8));
        }
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        try (PrintStream stream = new PrintStream(output, true, StandardCharsets.UTF_8)) {
            assertEquals(0, Main.run(new String[] {QUERY, path.toString(), NEEDLE, "--limit", "1"},
                stream, stream));
            assertTrue(output.toString(StandardCharsets.UTF_8).contains("field=value key=6b6579 offset=0x0 len=6"));
            assertEquals(2, Main.run(new String[] {QUERY, path.toString(), NEEDLE, "--limit"}, stream, stream));
            assertEquals(2, Main.run(new String[] {QUERY, path.toString(), NEEDLE, "--context", "-1"}, stream, stream));
            assertEquals(2, Main.run(new String[] {QUERY, path.toString(), NEEDLE, "--cf", "missing"}, stream, stream));
        }
    }
}
